package p2p

import (
	"context"
	"fmt"
	"net"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/p2p/net/swarm"
	libp2pquic "github.com/libp2p/go-libp2p/p2p/transport/quic"
	"github.com/libp2p/go-libp2p/p2p/transport/quicreuse"
	"github.com/libp2p/go-libp2p/p2p/transport/tcp"
	libp2pwebrtc "github.com/libp2p/go-libp2p/p2p/transport/webrtc"
	ws "github.com/libp2p/go-libp2p/p2p/transport/websocket"
	webtransport "github.com/libp2p/go-libp2p/p2p/transport/webtransport"
	"github.com/multiformats/go-multiaddr"
	manet "github.com/multiformats/go-multiaddr/net"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

const (
	// TransportTCP prefers TCP (+ TLS 1.3 + yamux 16 MiB windows) for direct
	// connections and bulk /tbr/stream/2.0.0 transfers, falling back to QUIC
	// automatically if TCP is unreachable or for NAT hole punching.
	TransportTCP = "tcp"
	// TransportQUIC prefers QUIC (UDP) over TCP using libp2p's DefaultDialRanker.
	TransportQUIC = "quic"

	// TosCS1 is the IPv4 ToS / IPv6 Traffic Class byte for DiffServ DSCP CS1
	// (codepoint 8 << 2 = 0x20, RFC 4594 Low-Priority Data). Home Wi-Fi APs
	// (IEEE 802.11e WMM AC_BK) and SQM routers (sch_cake / fq_codel) map CS1
	// to the background/bulk queue so interactive household traffic takes priority.
	TosCS1 = 0x20

	privateFallbackDelay = 30 * time.Millisecond
	publicFallbackDelay  = 250 * time.Millisecond
	relayFallbackDelay   = 500 * time.Millisecond
)

// NormalizePreferredTransport normalizes a configured transport preference to
// "tcp" (default) or "quic".
func NormalizePreferredTransport(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case TransportQUIC:
		return TransportQUIC
	default:
		return TransportTCP
	}
}

// PreferTCP reports whether the configured transport preference favors TCP over QUIC.
func PreferTCP(preferredTransport string) bool {
	return NormalizePreferredTransport(preferredTransport) != TransportQUIC
}

// DefaultMaxConcurrentStreams returns a CPU-scaled default concurrency level
// for /tbr/stream/2.0.0 transfers when network.max_concurrent_streams is unset.
func DefaultMaxConcurrentStreams() int {
	n := runtime.NumCPU()
	if n < 8 {
		return 8
	}
	if n > 32 {
		return 32
	}
	return n
}

// DialRankerOption returns the libp2p swarm option configuring dial transport
// preference ("tcp" prefers TCP with automatic QUIC fallback; "quic" uses
// libp2p's QUIC-first DefaultDialRanker).
func DialRankerOption(preferredTransport string) libp2p.Option {
	if PreferTCP(preferredTransport) {
		return libp2p.SwarmOpts(swarm.WithDialRanker(PreferTCPDialRanker))
	}
	return libp2p.SwarmOpts(swarm.WithDialRanker(swarm.DefaultDialRanker))
}

func isIPv6Conn(conn net.Conn, network string) bool {
	switch network {
	case "tcp6", "udp6":
		return true
	case "tcp4", "udp4":
		return false
	}
	if addr := conn.RemoteAddr(); addr != nil {
		if ta, ok := addr.(*net.TCPAddr); ok && ta.IP != nil {
			return ta.IP.To4() == nil
		}
	}
	if addr := conn.LocalAddr(); addr != nil {
		if ta, ok := addr.(*net.TCPAddr); ok && ta.IP != nil {
			return ta.IP.To4() == nil
		}
	}
	return false
}

// SetConnTOS sets IPv4 IP_TOS or IPv6 IPV6_TCLASS on a stream socket (e.g. TCP).
func SetConnTOS(conn net.Conn, network string, tos int) error {
	if conn == nil {
		return fmt.Errorf("nil net.Conn")
	}
	if isIPv6Conn(conn, network) {
		return ipv6.NewConn(conn).SetTrafficClass(tos)
	}
	return ipv4.NewConn(conn).SetTOS(tos)
}

// SetPacketConnTOS sets IPv4 IP_TOS and/or IPv6 IPV6_TCLASS on a datagram socket (e.g. QUIC UDP).
func SetPacketConnTOS(pc net.PacketConn, network string, tos int) error {
	if pc == nil {
		return fmt.Errorf("nil net.PacketConn")
	}
	switch network {
	case "udp4":
		return ipv4.NewPacketConn(pc).SetTOS(tos)
	case "udp6":
		return ipv6.NewPacketConn(pc).SetTrafficClass(tos)
	default:
		// Dual-stack or unspecified UDP socket: mark both families best-effort.
		err6 := ipv6.NewPacketConn(pc).SetTrafficClass(tos)
		err4 := ipv4.NewPacketConn(pc).SetTOS(tos)
		if err6 == nil || err4 == nil {
			return nil
		}
		return err4
	}
}

func connTOS(conn net.Conn, isV6 bool) (int, error) {
	if isV6 {
		return ipv6.NewConn(conn).TrafficClass()
	}
	return ipv4.NewConn(conn).TOS()
}

func packetConnTOS(pc net.PacketConn, isV6 bool) (int, error) {
	if isV6 {
		return ipv6.NewPacketConn(pc).TrafficClass()
	}
	return ipv4.NewPacketConn(pc).TOS()
}

type dscpContextDialer struct {
	tos            int
	dialer         net.Dialer
	onSocketMarked func(proto string, readbackTOS int)
}

func (d *dscpContextDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	conn, err := d.dialer.DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	if setErr := SetConnTOS(conn, network, d.tos); setErr == nil && d.onSocketMarked != nil {
		if rb, rbErr := connTOS(conn, isIPv6Conn(conn, network)); rbErr == nil {
			d.onSocketMarked("tcp", rb)
		}
	}
	return conn, nil
}

func dscpTCPDialerForAddr(tos int, onSocketMarked func(proto string, readbackTOS int)) tcp.DialerForAddr {
	dialer := &dscpContextDialer{
		tos:            tos,
		dialer:         net.Dialer{KeepAlive: 30 * time.Second},
		onSocketMarked: onSocketMarked,
	}
	return func(_ multiaddr.Multiaddr) (tcp.ContextDialer, error) {
		return dialer, nil
	}
}

func dscpListenUDP(tos int, onSocketMarked func(proto string, readbackTOS int)) func(network string, laddr *net.UDPAddr) (net.PacketConn, error) {
	return func(network string, laddr *net.UDPAddr) (net.PacketConn, error) {
		conn, err := net.ListenUDP(network, laddr)
		if err != nil {
			return nil, err
		}
		if setErr := SetPacketConnTOS(conn, network, tos); setErr == nil && onSocketMarked != nil {
			isV6 := network == "udp6"
			if rb, rbErr := packetConnTOS(conn, isV6); rbErr == nil {
				dscpNotify := onSocketMarked
				dscpNotify("udp", rb)
			}
		}
		// Return the unwrapped *net.UDPConn so quic-go preserves all fast-path
		// type assertions (OOB ECN, GSO/GRO, ReadMsgUDPAddrPort, buffer sizing).
		return conn, nil
	}
}

// LowPriorityDSCPOption returns a libp2p option that marks outgoing TCP and QUIC
// (UDP) sockets with DiffServ DSCP CS1 (0x20) when enabled is true.
// When enabled is false (the default), it returns a no-op option.
func LowPriorityDSCPOption(enabled bool) libp2p.Option {
	if !enabled {
		return libp2p.ChainOptions()
	}
	return lowPriorityDSCPOption(TosCS1, nil)
}

func lowPriorityDSCPOption(tos int, onSocketMarked func(proto string, readbackTOS int)) libp2p.Option {
	return libp2p.ChainOptions(
		libp2p.Transport(tcp.NewTCPTransport, tcp.WithDialerForAddr(dscpTCPDialerForAddr(tos, onSocketMarked))),
		libp2p.Transport(libp2pquic.NewTransport),
		libp2p.Transport(ws.New),
		libp2p.Transport(webtransport.New),
		libp2p.Transport(libp2pwebrtc.New),
		libp2p.QUICReuse(quicreuse.NewConnManager, quicreuse.OverrideListenUDP(dscpListenUDP(tos, onSocketMarked))),
	)
}

func isTCPMultiaddr(a multiaddr.Multiaddr) bool {
	if a == nil {
		return false
	}
	_, err := a.ValueForProtocol(multiaddr.P_TCP)
	return err == nil
}

func isQUICMultiaddr(a multiaddr.Multiaddr) bool {
	if a == nil {
		return false
	}
	if _, err := a.ValueForProtocol(multiaddr.P_QUIC_V1); err == nil {
		return true
	}
	_, err := a.ValueForProtocol(multiaddr.P_QUIC)
	return err == nil
}

func isIPv6Multiaddr(a multiaddr.Multiaddr) bool {
	if a == nil {
		return false
	}
	_, err := a.ValueForProtocol(multiaddr.P_IP6)
	return err == nil
}

func multiaddrPort(a multiaddr.Multiaddr) int {
	if p, err := a.ValueForProtocol(multiaddr.P_TCP); err == nil {
		if n, err := strconv.Atoi(p); err == nil {
			return n
		}
	}
	if p, err := a.ValueForProtocol(multiaddr.P_UDP); err == nil {
		if n, err := strconv.Atoi(p); err == nil {
			return n
		}
	}
	return 65536
}

// PreferTCPDialRanker ranks outgoing libp2p dial attempts so direct TCP
// connections are dialed first (for maximum bulk throughput over kernel TCP +
// hardware AES-GCM TLS on 10G–200G Ethernet/IPoIB and low CPU overhead on home
// links), while keeping QUIC as an automatic fallback (30ms private / 250ms
// public) and preserving Circuit Relay v2 NAT introductions (500ms fallback
// when direct addrs exist, immediate when only relay addrs exist).
func PreferTCPDialRanker(addrs []multiaddr.Multiaddr) []network.AddrDelay {
	var privateAddrs, publicAddrs, relayAddrs []multiaddr.Multiaddr
	for _, a := range addrs {
		if a == nil {
			continue
		}
		if isCircuitMultiaddr(a) {
			relayAddrs = append(relayAddrs, a)
		} else if manet.IsPrivateAddr(a) || manet.IsIPLoopback(a) {
			privateAddrs = append(privateAddrs, a)
		} else {
			publicAddrs = append(publicAddrs, a)
		}
	}

	var out []network.AddrDelay
	out = append(out, rankDirectGroupPreferTCP(privateAddrs, privateFallbackDelay)...)
	out = append(out, rankDirectGroupPreferTCP(publicAddrs, publicFallbackDelay)...)

	hasDirect := len(privateAddrs) > 0 || len(publicAddrs) > 0
	for _, r := range relayAddrs {
		d := time.Duration(0)
		if hasDirect {
			d = relayFallbackDelay
		}
		out = append(out, network.AddrDelay{Addr: r, Delay: d})
	}
	return out
}

func rankDirectGroupPreferTCP(addrs []multiaddr.Multiaddr, fallbackDelay time.Duration) []network.AddrDelay {
	if len(addrs) == 0 {
		return nil
	}
	var tcpAddrs, quicAddrs, otherAddrs []multiaddr.Multiaddr
	for _, a := range addrs {
		switch {
		case isTCPMultiaddr(a):
			tcpAddrs = append(tcpAddrs, a)
		case isQUICMultiaddr(a):
			quicAddrs = append(quicAddrs, a)
		default:
			otherAddrs = append(otherAddrs, a)
		}
	}

	sortByFamilyAndPort := func(list []multiaddr.Multiaddr) {
		sort.SliceStable(list, func(i, j int) bool {
			v6i, v6j := isIPv6Multiaddr(list[i]), isIPv6Multiaddr(list[j])
			if v6i != v6j {
				return v6i // Prefer IPv6 first (Happy Eyeballs)
			}
			return multiaddrPort(list[i]) < multiaddrPort(list[j])
		})
	}
	sortByFamilyAndPort(tcpAddrs)
	sortByFamilyAndPort(quicAddrs)

	var out []network.AddrDelay
	appendRanked := func(list []multiaddr.Multiaddr, baseDelay time.Duration) {
		for idx, a := range list {
			d := baseDelay
			if idx > 0 {
				d += fallbackDelay
			}
			out = append(out, network.AddrDelay{Addr: a, Delay: d})
		}
	}

	if len(tcpAddrs) > 0 {
		appendRanked(tcpAddrs, 0)
		appendRanked(quicAddrs, fallbackDelay)
	} else {
		// No TCP addresses present: dial QUIC immediately with zero added latency.
		appendRanked(quicAddrs, 0)
	}

	otherDelay := time.Duration(0)
	if len(tcpAddrs) > 0 || len(quicAddrs) > 0 {
		otherDelay = time.Second
	}
	for _, a := range otherAddrs {
		out = append(out, network.AddrDelay{Addr: a, Delay: otherDelay})
	}
	return out
}

// ParseDialAddrs parses either an explicit multiaddr or a bare host:port string
// (IPv4, IPv6, or DNS hostname) into one or more dialable multiaddrs.
// For bare host:port inputs, both TCP and QUIC multiaddrs are returned in
// preferred transport order so libp2p can use the preferred transport with
// seamless fallback.
func ParseDialAddrs(addrStr string, preferTCP bool) ([]multiaddr.Multiaddr, error) {
	if maddr, err := multiaddr.NewMultiaddr(addrStr); err == nil {
		return []multiaddr.Multiaddr{maddr}, nil
	}

	hostAddr, portStr, err := net.SplitHostPort(addrStr)
	if err != nil {
		return nil, fmt.Errorf("invalid address format %q: %w", addrStr, err)
	}

	proto := "dns"
	if ip := net.ParseIP(hostAddr); ip != nil {
		if ip.To4() != nil {
			proto = "ip4"
			hostAddr = ip.To4().String()
		} else {
			proto = "ip6"
			hostAddr = ip.String()
		}
	}

	tcpAddr, err := multiaddr.NewMultiaddr(fmt.Sprintf("/%s/%s/tcp/%s", proto, hostAddr, portStr))
	if err != nil {
		return nil, fmt.Errorf("invalid tcp multiaddr for %q: %w", addrStr, err)
	}
	quicAddr, err := multiaddr.NewMultiaddr(fmt.Sprintf("/%s/%s/udp/%s/quic-v1", proto, hostAddr, portStr))
	if err != nil {
		return nil, fmt.Errorf("invalid quic multiaddr for %q: %w", addrStr, err)
	}

	if preferTCP {
		return []multiaddr.Multiaddr{tcpAddr, quicAddr}, nil
	}
	return []multiaddr.Multiaddr{quicAddr, tcpAddr}, nil
}
