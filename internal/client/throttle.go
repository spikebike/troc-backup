package client

import (
	"context"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"

	"golang.org/x/time/rate"
)

// ParseBandwidthLimit parses a bandwidth rate string into bytes per second
// (0 = unlimited). Bare numbers without a unit default to KiB/s (matching
// Restic's --limit-upload/--limit-download and server.max_upload_kbps).
// Supported units (case-insensitive, optional "/s"):
//   - Byte rates: B, K/KB/KiB, M/MB/MiB, G/GB/GiB (binary 1024 multiples)
//   - Bit rates:  bps/bit, Kbps/Kbit, Mbps/Mbit, Gbps/Gbit (decimal 1000 / 8)
func ParseBandwidthLimit(raw string) (int64, error) {
	s := strings.TrimSpace(raw)
	if s == "" || s == "0" {
		return 0, nil
	}

	// Split leading numeric prefix from optional unit suffix.
	numEnd := 0
	for numEnd < len(s) {
		ch := s[numEnd]
		if (ch >= '0' && ch <= '9') || ch == '.' || ch == '+' || ch == '-' {
			numEnd++
			continue
		}
		break
	}
	if numEnd == 0 {
		return 0, fmt.Errorf("invalid bandwidth limit %q (examples: 500, 500K, 5M, 10Mbps, 0)", raw)
	}

	val, err := strconv.ParseFloat(s[:numEnd], 64)
	if err != nil || math.IsNaN(val) || math.IsInf(val, 0) {
		return 0, fmt.Errorf("invalid bandwidth limit %q: %w", raw, err)
	}
	if val < 0 {
		return 0, fmt.Errorf("invalid bandwidth limit %q: rate cannot be negative", raw)
	}
	if val == 0 {
		return 0, nil
	}

	unit := strings.TrimSpace(strings.ToLower(s[numEnd:]))
	unit = strings.TrimSuffix(unit, "/s")

	var mult float64
	switch unit {
	case "", "k", "kb", "kib":
		mult = 1024
	case "b", "byte", "bytes":
		mult = 1
	case "m", "mb", "mib":
		mult = 1024 * 1024
	case "g", "gb", "gib":
		mult = 1024 * 1024 * 1024
	case "bit", "bits", "bps":
		mult = 1.0 / 8.0
	case "kbit", "kbits", "kbps":
		mult = 1000.0 / 8.0
	case "mbit", "mbits", "mbps":
		mult = 1_000_000.0 / 8.0
	case "gbit", "gbits", "gbps":
		mult = 1_000_000_000.0 / 8.0
	default:
		return 0, fmt.Errorf("unknown bandwidth unit %q in %q (examples: 500, 500K, 5M, 10Mbps, 0)", s[numEnd:], raw)
	}

	bps := val * mult
	if bps >= float64(math.MaxInt64) {
		return 0, fmt.Errorf("bandwidth limit %q overflows maximum rate", raw)
	}
	out := int64(bps)
	if out < 1 {
		out = 1
	}
	return out, nil
}

// BandwidthLimiter paces aggregate throughput across concurrent client streams
// using a smooth sub-burst token bucket so large 4 MiB buffers never fail
// WaitN(n > burst) and never blast multi-megabyte spikes into home router queues.
type BandwidthLimiter struct {
	bytesPerSec int64
	maxStep     int
	limiter     *rate.Limiter
}

// NewBandwidthLimiter returns a configured BandwidthLimiter for bytesPerSec,
// or nil when bytesPerSec <= 0 (unlimited).
func NewBandwidthLimiter(bytesPerSec int64) *BandwidthLimiter {
	if bytesPerSec <= 0 {
		return nil
	}

	// Target ~100 ms burst clamped to [16 KiB, 256 KiB], shrinking further on
	// very low limits so slow links don't get a large unthrottled initial burst.
	burst := int(bytesPerSec / 10)
	if bytesPerSec < 16*1024 {
		burst = max(int(bytesPerSec), 1024)
	} else {
		if burst < 16*1024 {
			burst = 16 * 1024
		}
		if burst > 256*1024 {
			burst = 256 * 1024
		}
	}

	// Ensure 1 <= maxStep <= burst so WaitN(ctx, step) can never exceed burst.
	stepCap := 64 * 1024
	if burst >= 128*1024 {
		stepCap = 128 * 1024
	}
	maxStep := max(1, min(burst, stepCap))

	return &BandwidthLimiter{
		bytesPerSec: bytesPerSec,
		maxStep:     maxStep,
		limiter:     rate.NewLimiter(rate.Limit(bytesPerSec), burst),
	}
}

// BytesPerSec returns the configured rate in bytes per second.
func (b *BandwidthLimiter) BytesPerSec() int64 {
	if b == nil {
		return 0
	}
	return b.bytesPerSec
}

type throttledStreamRW struct {
	rw              io.ReadWriter
	ctx             context.Context
	up              *BandwidthLimiter
	down            *BandwidthLimiter
	refreshDeadline func()
}

// WrapStreamReadWriter wraps rw with smooth sub-burst upload and/or download
// rate limiters. When both limiters are nil, rw is returned directly.
func WrapStreamReadWriter(ctx context.Context, rw io.ReadWriter, up, down *BandwidthLimiter, refreshDeadline func()) io.ReadWriter {
	if up == nil && down == nil {
		return rw
	}
	if ctx == nil {
		ctx = context.Background()
	}
	return &throttledStreamRW{
		rw:              rw,
		ctx:             ctx,
		up:              up,
		down:            down,
		refreshDeadline: refreshDeadline,
	}
}

func (t *throttledStreamRW) Write(p []byte) (int, error) {
	if t.up == nil {
		if t.refreshDeadline != nil {
			t.refreshDeadline()
		}
		return t.rw.Write(p)
	}

	written := 0
	for len(p) > 0 {
		step := min(len(p), t.up.maxStep)
		if err := t.up.limiter.WaitN(t.ctx, step); err != nil {
			return written, err
		}
		// Refresh per-I/O stall deadline after token wait so slow throttled links
		// stay alive while genuinely dead TCP connections still fail promptly.
		if t.refreshDeadline != nil {
			t.refreshDeadline()
		}
		n, err := t.rw.Write(p[:step])
		written += n
		if err != nil {
			return written, err
		}
		if n == 0 {
			return written, io.ErrShortWrite
		}
		p = p[n:]
	}
	return written, nil
}

func (t *throttledStreamRW) Read(p []byte) (int, error) {
	if t.down == nil {
		if t.refreshDeadline != nil {
			t.refreshDeadline()
		}
		return t.rw.Read(p)
	}

	if len(p) > t.down.maxStep {
		p = p[:t.down.maxStep]
	}
	if t.refreshDeadline != nil {
		t.refreshDeadline()
	}
	n, err := t.rw.Read(p)
	if n > 0 {
		if waitErr := t.down.limiter.WaitN(t.ctx, n); waitErr != nil {
			return n, waitErr
		}
	}
	return n, err
}
