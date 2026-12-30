//go:build linux

package client

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/hanwen/go-fuse/v2/fs"
	"github.com/hanwen/go-fuse/v2/fuse"
)

const (
	mountDynamicTimeout  = 1 * time.Second
	mountSnapshotTimeout = 30 * time.Second
)

// MountSupported reports whether FUSE snapshot mounting is supported on this OS.
func MountSupported() bool {
	return true
}

type mountHardlinkKey struct {
	dev       uint64
	inode     uint64
	size      int64
	plainHash string
}

type mountSnapshotState struct {
	backupID int64
	snapTime time.Time

	hlMu      sync.Mutex
	hardlinks map[mountHardlinkKey]*fs.Inode
}

type mountState struct {
	db                *sql.DB
	cache             *mountChunkCache
	fallbackBlockSize int64
	verbose           bool
	uid               uint32
	gid               uint32
	mountTime         time.Time

	snapMu    sync.Mutex
	snapshots map[int64]*mountSnapshotState
}

func (m *mountState) getOrCreateSnapshot(backupID int64, snapTime time.Time) *mountSnapshotState {
	m.snapMu.Lock()
	defer m.snapMu.Unlock()
	if st, ok := m.snapshots[backupID]; ok {
		return st
	}
	st := &mountSnapshotState{
		backupID:  backupID,
		snapTime:  snapTime,
		hardlinks: make(map[mountHardlinkKey]*fs.Inode),
	}
	m.snapshots[backupID] = st
	return st
}

// RunMount mounts a read-only FUSE filesystem exposing backed-up snapshots under
// opts.MountPoint (by-id/, by-date/, latest) and blocks until ctx is canceled or
// the mount is externally unmounted (e.g. via fusermount3 -u).
func RunMount(ctx context.Context, opts MountOptions) error {
	if opts.DB == nil {
		return fmt.Errorf("database is required")
	}
	if opts.RPCClient == nil {
		return fmt.Errorf("RPC client is required")
	}
	if opts.MountPoint == "" {
		return fmt.Errorf("mountpoint is required")
	}

	fi, err := os.Stat(opts.MountPoint)
	if err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("mountpoint %s does not exist (create it first with: mkdir -p %s)", opts.MountPoint, opts.MountPoint)
		}
		return fmt.Errorf("stat mountpoint %s: %w", opts.MountPoint, err)
	}
	if !fi.IsDir() {
		return fmt.Errorf("mountpoint %s is not a directory", opts.MountPoint)
	}

	cacheMB := opts.CacheMB
	if cacheMB < 0 {
		cacheMB = defaultMountCacheMB
	}
	cacheBytes := int64(cacheMB) * 1024 * 1024

	mountCtx, cancelMount := context.WithCancel(ctx)
	defer cancelMount()

	cache := newMountChunkCache(mountCtx, opts.RPCClient, opts.DataKey, cacheBytes, opts.MaxChunkBytes)
	defer cache.Close()

	fallbackBlock := opts.FallbackBlockSize
	if fallbackBlock <= 0 {
		fallbackBlock = defaultBlockSize
	}

	state := &mountState{
		db:                opts.DB,
		cache:             cache,
		fallbackBlockSize: fallbackBlock,
		verbose:           opts.Verbose,
		uid:               uint32(os.Getuid()),
		gid:               uint32(os.Getgid()),
		mountTime:         time.Now(),
		snapshots:         make(map[int64]*mountSnapshotState),
	}

	root := &mountRootNode{state: state}

	mountOpts := []string{"ro"}
	if opts.AllowOther {
		// Enforce kernel POSIX uid/gid/mode checks whenever other local users can access the mount.
		mountOpts = append(mountOpts, "default_permissions")
	}

	entryTimeout := mountDynamicTimeout
	attrTimeout := mountDynamicTimeout
	fuseOpts := &fs.Options{
		EntryTimeout:    &entryTimeout,
		AttrTimeout:     &attrTimeout,
		NullPermissions: true,
		MountOptions: fuse.MountOptions{
			FsName:     "troc-backup",
			Name:       "troc",
			AllowOther: opts.AllowOther,
			Options:    mountOpts,
		},
	}

	server, err := fs.Mount(opts.MountPoint, root, fuseOpts)
	if err != nil {
		return fmt.Errorf("failed to mount FUSE filesystem at %s: %w", opts.MountPoint, err)
	}

	if opts.Ready != nil {
		close(opts.Ready)
	}
	log.Printf("Mounted read-only Troc snapshot filesystem at %s (cache: %d MiB). Press Ctrl+C or run 'fusermount3 -u %s' to unmount.",
		opts.MountPoint, cacheMB, opts.MountPoint)

	waitDone := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			cancelMount()
			unmountCleanly(server, opts.MountPoint, waitDone)
		case <-waitDone:
		}
	}()

	server.Wait()
	close(waitDone)

	if opts.Verbose {
		st := cache.Stats()
		log.Printf("Unmounted %s (chunk cache: hits=%d misses=%d rpc_downloads=%d cached_chunks=%d cached_bytes=%d)",
			opts.MountPoint, st.Hits, st.Misses, st.Downloads, st.CachedChunks, st.CachedBytes)
	}
	return nil
}

func unmountCleanly(server *fuse.Server, mountPoint string, waitDone <-chan struct{}) {
	if err := server.Unmount(); err == nil {
		return
	} else {
		log.Printf("Unmount of %s busy (%v); retrying briefly...", mountPoint, err)
	}

	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	deadline := time.NewTimer(2 * time.Second)
	defer deadline.Stop()

	for {
		select {
		case <-waitDone:
			return
		case <-ticker.C:
			if err := server.Unmount(); err == nil {
				return
			}
		case <-deadline.C:
			log.Printf("Mountpoint %s still busy; attempting lazy unmount...", mountPoint)
			if err := exec.Command("fusermount3", "-u", "-z", mountPoint).Run(); err != nil {
				if err2 := exec.Command("fusermount", "-u", "-z", mountPoint).Run(); err2 != nil {
					_ = syscall.Unmount(mountPoint, syscall.MNT_DETACH)
				}
			}
			return
		}
	}
}

func setAttrTimestamps(out *fuse.Attr, sec, nsec int64) {
	if sec < 0 {
		sec = 0
	}
	var ns uint32
	if nsec >= 0 && nsec < 1_000_000_000 {
		ns = uint32(nsec)
	}
	uSec := uint64(sec)
	out.Mtime = uSec
	out.Mtimensec = ns
	out.Ctime = uSec
	out.Ctimensec = ns
	out.Atime = uSec
	out.Atimensec = ns
}

// --- Root Node (<mountpoint>/) ---

type mountRootNode struct {
	fs.Inode
	state *mountState
}

var (
	_ fs.NodeGetattrer = (*mountRootNode)(nil)
	_ fs.NodeReaddirer = (*mountRootNode)(nil)
	_ fs.NodeLookuper  = (*mountRootNode)(nil)
	_ fs.NodeStatfser  = (*mountRootNode)(nil)
)

func (n *mountRootNode) Getattr(ctx context.Context, fh fs.FileHandle, out *fuse.AttrOut) syscall.Errno {
	out.Mode = syscall.S_IFDIR | 0555
	out.Uid = n.state.uid
	out.Gid = n.state.gid
	out.Nlink = 4
	setAttrTimestamps(&out.Attr, n.state.mountTime.Unix(), int64(n.state.mountTime.Nanosecond()))
	out.SetTimeout(mountDynamicTimeout)
	return 0
}

func (n *mountRootNode) Statfs(ctx context.Context, out *fuse.StatfsOut) syscall.Errno {
	out.Bsize = 4096
	out.Frsize = 4096
	out.NameLen = 255
	out.Bfree = 0
	out.Bavail = 0
	out.Ffree = 0
	var totalBytes sql.NullInt64
	if err := n.state.db.QueryRowContext(ctx, `SELECT COALESCE(SUM(size), 0) FROM file_versions WHERE deleted = 0`).Scan(&totalBytes); err == nil && totalBytes.Int64 > 0 {
		out.Blocks = uint64((totalBytes.Int64 + 4095) / 4096)
	}
	return 0
}

func (n *mountRootNode) Readdir(ctx context.Context) (fs.DirStream, syscall.Errno) {
	entries := []fuse.DirEntry{
		{Name: "by-id", Mode: syscall.S_IFDIR},
		{Name: "by-date", Mode: syscall.S_IFDIR},
	}
	snaps, err := listMountSnapshots(ctx, n.state.db)
	if err != nil {
		return nil, syscall.EIO
	}
	if len(snaps) > 0 {
		entries = append(entries, fuse.DirEntry{Name: "latest", Mode: syscall.S_IFLNK})
	}
	return fs.NewListDirStream(entries), 0
}

func (n *mountRootNode) Lookup(ctx context.Context, name string, out *fuse.EntryOut) (*fs.Inode, syscall.Errno) {
	out.SetEntryTimeout(mountDynamicTimeout)
	out.SetAttrTimeout(mountDynamicTimeout)

	switch name {
	case "by-id":
		child := &mountByIDNode{state: n.state}
		out.Mode = syscall.S_IFDIR | 0555
		out.Uid = n.state.uid
		out.Gid = n.state.gid
		out.Nlink = 2
		setAttrTimestamps(&out.Attr, n.state.mountTime.Unix(), int64(n.state.mountTime.Nanosecond()))
		return n.NewInode(ctx, child, fs.StableAttr{Mode: syscall.S_IFDIR}), 0

	case "by-date":
		child := &mountByDateNode{state: n.state}
		out.Mode = syscall.S_IFDIR | 0555
		out.Uid = n.state.uid
		out.Gid = n.state.gid
		out.Nlink = 2
		setAttrTimestamps(&out.Attr, n.state.mountTime.Unix(), int64(n.state.mountTime.Nanosecond()))
		return n.NewInode(ctx, child, fs.StableAttr{Mode: syscall.S_IFDIR}), 0

	case "latest":
		snaps, err := listMountSnapshots(ctx, n.state.db)
		if err != nil {
			return nil, syscall.EIO
		}
		if len(snaps) == 0 {
			return nil, syscall.ENOENT
		}
		latest := snaps[len(snaps)-1]
		target := fmt.Sprintf("by-id/%d", latest.ID)
		child := &mountLatestSymlinkNode{state: n.state}
		out.Mode = syscall.S_IFLNK | 0777
		out.Uid = n.state.uid
		out.Gid = n.state.gid
		out.Nlink = 1
		out.Size = uint64(len(target))
		setAttrTimestamps(&out.Attr, latest.Timestamp.Unix(), int64(latest.Timestamp.Nanosecond()))
		return n.NewInode(ctx, child, fs.StableAttr{Mode: syscall.S_IFLNK}), 0

	default:
		return nil, syscall.ENOENT
	}
}

// --- Dynamic "latest" Symlink Node (<mountpoint>/latest -> by-id/<newest>) ---

type mountLatestSymlinkNode struct {
	fs.Inode
	state *mountState
}

var (
	_ fs.NodeGetattrer  = (*mountLatestSymlinkNode)(nil)
	_ fs.NodeReadlinker = (*mountLatestSymlinkNode)(nil)
)

func (n *mountLatestSymlinkNode) resolveLatest(ctx context.Context) (string, time.Time, syscall.Errno) {
	snaps, err := listMountSnapshots(ctx, n.state.db)
	if err != nil {
		return "", time.Time{}, syscall.EIO
	}
	if len(snaps) == 0 {
		return "", time.Time{}, syscall.ENOENT
	}
	latest := snaps[len(snaps)-1]
	return fmt.Sprintf("by-id/%d", latest.ID), latest.Timestamp, 0
}

func (n *mountLatestSymlinkNode) Getattr(ctx context.Context, fh fs.FileHandle, out *fuse.AttrOut) syscall.Errno {
	target, ts, errno := n.resolveLatest(ctx)
	if errno != 0 {
		return errno
	}
	out.Mode = syscall.S_IFLNK | 0777
	out.Uid = n.state.uid
	out.Gid = n.state.gid
	out.Nlink = 1
	out.Size = uint64(len(target))
	setAttrTimestamps(&out.Attr, ts.Unix(), int64(ts.Nanosecond()))
	out.SetTimeout(mountDynamicTimeout)
	return 0
}

func (n *mountLatestSymlinkNode) Readlink(ctx context.Context) ([]byte, syscall.Errno) {
	target, _, errno := n.resolveLatest(ctx)
	if errno != 0 {
		return nil, errno
	}
	return []byte(target), 0
}

// --- by-id/ Node (<mountpoint>/by-id/) ---

type mountByIDNode struct {
	fs.Inode
	state *mountState
}

var (
	_ fs.NodeGetattrer = (*mountByIDNode)(nil)
	_ fs.NodeReaddirer = (*mountByIDNode)(nil)
	_ fs.NodeLookuper  = (*mountByIDNode)(nil)
)

func (n *mountByIDNode) Getattr(ctx context.Context, fh fs.FileHandle, out *fuse.AttrOut) syscall.Errno {
	out.Mode = syscall.S_IFDIR | 0555
	out.Uid = n.state.uid
	out.Gid = n.state.gid
	out.Nlink = 2
	setAttrTimestamps(&out.Attr, n.state.mountTime.Unix(), int64(n.state.mountTime.Nanosecond()))
	out.SetTimeout(mountDynamicTimeout)
	return 0
}

func (n *mountByIDNode) Readdir(ctx context.Context) (fs.DirStream, syscall.Errno) {
	snaps, err := listMountSnapshots(ctx, n.state.db)
	if err != nil {
		return nil, syscall.EIO
	}
	entries := make([]fuse.DirEntry, 0, len(snaps))
	for _, s := range snaps {
		entries = append(entries, fuse.DirEntry{
			Name: strconv.FormatInt(s.ID, 10),
			Mode: syscall.S_IFDIR,
		})
	}
	return fs.NewListDirStream(entries), 0
}

func (n *mountByIDNode) Lookup(ctx context.Context, name string, out *fuse.EntryOut) (*fs.Inode, syscall.Errno) {
	backupID, err := strconv.ParseInt(name, 10, 64)
	if err != nil || backupID <= 0 {
		return nil, syscall.ENOENT
	}
	snap, err := getMountSnapshot(ctx, n.state.db, backupID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, syscall.ENOENT
	}
	if err != nil {
		return nil, syscall.EIO
	}

	snapState := n.state.getOrCreateSnapshot(snap.ID, snap.Timestamp)
	dirMeta := mountDirEntry{
		Name:      name,
		FullPath:  "/",
		Mtime:     snap.Timestamp.Unix(),
		MtimeNs:   int64(snap.Timestamp.Nanosecond()),
		UID:       n.state.uid,
		GID:       n.state.gid,
		Mode:      0555,
		Synthetic: true,
	}
	child := &mountDirNode{
		state: n.state,
		snap:  snapState,
		meta:  dirMeta,
	}
	child.fillAttr(&out.Attr)
	out.SetEntryTimeout(mountSnapshotTimeout)
	out.SetAttrTimeout(mountSnapshotTimeout)
	return n.NewInode(ctx, child, fs.StableAttr{Mode: syscall.S_IFDIR}), 0
}

// --- by-date/ Node (<mountpoint>/by-date/) ---

type mountByDateNode struct {
	fs.Inode
	state *mountState
}

var (
	_ fs.NodeGetattrer = (*mountByDateNode)(nil)
	_ fs.NodeReaddirer = (*mountByDateNode)(nil)
	_ fs.NodeLookuper  = (*mountByDateNode)(nil)
)

func (n *mountByDateNode) Getattr(ctx context.Context, fh fs.FileHandle, out *fuse.AttrOut) syscall.Errno {
	out.Mode = syscall.S_IFDIR | 0555
	out.Uid = n.state.uid
	out.Gid = n.state.gid
	out.Nlink = 2
	setAttrTimestamps(&out.Attr, n.state.mountTime.Unix(), int64(n.state.mountTime.Nanosecond()))
	out.SetTimeout(mountDynamicTimeout)
	return 0
}

func (n *mountByDateNode) Readdir(ctx context.Context) (fs.DirStream, syscall.Errno) {
	snaps, err := listMountSnapshots(ctx, n.state.db)
	if err != nil {
		return nil, syscall.EIO
	}
	entries := make([]fuse.DirEntry, 0, len(snaps))
	for _, s := range snaps {
		entries = append(entries, fuse.DirEntry{
			Name: s.DateName,
			Mode: syscall.S_IFLNK,
		})
	}
	return fs.NewListDirStream(entries), 0
}

func (n *mountByDateNode) Lookup(ctx context.Context, name string, out *fuse.EntryOut) (*fs.Inode, syscall.Errno) {
	snaps, err := listMountSnapshots(ctx, n.state.db)
	if err != nil {
		return nil, syscall.EIO
	}
	for _, s := range snaps {
		if s.DateName == name {
			target := fmt.Sprintf("../by-id/%d", s.ID)
			child := &mountSymlinkNode{
				target:  target,
				uid:     n.state.uid,
				gid:     n.state.gid,
				mtime:   s.Timestamp.Unix(),
				mtimeNs: int64(s.Timestamp.Nanosecond()),
			}
			child.fillAttr(&out.Attr)
			out.SetEntryTimeout(mountSnapshotTimeout)
			out.SetAttrTimeout(mountSnapshotTimeout)
			return n.NewInode(ctx, child, fs.StableAttr{Mode: syscall.S_IFLNK}), 0
		}
	}
	return nil, syscall.ENOENT
}

// --- Snapshot Directory Node (by-id/<id>/<dirPath>) ---

type mountDirNode struct {
	fs.Inode
	state *mountState
	snap  *mountSnapshotState
	meta  mountDirEntry
}

var (
	_ fs.NodeGetattrer = (*mountDirNode)(nil)
	_ fs.NodeReaddirer = (*mountDirNode)(nil)
	_ fs.NodeLookuper  = (*mountDirNode)(nil)
)

func (n *mountDirNode) fillAttr(out *fuse.Attr) {
	perm := n.meta.Mode & posixModeMask12
	if perm == 0 {
		perm = 0555
	}
	out.Mode = syscall.S_IFDIR | perm
	if n.meta.Synthetic {
		out.Uid = n.state.uid
		out.Gid = n.state.gid
	} else {
		out.Uid = n.meta.UID
		out.Gid = n.meta.GID
	}
	out.Nlink = 2
	setAttrTimestamps(out, n.meta.Mtime, n.meta.MtimeNs)
}

func (n *mountDirNode) Getattr(ctx context.Context, fh fs.FileHandle, out *fuse.AttrOut) syscall.Errno {
	n.fillAttr(&out.Attr)
	out.SetTimeout(mountSnapshotTimeout)
	return 0
}

func (n *mountDirNode) Readdir(ctx context.Context) (fs.DirStream, syscall.Errno) {
	childDirs, err := listMountChildDirs(ctx, n.state.db, n.snap.backupID, n.meta.FullPath, n.snap.snapTime)
	if err != nil {
		return nil, syscall.EIO
	}
	childFiles, err := listMountDirectFiles(ctx, n.state.db, n.snap.backupID, n.meta.FullPath)
	if err != nil {
		return nil, syscall.EIO
	}

	entries := make([]fuse.DirEntry, 0, len(childDirs)+len(childFiles))
	seen := make(map[string]struct{}, len(childDirs)+len(childFiles))
	for _, d := range childDirs {
		seen[d.Name] = struct{}{}
		entries = append(entries, fuse.DirEntry{
			Name: d.Name,
			Mode: syscall.S_IFDIR,
		})
	}
	for _, f := range childFiles {
		if _, dup := seen[f.Name]; dup {
			continue
		}
		mode := uint32(syscall.S_IFREG)
		if f.SymlinkTarget != "" {
			mode = syscall.S_IFLNK
		}
		entries = append(entries, fuse.DirEntry{
			Name: f.Name,
			Mode: mode,
		})
	}
	return fs.NewListDirStream(entries), 0
}

func (n *mountDirNode) Lookup(ctx context.Context, name string, out *fuse.EntryOut) (*fs.Inode, syscall.Errno) {
	res, err := lookupMountEntry(ctx, n.state.db, n.snap.backupID, n.meta.FullPath, name, n.snap.snapTime)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, syscall.ENOENT
	}
	if err != nil {
		return nil, syscall.EIO
	}

	out.SetEntryTimeout(mountSnapshotTimeout)
	out.SetAttrTimeout(mountSnapshotTimeout)

	if res.IsDir {
		child := &mountDirNode{
			state: n.state,
			snap:  n.snap,
			meta:  res.Dir,
		}
		child.fillAttr(&out.Attr)
		return n.NewInode(ctx, child, fs.StableAttr{Mode: syscall.S_IFDIR}), 0
	}

	fe := res.File
	if fe.SymlinkTarget != "" {
		child := &mountSymlinkNode{
			target:  fe.SymlinkTarget,
			uid:     fe.UID,
			gid:     fe.GID,
			mtime:   fe.Mtime,
			mtimeNs: fe.MtimeNs,
		}
		child.fillAttr(&out.Attr)
		return n.NewInode(ctx, child, fs.StableAttr{Mode: syscall.S_IFLNK}), 0
	}

	// Regular file: share a single *fs.Inode across hardlink peers within the same snapshot
	// so stat/os.SameFile/du/rsync -H see identical st_ino values without duplicating StableAttr.Ino.
	if fe.Dev != 0 && fe.Inode != 0 {
		hlKey := mountHardlinkKey{
			dev:       fe.Dev,
			inode:     fe.Inode,
			size:      fe.Size,
			plainHash: fe.PlainHash,
		}
		n.snap.hlMu.Lock()
		if existing, ok := n.snap.hardlinks[hlKey]; ok {
			n.snap.hlMu.Unlock()
			if fn, ok := existing.Operations().(*mountFileNode); ok {
				fn.fillAttr(&out.Attr)
			}
			return existing, 0
		}
		child := &mountFileNode{
			state: n.state,
			meta:  fe,
		}
		inode := n.NewInode(ctx, child, fs.StableAttr{Mode: syscall.S_IFREG})
		n.snap.hardlinks[hlKey] = inode
		n.snap.hlMu.Unlock()
		child.fillAttr(&out.Attr)
		return inode, 0
	}

	child := &mountFileNode{
		state: n.state,
		meta:  fe,
	}
	child.fillAttr(&out.Attr)
	return n.NewInode(ctx, child, fs.StableAttr{Mode: syscall.S_IFREG}), 0
}

// --- Static Symlink Node (by-date/* and backed-up symlinks) ---

type mountSymlinkNode struct {
	fs.Inode
	target  string
	uid     uint32
	gid     uint32
	mtime   int64
	mtimeNs int64
}

var (
	_ fs.NodeGetattrer  = (*mountSymlinkNode)(nil)
	_ fs.NodeReadlinker = (*mountSymlinkNode)(nil)
)

func (n *mountSymlinkNode) fillAttr(out *fuse.Attr) {
	out.Mode = syscall.S_IFLNK | 0777
	out.Uid = n.uid
	out.Gid = n.gid
	out.Nlink = 1
	out.Size = uint64(len(n.target))
	setAttrTimestamps(out, n.mtime, n.mtimeNs)
}

func (n *mountSymlinkNode) Getattr(ctx context.Context, fh fs.FileHandle, out *fuse.AttrOut) syscall.Errno {
	n.fillAttr(&out.Attr)
	out.SetTimeout(mountSnapshotTimeout)
	return 0
}

func (n *mountSymlinkNode) Readlink(ctx context.Context) ([]byte, syscall.Errno) {
	return []byte(n.target), 0
}

// --- Regular File Node (by-id/<id>/<filePath>) ---

type mountFileNode struct {
	fs.Inode
	state *mountState
	meta  mountFileEntry

	spansOnce sync.Once
	spans     []mountChunkSpan
	spansErr  error
}

var (
	_ fs.NodeGetattrer = (*mountFileNode)(nil)
	_ fs.NodeOpener    = (*mountFileNode)(nil)
	_ fs.NodeReader    = (*mountFileNode)(nil)
)

func (n *mountFileNode) fillAttr(out *fuse.Attr) {
	perm := n.meta.Mode & posixModeMask12
	if perm == 0 {
		perm = 0444
	}
	out.Mode = syscall.S_IFREG | perm
	out.Uid = n.meta.UID
	out.Gid = n.meta.GID
	out.Nlink = 1
	if n.meta.Size > 0 {
		out.Size = uint64(n.meta.Size)
		out.Blocks = (uint64(n.meta.Size) + 511) / 512
	}
	setAttrTimestamps(out, n.meta.Mtime, n.meta.MtimeNs)
}

func (n *mountFileNode) Getattr(ctx context.Context, fh fs.FileHandle, out *fuse.AttrOut) syscall.Errno {
	n.fillAttr(&out.Attr)
	out.SetTimeout(mountSnapshotTimeout)
	return 0
}

func (n *mountFileNode) ensureSpans(ctx context.Context) ([]mountChunkSpan, error) {
	n.spansOnce.Do(func() {
		if n.meta.Size == 0 {
			return
		}
		chunks, err := GetFileChunks(n.state.db, ctx, n.meta.VersionID)
		if err != nil {
			n.spansErr = err
			return
		}
		n.spans = buildMountChunkSpans(chunks, n.meta.Size, n.state.fallbackBlockSize)
	})
	return n.spans, n.spansErr
}

func (n *mountFileNode) Open(ctx context.Context, flags uint32) (fs.FileHandle, uint32, syscall.Errno) {
	if flags&(syscall.O_WRONLY|syscall.O_RDWR|syscall.O_APPEND|syscall.O_CREAT|syscall.O_TRUNC) != 0 {
		return nil, 0, syscall.EROFS
	}
	if _, err := n.ensureSpans(ctx); err != nil {
		if n.state.verbose {
			log.Printf("mount: failed to load chunk list for version %d (%s): %v", n.meta.VersionID, n.meta.Name, err)
		}
		return nil, 0, syscall.EIO
	}
	return nil, fuse.FOPEN_KEEP_CACHE, 0
}

func (n *mountFileNode) Read(ctx context.Context, fh fs.FileHandle, dest []byte, off int64) (fuse.ReadResult, syscall.Errno) {
	spans, err := n.ensureSpans(ctx)
	if err != nil {
		if n.state.verbose {
			log.Printf("mount: failed to load chunk list for version %d (%s): %v", n.meta.VersionID, n.meta.Name, err)
		}
		return nil, syscall.EIO
	}
	data, err := readFromChunkSpans(ctx, spans, n.meta.Size, n.state.cache, off, len(dest))
	if err != nil {
		if n.state.verbose {
			log.Printf("mount: read failed for version %d (%s) at offset %d: %v", n.meta.VersionID, n.meta.Name, off, err)
		}
		return nil, syscall.EIO
	}
	return fuse.ReadResultData(data), 0
}
