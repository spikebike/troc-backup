# Read-Only FUSE Snapshot Mount

`client mount` exposes every completed backup snapshot recorded in local `backup.db` as a standard read-only POSIX filesystem on Linux using pure-Go [`github.com/hanwen/go-fuse/v2`](https://github.com/hanwen/go-fuse) (`CGO_ENABLED=0`). Users can inspect, search, diff, and selectively copy historical files with `ls`, `grep`, `cp`, `rsync`, or a desktop file manager without restoring an entire tree first.

---

## Virtual Filesystem Layout

```text
<mountpoint>/
  by-id/
    1/<backed-up-paths...>
    2/<backed-up-paths...>
  by-date/
    2026-12-27T22-00-00_id2 -> ../by-id/2
  latest -> by-id/2
```

- **`by-id/<id>/`**: Point-in-time snapshot roots reconstructed lazily from `backup.db` as of backup `#id` (including empty directories, symlinks, hardlink groups, `uid`/`gid`, 12-bit POSIX `mode`, and nanosecond `mtime`/`mtime_ns`).
- **`by-date/<YYYY-MM-DDTHH-MM-SS>_id<id>`**: Relative symlinks (`../by-id/<id>`) formatted without colons so shell scripts, `PATH` tools, and SMB/file managers handle them cleanly. Appending `_id<id>` guarantees uniqueness even when two backups start within the same second.
- **`latest`**: Dynamic symlink resolving to `by-id/<newest_completed_id>` (omitted when zero completed backups exist).
- **Platform boundary**: The Linux FUSE server lives behind `//go:build linux` in `internal/client/mount_linux.go` (speaking `/dev/fuse` directly in pure Go, relying only on the system `fusermount3`/`fusermount` helper at mount/unmount time). Non-Linux builds compile `internal/client/mount_stub.go` (`//go:build !linux`), which returns `ErrMountUnsupported` with zero FUSE dependencies.

---

## Read Path: 4 MiB Chunks vs. 128 KiB Kernel FUSE Reads

The Linux kernel issues FUSE `Read(off, len)` requests in ~128 KiB pages (often concurrently via kernel readahead), whereas Troc stores compressed and encrypted 4 MiB chunks on the server. Without coalescing and caching, reading one 4 MiB chunk sequentially would download, verify, decrypt, and decompress it 32 times.

```text
Linux VFS / Kernel Readahead (concurrent 128 KiB Read(off) calls)
  │
  ▼
mountFileNode.Read ──► readFromChunkSpans (O(log N) binary search over mountChunkSpan)
                         │
                         ▼
                  mountChunkCache.GetChunk(hash_encrypted)
                    ├── LRU hit  ────────────────────────────────────────────► zero-copy subslice
                    └── LRU miss ──► singleflight.Group.Do(hash_encrypted)
                                       │ (1 flight shared by all concurrent waiters)
                                       ▼
                                     RPCClient.DownloadItems (pooled PQ-TLS /tbr/stream/2.0.0)
                                       │
                                       ▼
                                     Verify ciphertext BLAKE3 == hash_encrypted
                                       │
                                       ▼
                                     ChunkEncryptor.DecryptTo (XChaCha20-Poly1305)
                                       │
                                       ▼
                                     Pooled single-threaded zstd.Decoder (capped at maxChunkBytes)
                                       │
                                       ▼
                                     Store immutable []byte in bounded LRU ──► zero-copy subslice
```

Key design properties in `internal/client/mount_cache.go`:

- **Singleflight coalescing without caller-cancel poisoning**: All concurrent kernel readahead requests for the same uncached `hash_encrypted` share a single `singleflight.Group.Do` execution. The underlying RPC download derives its bounded timeout (`2m`) from the mount lifecycle context (`baseCtx`) rather than the first caller's individual FUSE request context, so an interrupted read from Caller A never aborts sibling waiters sharing the flight.
- **Immutable zero-copy buffers**: Once decompressed, a chunk's plaintext `[]byte` is never mutated or returned to a buffer pool. For the common case where a 128 KiB read lies strictly within one chunk, `readFromChunkSpans` returns a zero-copy subslice directly to `fuse.ReadResultData` (race-free under `-race` even if the LRU later evicts the entry, because Go's GC keeps the backing array alive until `go-fuse` finishes writing to `/dev/fuse`). Cross-chunk boundary reads assemble seamlessly across adjacent spans.
- **Bounded memory & decompression-bomb defense**: The LRU is bounded by `--cache-mb` (default `128` MiB; `--cache-mb 0` disables retention while preserving `singleflight` coalescing across concurrent readers). Keying by `hash_encrypted` automatically deduplicates cache hits across snapshots and hardlinks. Pooled single-threaded Zstandard decoders enforce `DefaultMaxDecompressedChunkBytes` (64 MiB, or larger if `crypto.block_size_bytes` exceeds it) to block decompression bombs.
- **Kernel page-cache reuse**: `mountFileNode.Open` returns `fuse.FOPEN_KEEP_CACHE` because historical snapshot file contents are immutable.

---

## Exact Plaintext Chunk Offset Math (`file_blobs.plain_size`)

`file_blobs.size` records the **ciphertext** byte length (post-compression payload + 40-byte XChaCha20-Poly1305 nonce and Poly1305 tag), not the uncompressed plaintext chunk length. If a user changes `crypto.block_size_bytes` between backups (or mixes compressed and uncompressed chunks), dividing `offset / blockSize` would seek to the wrong chunk.

To guarantee exact random-access `ReadAt` / `Seek` math across any block size:

1. `file_blobs` (`internal/db/client_db.go`) includes `plain_size INTEGER NOT NULL DEFAULT 0`.
2. `CryptoPool.processChunk` (`internal/client/worker.go`) records `ChunkArchive.PlainSize = len(rawChunk)` (including the all-zero sparse-chunk fast path `z.rawLen`), persisted by `StateManager` via `insertFileBlob` (`internal/client/state_manager.go`, `internal/client/queries.go`) and scanned by `GetFileChunks` into `FileChunkRef.PlainSize`.
3. On first `Open`/`Read`, `mountFileNode` builds an immutable cumulative slice of `mountChunkSpan{start, end, hash, compressed}` (`buildMountChunkSpans`) once via `sync.Once`, falling back to `FallbackBlockSize` (default 4 MiB) only if a synthetic row has `plain_size == 0`. Random-access reads locate the starting chunk in `O(log N)` via `sort.Search`.

---

## Lazy Indexed SQLite Tree & `O(K log D)` Ancestor Skip-Seek

To mount multi-million-file manifests instantaneously (`<50 ms`) without loading `backup.db` into memory, `internal/client/mount_tree.go` resolves directory entries lazily on `Readdir` and `Lookup`.

### Synthesizing Intermediate Ancestor Directories
When a user backs up `/home/alice/Documents`, `directories.full_path` stores `/home/alice/Documents` and its subdirectories — **not** `/`, `/home`, or `/home/alice`. Navigating `<mountpoint>/by-id/1/home/alice/Documents` therefore requires synthesizing `/`, `/home`, and `/home/alice` dynamically.

A naive range scan over `directories.full_path` under `/home/` would inspect every descendant subdirectory just to discover that `alice` is the only direct child. Instead, `listMountChildDirs` performs **B-tree skip-seek iteration** over the `UNIQUE(full_path)` index in `O(K log D)` queries (where `K` is the number of direct child directories and `D` is total directories):

1. Query the first live directory (`backup_id <= N` and `deleted = 0`) in `[cursor, upper)` ordered by `d.full_path ASC LIMIT 1`.
2. Extract the first path component `childName` after `prefix` and resolve its exact `directory_backups` metadata (or synthesize a read-only `0555` ancestor directory if it has no direct row).
3. Advance `cursor` safely across ASCII ordering around `'/'` (`0x2F`):
   - Characters `'-'` (`0x2D`) and `'.'` (`0x2E`) sort **before** `'/'`, while `'0'` (`0x30`) sorts **after** `'/'`.
   - If the matched row was an exact child (e.g. `/work/app`), advance `cursor` to `/work/app\x01` so siblings such as `/work/app-old` and `/work/app.bak` are never skipped.
   - Once a match falls inside `/work/app/...`, all siblings in `("/work/app", "/work/app/")` have already been visited, so `cursor` jumps straight to `/work/app0` (`'/' + 1 == '0'`), skipping the entire subtree in a single B-tree seek.

Direct files in `dirPath` are fetched with a single indexed query on `directories(full_path)` + `files(dir_id, filename)` picking each file's latest `file_versions` row with `backup_id <= N` and `deleted = 0`.

---

## Read-Only WAL Coexistence & Live Snapshot Visibility

`client mount` is designed to stay mounted while scheduled `cron`/`systemd` `client backup` runs execute:

- **No exclusive run lock**: Unlike mutating commands (`backup`, `prune`, `reset`), `client mount` does **not** acquire `<sqlite_path>.lock`.
- **WAL-safe read-only handle (`db.OpenClientDBReadOnly`)**: Verifies `backup.db` already exists (never creating an empty file), then opens SQLite with `PRAGMA query_only(ON)` and `busy_timeout(5000)` (falling back to `mode=ro` only on read-only media/directories). Using `query_only(ON)` rather than `SQLITE_OPEN_READONLY` first allows SQLite to map the `-shm` index file normally so concurrent `client backup` writers can write and checkpoint WAL freely while `client mount` is strictly prevented from mutating any table.
- **Atomic snapshot publication**: Snapshot queries filter `WHERE status != 'running'`, hiding in-flight backups until they commit `completed` (or `completed_with_errors`). Top-level virtual nodes (`<mountpoint>`, `by-id/`, `by-date/`, `latest`) use a 1-second entry/attribute TTL so newly completed backups appear live without remounting, while immutable historical snapshot subtrees under `by-id/<N>/...` use a 30-second TTL.

---

## Hardlink Inodes, Security Isolation & Unmount Lifecycle

- **Hardlink inode sharing**: Within each snapshot, `mountSnapshotState` maintains a mutex-guarded `hardlinks` map keyed by `(dev, inode, size, hash_plain)` for regular files with non-zero `(dev, inode)`. Returning the existing `*fs.Inode` on subsequent `Lookup` calls gives hardlinked paths across directories the exact same kernel `st_ino` (`os.SameFile`, `du`, `rsync -H`, `tar`) while avoiding `go-fuse/v2`'s panic on duplicate `StableAttr.Ino` across distinct `InodeEmbedder` objects.
- **Strict read-only & permission isolation**:
  - Mounts with `-o ro` so the Linux VFS rejects all mutating syscalls (`write`, `unlink`, `mkdir`, `chmod`, `chown`, `rename`) with `EROFS`, and `Open` independently rejects write flags with `EROFS`.
  - By default (`--allow-other` off), FUSE enforces single-user kernel isolation restricted to the mounting UID while still letting the owner read backups taken on another machine with a different numeric UID (and displaying exact recorded `uid`/`gid`/`mode`/`mtime_ns` in `stat`).
  - Passing `--allow-other` automatically appends `default_permissions` so the kernel enforces recorded POSIX `uid`/`gid`/`mode` bits across local users, preventing other users from reading `0600` private files.
- **Clean unmount**: Handles both `SIGINT`/`SIGTERM` (canceling the mount context, closing pooled decoders/streams/SQLite, and calling `server.Unmount()` with bounded retry and lazy `fusermount3 -u -z` / `MNT_DETACH` fallback if `EBUSY`) and external `fusermount3 -u <mountpoint>` cleanly.

---

## Implementation Map

| File | Responsibility |
| --- | --- |
| `internal/db/client_db.go` | `file_blobs.plain_size` schema column and `OpenClientDBReadOnly` WAL-safe read-only opener |
| `internal/client/worker.go`, `state_manager.go`, `queries.go` | Recording `ChunkArchive.PlainSize` during backup and scanning `FileChunkRef.PlainSize` in `GetFileChunks` |
| `internal/client/mount_cache.go` | `buildMountChunkSpans`, `readFromChunkSpans`, and `mountChunkCache` (bounded LRU + `singleflight` + BLAKE3/AEAD/Zstd verification) |
| `internal/client/mount_tree.go` | `MountOptions`, `ErrMountUnsupported`, snapshot listing (`status != 'running'`), and `O(K log D)` lazy SQLite tree queries |
| `internal/client/mount_linux.go` | `//go:build linux` pure-Go `go-fuse/v2` virtual tree (`by-id/`, `by-date/`, `latest`), hardlink inode sharing, `Statfs`, and signal/unmount lifecycle |
| `internal/client/mount_stub.go` | `//go:build !linux` zero-dependency stub returning `ErrMountUnsupported` |
| `cmd/client/main.go` | `client mount [--cache-mb 128] [--allow-other] [-v] <mountpoint>` CLI wiring and upfront validation |
| `internal/client/mount_test.go`, `mount_linux_test.go`, `cmd/client/flags_test.go` | Unit tests (32-way concurrent `singleflight`, LRU eviction, Zstd bomb cap, mixed block sizes, ASCII skip-seek) and real `/dev/fuse` Linux E2E tests |

See [CLIENT_COMMANDS.md](CLIENT_COMMANDS.md#mount) for full CLI usage and flags.
