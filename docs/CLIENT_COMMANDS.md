# Client Commands

```
Usage: client [options] <command> [args...]

Options:
  -config string         Path to the client configuration file (default "client.yaml")
  -db string             Path to the local SQLite database (default "backup.db"; overrides sqlite_path in client.yaml when passed explicitly)
  -mnemonic string       Override 24-word recovery mnemonic (useful for bare-metal recover)
  -host string           Optional host name for hierarchical group key derivation (used with -mnemonic)
  -host-key string       Override 64-char hex derived per-host key (for provisioned managed hosts)
  -server string         Override server address (host:port or multiaddr, useful for bare-metal recover)
  -server-key string     Override expected server ECDSA P-384 public key hex
  -server-pq-key string  Override expected server ML-DSA-87 fingerprint hex
  -low-priority          Mark outgoing TCP/QUIC packets with low-priority DSCP CS1 (0x20) for Wi-Fi WMM / router SQM (overrides server.low_priority_dscp)
  -limit-upload string   Max client upload rate (KiB/s integer or unit like 500K, 5M, 10Mbps; 0 = unlimited; overrides server.max_upload_kbps; also accepted after backup/prune)
  -limit-download string Max client download rate (KiB/s integer or unit like 500K, 10M, 20Mbps; 0 = unlimited; overrides server.max_download_kbps; also accepted after restore/mount/check/recover)
  -v                     Verbose output: once-a-minute backup progress totals (use -vv or -v -v for per-file logging)
  -vv                    Extra verbose output: per-file and per-batch pipeline logging (same as -v -v)
  -wait-lock duration    Maximum time to wait for an active backup/prune/reset lock on backup.db (e.g. 5m, 30s; default 0 = fail immediately)
  -fake-upload           Simulate upload without connecting to server
```

---

## Bare-Metal Recovery & First-Time Setup (`client init`)

Because the TBR server is zero-knowledge (it never sees filenames, directory names, or plaintext data), onboarding a new machine **or** recovering a lost laptop requires **only** the `client` binary, your **24-word recovery phrase**, and your server's address (`host:port`, `libp2p` multiaddr, or bare `PeerID` handle):

```bash
# 1. Interactive setup or bare-metal recovery (prompts for mnemonic & server address,
#    displays server P-384 + ML-DSA-87 keys for SSH-style confirmation & pinning):
./client init

# Or non-interactive (plain host:port):
./client init -server "backup.example.com:8080" -mnemonic "word1 word2 ... word24"

# Or resolve a bare server PeerID via DHT:
./client init -server "QmServerPeerID..." \
  -bootstrap "/dns4/boot.example.org/udp/4001/quic-v1/p2p/QmBootID..." \
  -protocol-prefix "/tbr/kad/1.0.0" \
  -mnemonic "word1 word2 ... word24"
```

What `client init` does automatically:
- **Pins the server's P-384 and ML-DSA-87 keys** into `client.yaml` (mode `0600`) after you confirm them, enforcing strict zero-downgrade verification on all future commands.
- **If the server recognizes your key and has a previous backup:** automatically downloads, MAC-verifies, and extracts your `backup.db` (and merges `backup_directories` / `shared_key` from your recovered `client.yaml`).
- **If the server recognizes your key with no prior backups:** confirms you are authorized and ready to run `client backup`.
- **If the server does not recognize your key yet:** registers your client in the server's SQLite database as **`pending`** so the server admin can approve it via `client listclients` and `client updateclient <id> trusted [--max=GB]`.

Once `backup.db` is recovered, browse and restore files:

```bash
# 2. List available backup snapshots (offline, reads backup.db):
./client backup --list

# 3. Browse directories and files in the latest backup (or a specific snapshot with -b):
./client ls
./client ls -b 3 /home/alice/docs
./client ls -a   # include deleted files

# 4. Inspect all historical versions of a specific file (offline):
./client history /home/alice/docs/report.pdf

# 5. Restore a file or directory (latest or from a specific backup ID -b):
./client restore /home/alice/docs ./restored_docs
./client restore -b 3 /home/alice/docs/report.pdf ./restored_v3

# 6. Or browse all snapshots directly as a read-only FUSE filesystem (Linux):
mkdir -p /mnt/troc
./client mount /mnt/troc
```

---

## Commands

### init
```
client init [-server <addr_or_peerID>] [-host <hostname>] [-mnemonic "<24 words>"] [-standalone] [-host-key <hex>] [-shared-key <hex>] [-server-pq-key <hex>] [-bootstrap <multiaddr>] [-protocol-prefix <prefix>] [-config client.yaml] [-db backup.db] [-yes]
```
Guided first-time setup and bare-metal recovery wizard (pass `-yes` for non-interactive quick setup). Accepts a plain `host:port`, full `libp2p` multiaddr, or bare `PeerID` (resolved via DHT).
- **Guided prompts (interactive default):** Walks new users through zero-knowledge key safety (with a 2-word recovery phrase confirmation check), **Group / cross-host deduplication vs. Standalone isolation** pros/cons, default `backup_directories`, automatic cache exclusions (`CACHEDIR.TAG`, `.nobackup`, and desktop browser cache globs), Zstandard compression, and GFS version retention.
- **Default (hierarchical per-host keys):** Derives and writes ONLY that host's `host_key` + group `crypto.shared_key` into `client.yaml` (mode `0600`, never storing the 24-word phrase on disk), pins the server's P-384 and ML-DSA-87 keys, checks authorization (auto-registering unknown hosts as `pending`), and automatically restores `backup.db` and prior settings if a recovery bundle exists on the server.
- Pass **`-standalone`** if you explicitly want legacy raw-mnemonic mode (storing `mnemonic:` directly in `client.yaml` without per-host derivation).

### provision
```
client provision -host <hostname> [-out host.yaml] [-mnemonic "<24 words>"] [-server <addr>] [-server-key <hex>] [-server-pq-key <hex>]
```
Offline fleet provisioning command for managing 1..N hosts under a single **Group/Fleet Root Mnemonic** (kept strictly in the admin's vault). Deterministically derives a unique, one-way 256-bit `host_key` (producing a distinct P-384 + `ML-DSA-87` identity and private `backup.db` `MasterKey`) plus the group's shared deduplication key (`crypto.shared_key`).
- All hosts under the same Group Mnemonic deduplicate identical chunks with each other, while no host can impersonate another host, read another host's `backup.db`, or download another host's private blobs (`blob_owners` isolation).
- Any compromised host can be cryptographically revoked individually via `client updateclient <id> blocked` without affecting the rest of the group.
- A single TBR server supports an arbitrary number of independent Group Mnemonics (and standalone 1-host mnemonics for full privacy).
- If `-out <path>` is passed, writes a ready-to-deploy `0600` `client.yaml` (inheriting `server.*` from your local `client.yaml` when present) without ever writing the Group Mnemonic into the file.

### backup
```
client backup [-v|-vv] [-x|--one-file-system] [--wait-lock 5m] [--exclude path] [--pre-hook cmd] [--post-hook cmd] [--on-error-hook cmd] [--finally-hook cmd] [--no-hooks] <dir1> [dir2] ...
client backup --stdin [--stdin-filename <name_or_path>] [--seal]
client backup --seal [dir1 dir2 ...]
client backup --dry-run [-x|--one-file-system] [--stdin [--stdin-filename name]] [dir1 dir2 ...]
client backup --list
```
Scan the specified directories (or `backup_directories` from `client.yaml`), encrypt new/changed files, and upload them to the server over `/tbr/stream/2.0.0`. Mutating runs (`backup`, `prune`, and `reset`) acquire an exclusive kernel `flock(2)` on `<sqlite_path>.lock` (mode `0600`) so overlapping `cron` / `systemd` triggers never collide on `backup.db` (if a process crashes or is killed, the kernel releases the lock automatically, while read-only commands such as `ls`, `diff`, `history`, `churn`, `verify`, `check`, `--dry-run`, and `--list` remain non-blocking). At the end of every backup, the client automatically uploads a MAC-authenticated, encrypted `tar.zst` bundle of `backup.db` and `client.yaml` as a special recovery blob.

- `--wait-lock <duration>` (e.g. `5m`, `30s`): wait up to `<duration>` for another active `backup`/`prune`/`reset` process to finish instead of exiting immediately (default `0`).

- `-x`, `--one-file-system`: stay on each backup root's filesystem (`st_dev`) and skip subdirectories or bind-mounted files located on different mounted filesystems (e.g. `/proc`, `/sys`, `/dev`, `/run`, NFS/SMB mounts, USB drives, or separate partitions unless also passed explicitly as a backup root). Overrides `one_file_system` in `client.yaml` for this run; skipped mountpoints are preserved in `backup.db` rather than marked deleted.
- `--exclude <pattern>`: exclude a path or glob pattern (repeatable, e.g., `client backup ~ --exclude ~/models --exclude '**/.cache' --exclude '*.tmp'`). Supports `~`, absolute paths, root-relative paths, basename globs (`*.tmp`), and recursive `**` globs (`**/CacheStorage`, `**/storage/default/*/cache`). Explicit CLI directories also automatically inherit global `excludes:`, matching per-directory `excludes:`, and per-directory `one_file_system:` settings configured in `client.yaml`.
- `--pre-hook <cmd>` / `--post-hook <cmd>` / `--on-error-hook <cmd>` / `--finally-hook <cmd>`: repeatable shell commands appended to the corresponding `hooks:` lists in `client.yaml` (see [CLIENT_CONFIG.md](CLIENT_CONFIG.md#hooks)). `pre_backup` hooks run after acquiring `<sqlite_path>.lock` and before dialing the server; failing a `pre_backup` hook aborts the backup by default and runs `on_error` + `finally`. `--dry-run` and `--list` skip hooks automatically.
- `--no-hooks`: skip all configured pre/post/on_error/finally hooks for this backup run.
- `--stdin`: stream backup data directly from standard input through the parallel Zstd + convergent `XChaCha20-Poly1305` + BLAKE3 upload pipeline with zero local scratch disk (ideal for `pg_dump`, `mysqldump`, or `zfs send` pipes). Use `set -o pipefail` in scripts so upstream command failures propagate; if `stdin` errors or is interrupted (`Ctrl+C`), the uncommitted snapshot is rolled back cleanly. Virtual `--stdin` entries (`is_stdin = 1`) are protected from false deletion during subsequent filesystem crawls, while `client ls`, `history`, `diff`, `check`, `restore`, `mount`, and GFS `prune` work identically.
- `--stdin-filename <name_or_path>`: virtual path recorded in `backup.db` for `--stdin` (mode `0600`). Omitting it stores `/stdin/stdin`; relative names (e.g. `postgres/mydb.sql`) are stored under `/stdin/` (`/stdin/postgres/mydb.sql`); absolute paths (e.g. `/var/backups/mydb.sql`) are stored verbatim. Reusing the same `--stdin-filename` across runs appends versions to the same file so GFS `client prune` and 4 MiB chunk deduplication apply automatically.
- `-v`: print a once-a-minute progress line with elapsed runtime, directories/files walked, backup size, changed files/bytes (churn), files queued for encryption and upload, and files/bytes uploaded, plus a Top 10 Churn Directories summary (by changed files and by bytes) and skipped cache-directory count at completion. On incremental runs of previously backed-up directories, prints `Progress percentages based on previous backup (...)` and includes directory/file completion percentages.
- `-vv` (or `-v -v`): includes the once-a-minute progress line plus detailed per-file and per-batch pipeline logging.
- `--seal`: immediately seal the server's active partial open shard after backup completes so the new data is erasure-coded and pushed off-site right away instead of waiting to fill a full shard or hit the server's `storage.seal_idle_minutes` auto-seal timer.
- `--dry-run`: runs the full crawler, compression, and convergent encryption pipeline and sends read-only `OfferItems` probes (`size=0`) to the server, reporting total files/size found, unchanged, new, changed, deleted, deduplicated, needing-upload counts/sizes, skipped cache directories, and Top 10 Churn Directories — without uploading any data or modifying `backup.db` or server state.
- `--list` (offline): shows all previous backups with their IDs, timestamps, and file counts.

### recover
```
client [options] recover [--list] [--version N] [--hash prefix] [destination_dir]
```
Download a special recovery blob for this client's identity from the server, verify its 64-byte keyed BLAKE3 MAC, decrypt it with the host's `MasterKey`, and extract `backup.db` and `client.yaml` into `destination_dir` (default `~/recovered`). Can be run without an existing `client.yaml` by passing `-server`, `-server-key`, `-server-pq-key`, `-mnemonic`, and `-host`.
- `--list`: list all historical recovery bundles available on the server (newest first) along with each bundle's `backup.db` modification timestamp, size, and hash.
- `--version <N>`: extract the Nth newest recovery bundle (`1` = newest, `2` = previous, etc.) — useful for rolling back to a clean pre-ransomware or pre-corruption `backup.db`.
- `--hash <prefix>`: extract a specific recovery bundle matching a hash prefix from `--list`.

### ls
```
client ls [-b backup_id] [-a] [--pinned] [path_prefix]
```
List backed-up files recorded in local `backup.db` (**offline** — no server connection required), showing each file's latest Backup ID, version count, size, modification time, active/deleted/pinned status, and full path.
- `-b <id>`: list files as they existed at backup `#id`.
- `-a`: include deleted files when listing the latest state.
- `--pinned`: show only pinned files (automatically includes deleted pinned files).
- `path_prefix`: optional substring/directory filter (e.g., `/home/alice/docs`).

### diff
```
client diff [-m|--metadata] [-q] [-v] [backup_id1 [backup_id2]] [path_prefix]
```
Compare two point-in-time backup snapshots recorded in local `backup.db` (**offline** — no server connection required), reporting added (`+`), removed (`-`), content/type-modified (`M`), and optional metadata-updated (`U`) files and directories along with added/removed/net byte deltas.
- With **no backup IDs** (`client diff` or `client diff ~/docs`): compares the **previous backup → latest backup**.
- With **one backup ID** (`client diff 3` or `client diff 3 ~/docs`): compares **backup `#3` → latest backup**.
- With **two backup IDs** (`client diff 2 5 [path_prefix]`, or `latest` as the second ID): compares **backup `#2` → backup `#5`**.
- `-m`, `--metadata`: also list metadata-only updates (`chmod` mode, `uid:gid`, or `mtime` changes on files/directories with identical content).
- `-q`: print summary counts and size delta only.
- `-v`: list all differing entries without truncating large diff lists.

### check
```
client check [-b backup_id | --latest] [--sample 5% | --read-data] [-q] [-v]
```
Audit local `backup.db` structural/foreign-key integrity and verify against the remote server that every referenced encrypted chunk is present and actively owned by this client, plus report how many special recovery bundles exist on the server. Exits with status `1` if any SQLite, manifest, missing-blob, or chunk-verification error is detected.
- **Default (fast inventory mode):** Checks all retained backups against the server's `ListAllItems` inventory in seconds without downloading chunk payloads.
- `--sample <pct>` (e.g. `5%` or `10`): cryptographically samples that percentage of unique referenced chunks (`crypto/rand`), streams them over pooled keep-alive PQ-TLS `/tbr/stream/2.0.0`, and verifies ciphertext BLAKE3, `XChaCha20-Poly1305` AEAD tags, convergent 24-byte keyed nonces, and memory-capped Zstandard decompression in memory without writing to disk.
- `--read-data`: downloads, decrypts, decompresses, and verifies **100%** of unique referenced chunks once, and cross-checks every file version's reconstructed plaintext byte size (plus single-chunk whole-file `hash_plain` BLAKE3).
- `-b <id>` / `--latest`: scope the check to a specific backup snapshot (or the newest backup) instead of all retained versions.
- `-q` / `-v`: summary-only output (`-q`) or list all detected issues without truncation (`-v`).

### verify
```
client verify [-b backup_id] [-v] [-q] <dir>
client verify <backup_id> <dir> [-v] [-q]
client verify [-b backup_id] <backed_up_dir> <local_dir> [-v] [-q]
```
Compare a backup snapshot recorded in local `backup.db` against a directory on disk (**offline** — no server connection required) using full-file BLAKE3 content checksums. Reports counts of **Identical**, **Missing**, **Changed**, and **Extra** (local-only) files, lists missing/changed paths (use `-q` for summary counts only, or `-v` to list all diffs including extra files), and exits with status `1` if any backed-up files are missing or changed.
- `-b <id>` (or positional `<backup_id>`): compare against a specific backup snapshot (defaults to the latest backup).
- `<backed_up_dir> <local_dir>`: compare a backed-up directory tree against a different local directory (for example, to verify a restored folder after `client restore`).

### history
```
client history <file> [file2 ...]
```
List all backed-up versions of a specific file from local `backup.db` (**offline** — no server connection required), showing Version ID, Backup ID, date, size, and plaintext hash.

### churn
```
client churn [--days 30] [--top 15] [path_prefix]
```
Analyze local `backup.db` (**offline** — no server connection required) to identify which directories generated the most file versions and versioned bytes over recent backups. Useful for spotting browser/app cache directories (such as Chrome `CacheStorage`, `Code Cache`, or Firefox site caches) that cause unnecessary upload churn and server garbage collection.
- `--days <N>`: inspect backups started within the last `N` days (default `30`; set `0` to scan all recorded history).
- `--top <N>`: number of top directories to show in each table (default `15`).
- `path_prefix`: optional directory prefix or substring filter (supports `~`).

### restore
```
client restore [-b backup_id] [--preserve-suid] [--include pattern] [--exclude pattern] <file_or_dir> [destination_dir]
client restore --stdout [-b backup_id] <file>
```
Restore a file or directory tree (including empty directories and hardlink groups) from the server over pooled keep-alive PQ-TLS `/tbr/stream/2.0.0` streams using concurrent file workers and pooled read/decrypt/decompress buffers. Defaults to the newest backup (`-b 0`) and writes decrypted files into `destination_dir` (default `restored_files`), strictly confined inside `destination_dir` to prevent path traversal. Multi-linked POSIX hardlink groups (`dev`/`inode`) are downloaded, verified, and written once and then linked via `os.Link` inside `destination_dir` (preserving link counts and disk space, with automatic copy fallback if the destination filesystem does not support hardlinks). Directory restores run in two phases: directories are created first with `0700` owner-only permissions while files and hardlinks are restored, and then directory ownership (`uid`/`gid`), nanosecond modification times (`mtime`/`mtime_ns`), and final 12-bit POSIX permissions (`mode`, including `0700` private, `0500` read-only, `1777`/`1755` sticky, and `2775`/`2770` setgid shared-group directories) are applied bottom-up from deepest child to root. Each file chunk is verified against its ciphertext BLAKE3 hash and conditionally decompressed according to its recorded `file_blobs.compressed` flag (supporting mixed compressed and uncompressed backups). Before keeping any restored file, the client verifies the reconstructed whole-file plaintext BLAKE3 checksum (`hash_plain`) and exact byte size against `backup.db` (removing any partial/corrupt output on mismatch), applies ownership before permissions (`Chown` → `Chtimes` → `Chmod`), and exits with status `1` if any file fails to restore or verify.
- `--stdout`: stream a single regular file directly to standard output with zero local disk writes (for example `client restore --stdout /stdin/postgres/mydb.sql | psql mydb`, or shorthand `client restore --stdout postgres/mydb.sql | psql mydb`). All diagnostic logs go to `stderr` so `stdout` carries pure file bytes, and whole-stream BLAKE3 `hash_plain` and exact byte length are verified at EOF (exiting `1` on mismatch).
- `--include <pattern>`: restore only files/directories matching `<pattern>` (repeatable; supports basename globs like `'*.pdf'`, recursive globs like `'**/src/*.go'`, target-relative paths like `'docs'`, and `~` / absolute paths). Only ancestor directories of matched files (with their recorded directory permissions and `mtime`s) and explicitly matched directories are created.
- `--exclude <pattern>`: skip any files or directories matching `<pattern>` (repeatable; e.g. `--exclude '*.iso' --exclude '**/node_modules'`). `--exclude` always takes precedence over `--include`.
- `--preserve-suid`: restore `setuid` (`04000`) and `setgid` (`02000`) bits on regular files when running as non-root and ownership matches. By default (following Borg/Restic/`tar` hardening), sticky bits (`01000`) and directory `setgid` (`02000`) are restored whenever ownership matches, while regular-file `setuid`/`setgid` bits are restored automatically only when running as `root` *after* `chown` succeeds (and are always stripped if `chown` fails).

### mount
```
client mount [--cache-mb 128] [--allow-other] [-v] <mountpoint>
```
Mount a read-only FUSE filesystem at `<mountpoint>` (Linux, pure-Go `/dev/fuse` with `CGO_ENABLED=0` and `fusermount3`/`fusermount`) to browse and read historical snapshots with standard tools (`ls`, `cp`, `grep`, `diff`, `rsync`, or a desktop file manager):

```text
<mountpoint>/
  by-id/
    1/<backed-up-paths...>
    2/<backed-up-paths...>
  by-date/
    2026-12-27T22-00-00_id2 -> ../by-id/2
  latest -> by-id/2
```

- **Instant mount & lazy SQLite queries:** Direct directory children and intermediate ancestor prefixes are queried lazily from `backup.db` via indexed B-tree lookups rather than loading the manifest into RAM.
- **Bounded chunk LRU + `singleflight` coalescing:** Kernel 128 KiB FUSE reads and readahead against 4 MiB encrypted chunks are coalesced via `singleflight` (1 RPC download + ciphertext BLAKE3 check + `XChaCha20-Poly1305` decryption + memory-capped Zstandard decompression per chunk) and cached in a bounded LRU keyed by `hash_encrypted`.
- **Exact random-access seeks & hardlink inodes:** Per-chunk plaintext lengths (`file_blobs.plain_size`) guarantee exact random-access `ReadAt` offsets even if `crypto.block_size_bytes` changes between backups, and hardlinked peers within a snapshot share identical FUSE inodes (`st_ino`).
- **Live WAL coexistence with scheduled backups:** Opens `backup.db` read-only (`PRAGMA query_only = ON`) without acquiring `<sqlite_path>.lock`, so `client backup` can run concurrently; in-flight (`running`) backups stay hidden until completed, after which they appear live under `by-id/`, `by-date/`, and `latest`.
- `--cache-mb <N>`: maximum in-memory LRU cache size in MiB for decompressed chunks (default `128`; `0` disables retention while preserving `singleflight` coalescing).
- `--allow-other`: allow other local OS users to access the mount (requires `user_allow_other` in `/etc/fuse.conf` when non-root; automatically enables kernel `default_permissions` so POSIX `uid`/`gid`/`mode` bits protect private files). By default, FUSE enforces single-user kernel isolation restricted to the mounting user.
- **Clean unmount:** Press `Ctrl+C` (`SIGINT`/`SIGTERM`) or run `fusermount3 -u <mountpoint>` from another terminal.

See [FUSE_MOUNT.md](FUSE_MOUNT.md) for architecture, lazy B-tree indexing, and chunk LRU / `singleflight` caching internals.

### status
```
client status [--offline]
```
Display local `backup.db` manifest totals (completed backups, active files, retained deleted files, total retained deduplicated encrypted storage, and **pinned storage**) alongside server runtime metrics and P2P swarm state: uptime, peer counts (trusted vs required for full replication, plus adopting and rejected counts), sealed shard replication breakdown (fully replicated, partially replicated, and awaiting peers), partial open shard fill level (`queued / target` with remaining bytes and idle/max-age auto-seal countdown), and hosted peer shard count.
- `--offline`: display only the local `backup.db` manifest and pinned storage summary without connecting to the server (no admin credentials or network connection required).

### pin / unpin
```
client pin [--all-versions] <path> [path2 ...]
client pin --list
client unpin <path> [path2 ...]
```
Protect specific backed-up files or directories in local `backup.db` from `client prune` (and `auto_prune: true`) garbage collection — even after you delete those files/directories from your local disk and `retention.keep_deleted_days` has elapsed. Because Troc tracks retention per file and per directory rather than per opaque whole-machine snapshot, pinning a deleted directory retains **only** that directory's chunks on the server with zero collateral storage bloat from unrelated files in the same backup.
- **Works before or after local deletion:** Pin a directory before running `rm -rf`, or any time afterward before `client prune` expires it.
- **Default (`latest` mode):** Exempts `<path>` (and all subdirectories/files beneath it, including empty directories) from `keep_deleted_days` expiration and retains at least the latest pre-deletion version of every file forever while allowing older intermediate edits to age under normal GFS rules.
- `--all-versions`: exempts `<path>` from both `keep_deleted_days` and GFS version aging, retaining **every** historical version forever.
- `--list` (`-l`): offline table of all pinned paths showing mode (`latest` / `all-versions`), state (`active` / `deleted`), matched files, pinned versions, logical size, deduplicated encrypted storage, and global `Total Pinned` summary.
- **Seamless restore:** Restoring a deleted-and-pinned file or directory (`client restore ~/old-project ./restored` or `client restore --stdout ~/old-project/file`) works directly without needing `-b <backup_id>`, while restoring a live parent directory (`client restore ~ ./restored`) still restores only currently active files.
- `unpin <path>`: removes pin protection so standard GFS and `keep_deleted_days` retention resume on the next `client prune`.

### prune
```
client prune [--dry-run] [--keep-all] [--keep-last N] [--keep-daily N] [--keep-weekly N] [--keep-monthly N] [--keep-yearly N] [--keep-deleted-days N]
```
Apply Grandfather-Father-Son (GFS) version retention rules from `retention:` in `client.yaml` (defaults: `keep_last=1`, `keep_daily=7`, `keep_weekly=4`, `keep_monthly=12`, `keep_yearly=3`, `keep_deleted_days=30`) to `backup.db`, then mark any unreferenced blobs for soft-deletion on the server and upload the updated `backup.db` metadata snapshot.
- `--dry-run`: preview how many versions, deleted files, and server blobs would be pruned without modifying `backup.db` or deleting anything on the server.
- `--keep-all`: preserve all historical versions and only prune truly orphaned server blobs.
- Any `--keep-*` flag overrides the corresponding setting from `client.yaml` for that run.
- Live (non-deleted) files always keep at least their latest version, pinned paths (see `client pin --list`) are protected from `keep_deleted_days` expiration (and from GFS aging under `--all-versions`), and if the server rejects deletion (e.g. `storage.disable_client_delete: true`), `backup.db` is left untouched.

### reset
```
client reset
```
Clear local modification timestamps (`mtime` and `mtime_ns`) in `backup.db` to force a full re-scan and re-offer of all files on the next backup. Does not delete any data.

### keygen
```
client keygen
```
Generate a new 24-word BIP-39 recovery mnemonic and display the derived ECDSA P-384 public key and ML-DSA-87 PQ fingerprint.

### identity
```
client identity
```
Display the ECDSA P-384 public key and ML-DSA-87 PQ fingerprint derived from the mnemonic configured in `client.yaml` (or `-mnemonic`).

### gen-shared-key
```
client gen-shared-key
```
Generate a random 256-bit hex key for `crypto.shared_key` in `client.yaml`. Placing the same `shared_key` on multiple machines enables cross-client deduplication within that trust group while each machine retains its own unique `mnemonic` identity and private metadata backups.

### bench
```
client bench [-threads N|1,2,4,8] [-duration 3s] [-block-kb 4096] [-pool-mb 256] [-compress=true|false] [-data random|compressible|zero] [-breakdown=true|false]
client bench 8
```
Run a zero-I/O, in-memory benchmark of the client's exact crypto/hashing pipeline (optional Zstandard compression, keyed BLAKE3 convergent nonce/dedup hash, full-file plaintext BLAKE3, XChaCha20-Poly1305 encryption, and ciphertext BLAKE3) across one or more parallel thread counts, plus a per-stage throughput breakdown. Useful for tuning `pipeline.crypto_threads` and distinguishing CPU bottlenecks from disk or network I/O bottlenecks. Does not require `client.yaml` or a running server. See [BENCHMARKS.md](BENCHMARKS.md) for reference results.

### addpeer / updatepeer / listpeers
```
client addpeer <multiaddr_or_address:port>
client updatepeer <id> <status> [--max=GB]
client listpeers
```
Manage remote P2P storage peers on the server. Valid peer statuses: `trusted`, `untrusted`, `blocked` (`rejected` is set automatically when a DHT-discovered peer fails off-site diversity rules).
- `addpeer`: manually registered peers bypass all automatic DHT RTT and subnet diversity limits.
- `listpeers`: displays active (manual and trusted) peers separately from discovered/pending/rejected DHT peers, including each peer's measured `RTT` (libp2p ping + ongoing `ChallengePiece` EWMA), advertised available storage (`Avail`, showing free headroom or `FULL`), and any adoption rejection `Reason` (such as `RTT too low (0.4ms < 4.0ms)`, `Same subnet (203.0.113.0/24)`, or `Peer storage full (0 B available)`).

### addclient / updateclient / undelete / purgeclient / listclients
```
client addclient <public_key_hex> <status> [--max=GB]
client updateclient <id> <status> [--max=GB]
client undelete <id> [--since 7d]
client purgeclient <id>
client listclients
```
Manage authorized backup clients on the server (requires the client's key to match `admin_public_key` in `server.yaml`).
- `undelete <id> [--since 7d]`: cancels soft-deletions (such as a malicious `client prune` during a ransomware incident) within the `keep_deleted_minutes` retention window, restoring both unique and shared deduplicated blob ownership for that client without changing its `status` (e.g. a `blocked` host stays `blocked`). Omit `--since` to restore all retained soft-deleted blobs.
- `purgeclient <id>`: blocks a decommissioned or abandoned client (`status = 'blocked'`, `current_storage_size = 0`) and soft-deletes all of its owned blobs (including `special = 1` recovery metadata bundles). Deduplicated blobs still owned by other clients in the same host group are preserved. Soft-deleted blobs remain recoverable via `client undelete <id>` until `keep_deleted_minutes` expires and `GCWorker` reclaims their shards. To automate this for long-inactive clients, set `storage.purge_client_days` in `server.yaml` (default `0` = disabled).
