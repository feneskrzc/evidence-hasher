# Changelog

All notable changes to **Evidence Hasher** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-24

### Added
- Initial stable release of **Evidence Hasher** in C17 with CMake build system.
- Single-pass read-only streaming file & recursive directory hashing across 8 algorithms via OpenSSL EVP and zlib: `md5`, `sha1`, `sha256` (default), `sha512`, `sha3-256`, `sha3-512`, `blake2b`, and `crc32` (`--algorithm all` supported).
- Configurable multithreaded worker pool (`--threads`) with per-worker 1 MiB streaming buffers, deterministic sorted output, and live progress/elapsed/throughput telemetry on `stderr`.
- Duplicate file detection grouped by SHA-256 (`--duplicates`) with redundant byte accounting.
- Single-file hash verification (`--verify-hash`) using constant-time, case-insensitive hexadecimal comparison.
- Portable relative-path JSON hash manifests (`--manifest`) and integrity verification (`--verify-manifest --directory`) detecting `MATCHED`, `MODIFIED`, `MISSING`, `ADDED`, `UNREADABLE`, `MODIFIED_DURING_HASH`, and `PATH_TRAVERSAL_BLOCKED` conditions.
- `table`, `csv` (RFC 4180 + OWASP CSV formula-injection neutralization), and `json` (RFC 8259 escaping + strict UTF-8 validation) output formatters.
- Full Windows (`UTF-16`, `\\?\` long paths, UTF-8 console) and Linux (`UTF-8`, `O_NOATIME`) Unicode/Turkish path support.
- Digital forensics and security hardening:
  - Read-only file opens with non-blocking FIFO/device rejection (`O_NONBLOCK` + `S_ISREG` on POSIX; `FILE_TYPE_DISK` on Windows).
  - Pre-read and post-read metadata/identity TOCTOU verification discarding hashes of files modified during hashing.
  - O(1) directory ID tracking preventing symlink and NTFS junction loops while preserving Windows WOF/Dedup/Cloud reparse-backed files.
  - Strict manifest JSON parser with depth/size limits, duplicate-key rejection, and dual-layer path traversal prevention.
  - Source evidence overwrite protection blocking writes to `--file`, inside `--directory`, to symlinks, hard links, or colliding `--output`/`--manifest` paths.
- Automated C unit tests (`tests/test_unit.c`), Python cross-validation & security integration suite (`tests/run_integration_tests.py`), synthetic sample fixtures (`samples/`), and GitHub Actions CI (Linux GCC/Clang/ASan+UBSan, Windows MSVC/Clang/MinGW-GCC, Gitleaks, Release).
