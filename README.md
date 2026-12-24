# Evidence Hasher

[![CI](https://github.com/feneskrzc/evidence-hasher/actions/workflows/ci.yml/badge.svg)](https://github.com/feneskrzc/evidence-hasher/actions/workflows/ci.yml)
[![Gitleaks](https://github.com/feneskrzc/evidence-hasher/actions/workflows/gitleaks.yml/badge.svg)](https://github.com/feneskrzc/evidence-hasher/actions/workflows/gitleaks.yml)
[![Release](https://img.shields.io/github/v/release/feneskrzc/evidence-hasher)](https://github.com/feneskrzc/evidence-hasher/releases/latest)
[![License: MIT](https://img.shields.io/github/license/feneskrzc/evidence-hasher)](LICENSE)

**Evidence Hasher** is an independent, cross-platform, C17 command-line digital forensics hashing utility functionally inspired by Eric Zimmerman's Hasher. Designed for Digital Forensics and Incident Response (DFIR) practitioners, it computes multiple cryptographic digests in a single read-only streaming pass, detects duplicate evidence, generates portable hash manifests, and verifies evidentiary integrity with defensive security controls.

---

## Features

- **Single-Pass Multi-Algorithm Streaming**: Opens each file once in read-only mode, streams it in fixed 1 MiB chunks per worker thread (constant low memory footprint even on multi-gigabyte disk images), and computes all selected algorithms simultaneously.
- **8 Supported Algorithms** (powered by OpenSSL EVP & zlib):
  - `sha256` *(default)*, `sha512`, `sha3-256`, `sha3-512`, `blake2b` (BLAKE2b-512)
  - `md5`, `sha1`, `crc32` *(legacy compatibility / error detection)*
  - `--algorithm all` to compute all 8 digests in one pass
- **Multithreaded Worker Pool**: Configurable `--threads <N>` with deterministic lexicographically sorted output (bit-for-bit identical digests and ordering across single-thread and multi-thread runs).
- **Live Telemetry**: Displays file count, bytes processed, elapsed time, and MiB/s throughput on `stderr` without polluting `stdout` reports.
- **Duplicate Evidence Grouping**: `--duplicates` groups identical files by SHA-256 hash and calculates redundant byte counts.
- **Integrity Verification**:
  - `--verify-hash <HEX>` for constant-time, case-insensitive single-file digest verification.
  - `--manifest <PATH>` and `--verify-manifest <PATH> --directory <DIR>` for portable relative-path JSON manifests detecting `MATCHED`, `MODIFIED`, `MISSING`, `ADDED`, `UNREADABLE`, `MODIFIED_DURING_HASH`, and `PATH_TRAVERSAL_BLOCKED` entries.
- **Structured Output Formats**: `table` *(default)*, `csv` (RFC 4180 + OWASP formula-injection protection), and `json` (RFC 8259 escaped with strict UTF-8 validation).
- **Cross-Platform Unicode Support**: Full Windows (`UTF-16` Win32 APIs, `\\?\` long paths, UTF-8 console) and Linux (`UTF-8` native, `O_NOATIME`) support including Turkish (`ğ, ü, ş, ı, İ, ö, ç`) and international paths.
- **Standalone Release Binaries**: Cryptographic libraries (`libcrypto` and `libz`) are statically linked into release executables so end users do not need to install separate OpenSSL or zlib runtimes.

---

## Cryptographic Security Notice

> **Important:** `MD5`, `SHA-1`, and `CRC32` are included solely for legacy forensic interoperability (e.g., matching historical NSRL/case records) and non-cryptographic error detection. **They are NOT cryptographically secure against collision or second-preimage attacks and must NOT be relied upon alone for evidentiary integrity verification.** Always use `SHA-256` (default), `SHA-512`, `SHA3-256`, `SHA3-512`, or `BLAKE2b` for forensic chain-of-custody integrity.

---

## Forensic & Security Controls

- **Strict Read-Only Access**: Opens evidence exclusively read-only (`CreateFileW(GENERIC_READ)` on Windows; `open(O_RDONLY | O_NOATIME | O_NONBLOCK)` with graceful `EPERM` fallback on Linux). Never modifies, deletes, or quarantines source files.
- **Non-Regular File Rejection**: Rejects POSIX FIFOs (named pipes), sockets, and Windows character devices (`CON`, pipes) without blocking or hanging.
- **Live-Modification (TOCTOU) Detection**: Captures pre-read and post-read file metadata (size, modification time, change time, file ID/inode, and exact bytes read) on both open handle and path. Files modified or atomically replaced mid-hash are flagged as `MODIFIED_DURING_HASH` and their digests are discarded as unreliable.
- **Symlink & Reparse Point Protection**: Prevents directory traversal cycles (`SYMLINK_LOOP`) via active ancestor tracking and an O(1) visited-directory ID table. Never traverses directory symlinks or NTFS junctions; preserves Windows WOF/Dedup/Cloud regular files via reparse-tag filtering.
- **Manifest Path Traversal Defense**: Rejects absolute paths, drive letters, backslashes, control characters, and `..` segments, and enforces canonical containment within `--directory`.
- **Output Overwrite Guard**: Refuses to write `--output` or `--manifest` over the target `--file`, inside `--directory`, over `--verify-manifest`, through a symlink, to a hard link of source evidence, or to colliding `--output`/`--manifest` paths.
- **Output Injection Hardening**: RFC 8259 JSON escaping with invalid UTF-8 replacement (`\ufffd`) and OWASP CSV formula-injection neutralization (`=`, `+`, `-`, `@`, `|`, and leading whitespace/control triggers prefixed with `'`).

---

## CLI Usage Examples

```bash
# Hash a single file with default algorithm (SHA-256)
evidence-hasher --file evidence.E01

# Hash a file with all 8 algorithms in a single streaming pass
evidence-hasher --file sample.bin --algorithm all

# Recursively hash a directory
evidence-hasher --directory ./evidence --recursive

# Hash with specific algorithms and 8 worker threads
evidence-hasher --directory ./evidence --algorithm md5,sha256 --threads 8

# Identify duplicate files grouped by SHA-256
evidence-hasher --directory ./evidence --duplicates

# Export RFC 4180 / formula-safe CSV report
evidence-hasher --directory ./evidence --format csv --output hashes.csv

# Generate a portable relative-path forensic JSON manifest
evidence-hasher --directory ./evidence --recursive --manifest evidence.json

# Verify directory integrity against a previously generated manifest
evidence-hasher --verify-manifest evidence.json --directory ./evidence

# Verify a single file against a known SHA-256 digest
evidence-hasher --file sample.bin --verify-hash <SHA256_VALUE>

# Display help and version / crypto backend details
evidence-hasher --help
evidence-hasher --version
```

### Exit Codes

| Exit Code | Meaning |
| :---: | :--- |
| `0` | Success (all files hashed cleanly, or hash/manifest verification passed) |
| `1` | CLI usage error, security guard refusal, or fatal runtime error |
| `2` | Verification failure (hash mismatch, or modified/missing/added/blocked manifest entries) |
| `3` | Partial hashing error (one or more files unreadable, modified during hashing, or symlink loop) |

---

## Building from Source

### Prerequisites

- C17 compiler: GCC, Clang, or MSVC
- CMake >= 3.16
- OpenSSL (`libcrypto` development headers & libraries)
- zlib (`zlib.h` & library)

### Linux (GCC or Clang)

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure
python3 tests/run_integration_tests.py build/evidence-hasher
```

For a standalone binary with statically linked OpenSSL & zlib:

```bash
cmake -S . -B build-static -DCMAKE_BUILD_TYPE=Release -DEH_STATIC_LINK=ON
cmake --build build-static
```

With AddressSanitizer & UndefinedBehaviorSanitizer:

```bash
cmake -S . -B build-asan -DCMAKE_C_COMPILER=clang -DCMAKE_BUILD_TYPE=Debug -DEH_ENABLE_SANITIZERS=ON
cmake --build build-asan
ctest --test-dir build-asan --output-on-failure
```

### Windows (MSYS2 UCRT64 Static Release)

```powershell
cmake -S . -B build-static -G Ninja -DCMAKE_BUILD_TYPE=Release -DEH_STATIC_LINK=ON
cmake --build build-static
ctest --test-dir build-static --output-on-failure
python tests/run_integration_tests.py build-static/evidence-hasher.exe
```

### Windows (MSVC)

```powershell
cmake -S . -B build-msvc -DCMAKE_BUILD_TYPE=Release
cmake --build build-msvc --config Release
ctest --test-dir build-msvc -C Release --output-on-failure
```

---

## Validation & Benchmarks

See [docs/VALIDATION.md](docs/VALIDATION.md) for the complete validation record, including:
- Canonical NIST FIPS 180-4, FIPS 202, RFC 1321, RFC 7693, and IEEE 802.3 test vectors
- Algorithm block-boundary and 1 MiB streaming-boundary verification
- Independent cross-validation against OpenSSL CLI, Python `hashlib`/`zlib`, and PowerShell `Get-FileHash`
- Controlled large-file (256 MiB) throughput and peak memory measurements (~8.9 MiB RSS single-thread, up to 3,594 MiB/s SHA-256 at 8 threads on cached NVMe/RAM)
- Multi-compiler (GCC, Clang, MSVC), ASan/UBSan, and independent QA audit results

---

## License & Third-Party Notices

- **Evidence Hasher** is released under the [MIT License](LICENSE).
- Copyright (c) 2026 Fehmi Enes Kirazci.
- Third-party cryptographic and runtime library notices (OpenSSL Apache-2.0, zlib License, MinGW-w64/libgcc Runtime Exception) are documented in [THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES).
