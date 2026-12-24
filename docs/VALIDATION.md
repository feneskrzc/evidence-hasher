# Evidence Hasher — Validation & Verification Report (v1.0.0)

This document records the objective, reproducible cryptographic validation, forensic security testing, cross-tool verification, performance/memory benchmarking, and independent QA audit conducted for **Evidence Hasher v1.0.0**.

---

## 1. Cryptographic Standards & Test Vectors

All cryptographic digests are delegated exclusively to vetted libraries (**OpenSSL EVP** for MD5, SHA-1, SHA-256, SHA-512, SHA3-256, SHA3-512, and BLAKE2b-512; **zlib** for IEEE 802.3 CRC32). No hash algorithms were implemented from scratch.

The automated C unit test suite ([tests/test_unit.c](../tests/test_unit.c)) validates:

| Vector | Algorithms Verified | Reference Standard | Result |
| :--- | :--- | :--- | :---: |
| Empty input `""` (0 bytes) | All 8 algorithms | RFC 1321, FIPS 180-4, FIPS 202, RFC 7693, IEEE 802.3 | PASS |
| `"abc"` (3 bytes) | All 8 algorithms | RFC 1321, FIPS 180-4, FIPS 202, RFC 7693, IEEE 802.3 | PASS |
| `"123456789"` (9 bytes) | CRC32 (`cbf43926`), SHA-256 | IEEE 802.3 canonical CRC32 check value | PASS |
| 1,000,000 × `'a'` | SHA-1, SHA-256, SHA3-256 | NIST FIPS 180-4 & FIPS 202 long vector | PASS |

### Cryptographic Strength Notice

`MD5`, `SHA-1`, and `CRC32` are vulnerable to practical collision attacks (or are non-cryptographic checksums in the case of CRC32). They are provided strictly for legacy forensic interoperability and fast non-adversarial error detection, and are explicitly labeled `[weak/non-cryptographic]` in table reports and CLI help output. Evidentiary integrity workflows must rely on `SHA-256` (default), `SHA-512`, `SHA3-256`, `SHA3-512`, or `BLAKE2b`.

---

## 2. Algorithm Block & Streaming Boundary Testing

[tests/test_unit.c](../tests/test_unit.c) generates synthetic deterministic payloads across 26 boundary sizes and verifies exact parity between single-pass file-streaming hashing and in-memory buffer hashing across all 8 algorithms:

- **MD5 / SHA-1 / SHA-256 (64-byte block, 56-byte padding boundary)**: `0, 1, 55, 56, 57, 63, 64, 65` bytes
- **SHA3-512 (72-byte rate)**: `71, 72, 73` bytes
- **SHA-512 / BLAKE2b (128-byte block, 112-byte padding boundary)**: `111, 112, 113, 127, 128, 129` bytes
- **SHA3-256 (136-byte rate)**: `135, 136, 137` bytes
- **Multi-block & 1 MiB streaming buffer boundary**: `256, 1024, 65536, 1048575, 1048576, 1048577` bytes

All 26 × 8 = 208 boundary checks passed without discrepancy.

---

## 3. Independent Cross-Tool Verification

[tests/run_integration_tests.py](../tests/run_integration_tests.py) cross-validates Evidence Hasher output on empty, small, all-byte binary (`0x00..0xFF`), block-boundary, 4 MiB, nested, and Turkish UTF-8 (`türkçe_delil_ğüşiöç_İ.bin`) synthetic files against three independent implementations:

| Reference Tool | Algorithms Cross-Checked | Result |
| :--- | :--- | :---: |
| **Python 3.11 `hashlib` + `zlib.crc32`** | MD5, SHA-1, SHA-256, SHA-512, SHA3-256, SHA3-512, BLAKE2b, CRC32 (all 8) | **100% Exact Match** |
| **OpenSSL 4.1.0 CLI (`openssl dgst`)** | MD5, SHA-1, SHA-256, SHA-512, SHA3-256, SHA3-512, BLAKE2b-512 | **100% Exact Match** |
| **Windows PowerShell `Get-FileHash`** | MD5, SHA-1, SHA-256, SHA-512 | **100% Exact Match** |

### Note on Eric Zimmerman's Hasher Comparison

Eric Zimmerman's **Hasher** (distributed via `https://ericzimmerman.github.io/`) is functionally the inspiration for Evidence Hasher's DFIR workflow. However, EZ Hasher is distributed as an interactive Windows GUI-only application targeting the .NET 10 Desktop Runtime rather than a headless CLI binary, and therefore could not be invoked programmatically in automated CLI test pipelines on this build host (.NET 8/9 only). In accordance with strict validation integrity, no comparison results against EZ Hasher are fabricated; independent cryptographic equivalence is established via the three reference implementations and NIST/RFC/IEEE vectors above.

---

## 4. Multithreading Determinism

- Verified in both `eh_unit_tests` (6 files × 8 algorithms) and `run_integration_tests.py` (24 random 32 KiB files × 8 algorithms).
- Comparing `--threads 1` against `--threads 8` confirmed **100% identical file ordering, JSON `files` arrays, and byte-for-byte identical CSV reports**.

---

## 5. Forensic & Security Control Verification

| Security / Forensic Control | Test Scenario | Expected Outcome | Result |
| :--- | :--- | :--- | :---: |
| Read-only evidence immutability | Record nanosecond `mtime` and bytes before/after hashing | Zero modifications | PASS |
| Live modification (TOCTOU) detection | Continuously append to 96 MiB file during `--algorithm all` read | Exit `3`, status `MODIFIED_DURING_HASH`, empty `hashes` object | PASS |
| Unreadable file reporting | Exclusively locked file (Windows `FILE_SHARE_NONE`) / `chmod 000` (Linux) | Exit `3`, status `UNREADABLE`, empty `hashes` object | PASS |
| Symlink / junction loop protection | Cyclic directory link (`sub/loop -> root`) | Terminates without hang, exit `3`, status `SYMLINK_LOOP` | PASS (Linux & Windows CI) |
| Manifest verification lifecycle | Clean, modified, deleted, added, and non-recursive directory manifests | Clean = exit `0`; tampered = exit `2` with exact classification | PASS |
| Manifest path traversal defense | `../outside_secret.txt`, `/etc/passwd`, `C:\Windows\win.ini`, `sub/../../escape.txt` | Exit `2`, all 4 entries `PATH_TRAVERSAL_BLOCKED` | PASS |
| Strict manifest JSON parser | Duplicate algorithm keys, leading zeros, depth/size caps, invalid UTF-8 | Rejected cleanly with exit `1` | PASS |
| CSV formula injection protection | Filenames starting with `=`, `+`, `-`, `@`, `\|`, `\n=` | Neutralized with leading `'` inside RFC 4180 quotes | PASS |
| JSON escaping | Quotes, backslashes, control bytes (`0x01`), invalid UTF-8, Turkish UTF-8 | Valid RFC 8259 JSON verified by `json.loads()` | PASS |
| Source overwrite protection | `--output` == `--file`, inside `--directory`, hard link, `--output` == `--manifest` | Refused with exit `1`, evidence untouched | PASS |

---

## 6. Controlled Performance & Memory Benchmarks

Measured locally on Windows x64 using the statically linked Release binary (`build-gcc-static/evidence-hasher.exe`, GCC 16.2.0, OpenSSL 4.1.0, zlib 1.4) against freshly generated 256 MiB synthetic datasets (warm OS page cache; memory measured via Win32 `GetProcessMemoryInfo` `PeakWorkingSetSize`):

| Workload | Algorithms | Threads | Internal Time | Throughput | Peak Working Set |
| :--- | :--- | :---: | :---: | :---: | :---: |
| 1 × 256 MiB file | SHA-256 | 1 | 0.338 s | **758.36 MiB/s** | **8.88 MiB** |
| 1 × 256 MiB file | All 8 (single pass) | 1 | 7.372 s | **34.73 MiB/s** | **8.93 MiB** |
| 16 × 16 MiB dir (256 MiB) | SHA-256 | 1 | 0.340 s | **751.93 MiB/s** | **8.92 MiB** |
| 16 × 16 MiB dir (256 MiB) | SHA-256 | 4 | 1.609 s | **159.15 MiB/s** | **11.47 MiB** |
| 16 × 16 MiB dir (256 MiB) | SHA-256 | 8 | 0.071 s | **3,594.75 MiB/s** | **16.24 MiB** |
| 16 × 16 MiB dir (256 MiB) | All 8 (single pass) | 1 | 5.267 s | **48.60 MiB/s** | **8.99 MiB** |
| 16 × 16 MiB dir (256 MiB) | All 8 (single pass) | 4 | 1.035 s | **247.30 MiB/s** | **12.23 MiB** |
| 16 × 16 MiB dir (256 MiB) | All 8 (single pass) | 8 | 0.608 s | **421.24 MiB/s** | **16.35 MiB** |

**Key Memory Observation**: Peak working set remains strictly bounded (~8.9 MiB for 1 thread, ~16.3 MiB for 8 threads — ~1 MiB streaming buffer per worker thread plus statically linked OpenSSL code pages) regardless of total dataset size.

---

## 7. Compiler Matrix & Sanitizer Verification

Automated verification across compilers, platforms, and sanitizers is enforced on every commit via GitHub Actions ([.github/workflows/ci.yml](../.github/workflows/ci.yml)):

- **Linux x64 — GCC** (Release): Full CTest + Python integration/cross-validation suite (including mandatory symlink loop test).
- **Linux x64 — Clang** (Release): Full CTest + Python integration/cross-validation suite.
- **Linux x64 — Clang + ASan + UBSan** (`-fsanitize=address,undefined -fno-omit-frame-pointer`): Full CTest + Python integration suite.
- **Windows x64 — MSVC (`cl.exe`)** (Release): Full CTest + Python integration suite.
- **Windows x64 — Clang (MSYS2 `clang64`)** (Release): Full CTest + Python integration suite.
- **Windows x64 — GCC (MSYS2 `ucrt64`, static release)**: Full CTest + Python integration suite + `objdump -p` dependency verification confirming zero non-system DLL dependencies.

---

## 8. Independent QA Audit Summary

Prior to v1.0.0 release, an independent read-only QA security & digital forensics subagent conducted an adversarial audit of all headers, C17 sources, `CMakeLists.txt`, and test suites. Key hardening improvements identified and verified before final **PASS** sign-off included:

1. Non-blocking FIFO/special-device rejection (`O_NONBLOCK` + `S_ISREG` on POSIX; `FILE_TYPE_DISK` on Windows) to prevent permanent I/O hangs.
2. Enforcing `follow_symlinks = false` inside `--directory` and `--verify-manifest` modes while preserving Windows WOF/Dedup/Cloud reparse-backed files via `FileAttributeTagInfo` tag filtering.
3. Closing symlink, hard-link, `--output == --manifest` collision, and premature-truncation edge cases in output overwrite protection.
4. Replacing `strerror()` with thread-safe `strerror_r()` on POSIX and isolating `OPENSSL_thread_stop()` strictly to spawned worker threads.
5. Hardening Windows `GetFullPathNameW`/`GetFinalPathNameByHandleW` buffer loops, drive-root recursion termination, `FILE_BASIC_INFO.ChangeTime` TOCTOU tracking, and NTFS `CompareStringOrdinal` path containment.
6. Enforcing strict manifest JSON duplicate-key/leading-zero/UTF-8 validation, fail-closed `verify_report_push` handling, and recursive vs. non-recursive manifest scope tracking.
