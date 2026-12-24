# Synthetic Sample Files

This directory contains **100% synthetic, non-personal test fixtures** created solely for functional testing, demonstrations, and reproducible hash verification:

- `empty.bin` — 0-byte empty file (canonical empty-input hash test vector).
- `hello.txt` — Small ASCII text file (`Evidence Hasher synthetic sample.\n`).
- `duplicate_a.txt` & `duplicate_b.txt` — Identical synthetic files for testing `--duplicates` grouping via SHA-256.
- `türkçe_örnek_dosya.txt` — Synthetic UTF-8 filename and content for testing Turkish and Unicode path support across Windows and Linux.
- `nested/block_64bytes.txt` — Exact 64-byte file matching MD5/SHA-1/SHA-256 block size for recursive traversal and block-boundary checks.

No real personal files, case evidence, or private hashes are stored in this repository.
