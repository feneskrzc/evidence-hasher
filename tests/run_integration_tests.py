#!/usr/bin/env python3
"""
Comprehensive integration, security, and independent cross-validation test suite
for Evidence Hasher.
"""

import csv
import hashlib
import io
import json
import os
import platform
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
import zlib
from pathlib import Path


ALGORITHMS = ["md5", "sha1", "sha256", "sha512", "sha3-256", "sha3-512", "blake2b", "crc32"]


def py_hash_file(path: Path) -> dict:
    data = path.read_bytes()
    return {
        "md5": hashlib.md5(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
        "sha512": hashlib.sha512(data).hexdigest(),
        "sha3-256": hashlib.sha3_256(data).hexdigest(),
        "sha3-512": hashlib.sha3_512(data).hexdigest(),
        "blake2b": hashlib.blake2b(data, digest_size=64).hexdigest(),
        "crc32": f"{zlib.crc32(data) & 0xFFFFFFFF:08x}",
    }


def openssl_hash_file(path: Path) -> dict:
    mapping = {
        "md5": "md5",
        "sha1": "sha1",
        "sha256": "sha256",
        "sha512": "sha512",
        "sha3-256": "sha3-256",
        "sha3-512": "sha3-512",
        "blake2b": "blake2b512",
    }
    out = {}
    for alg, ossl_name in mapping.items():
        proc = subprocess.run(
            ["openssl", "dgst", f"-{ossl_name}", "-r", str(path)],
            capture_output=True, text=True, encoding="utf-8", check=True,
        )
        digest = proc.stdout.strip().split()[0].lower()
        out[alg] = digest
    return out


def powershell_hash_file(path: Path) -> dict:
    out = {}
    ps_exe = shutil.which("pwsh") or "powershell"
    ps_escaped = str(path).replace("'", "''")
    for alg, ps_alg in [("md5", "MD5"), ("sha1", "SHA1"), ("sha256", "SHA256"), ("sha512", "SHA512")]:
        cmd = f"(Get-FileHash -LiteralPath '{ps_escaped}' -Algorithm {ps_alg}).Hash.ToLower()"
        proc = subprocess.run(
            [ps_exe, "-NoProfile", "-Command", cmd],
            capture_output=True, text=True, encoding="utf-8", check=True,
        )
        out[alg] = proc.stdout.strip().lower()
    return out


def run_eh(exe: Path, args: list, expect_rc=None) -> subprocess.CompletedProcess:
    proc = subprocess.run(
        [str(exe)] + [str(a) for a in args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if expect_rc is not None:
        if isinstance(expect_rc, (list, tuple, set)):
            assert proc.returncode in expect_rc, (
                f"Expected rc in {expect_rc}, got {proc.returncode}\n"
                f"CMD: {args}\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
            )
        else:
            assert proc.returncode == expect_rc, (
                f"Expected rc {expect_rc}, got {proc.returncode}\n"
                f"CMD: {args}\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
            )
    return proc


def test_cross_validation(exe: Path, tmp: Path):
    print("[1/10] Cross-validation vs Python hashlib/zlib, OpenSSL CLI, PowerShell Get-FileHash...")
    ev = tmp / "crossval"
    ev.mkdir()

    # Empty, small, binary (0..255), block-boundary (56, 64, 128, 136), large (4 MiB), Turkish UTF-8
    files = {
        "empty.bin": b"",
        "small.txt": b"Forensic integrity verification test payload.\n",
        "binary_all_bytes.bin": bytes(range(256)) * 16,
        "boundary_56.bin": b"A" * 56,
        "boundary_64.bin": b"B" * 64,
        "boundary_128.bin": b"C" * 128,
        "boundary_136.bin": b"D" * 136,
        "large_4mib.bin": (bytes(range(256)) * 4096) * 4,
        "türkçe_delil_ğüşiöç_İ.bin": "Türkçe Unicode delil içeriği: ğüşıöç ĞÜŞİÖÇ".encode("utf-8"),
    }
    sub = ev / "alt_klasör_öçş"
    sub.mkdir()
    for name, content in files.items():
        (ev / name).write_bytes(content)
    (sub / "nested_binary.bin").write_bytes(b"\x00\xff\x10\x20" * 512)

    # Record mtimes to confirm read-only immutability
    mtimes_before = {p: p.stat().st_mtime_ns for p in ev.rglob("*") if p.is_file()}

    proc = run_eh(
        exe,
        ["--directory", ev, "--recursive", "--algorithm", "all", "--format", "json", "--no-progress"],
        expect_rc=0,
    )
    data = json.loads(proc.stdout)
    assert len(data["files"]) == len(files) + 1

    has_openssl = shutil.which("openssl") is not None
    is_win = platform.system() == "Windows"

    for entry in data["files"]:
        assert entry["status"] == "OK"
        fpath = ev / entry["path"]
        py_hashes = py_hash_file(fpath)
        for alg in ALGORITHMS:
            assert entry["hashes"][alg] == py_hashes[alg], (
                f"Mismatch vs Python for {entry['path']} ({alg}): "
                f"{entry['hashes'][alg]} != {py_hashes[alg]}"
            )

    # Cross-validate selected ASCII paths with OpenSSL CLI and PowerShell Get-FileHash
    for fname in ["empty.bin", "small.txt", "binary_all_bytes.bin", "boundary_64.bin", "large_4mib.bin"]:
        fpath = ev / fname
        eh_entry = next(e for e in data["files"] if e["path"] == fname)
        if has_openssl:
            ossl = openssl_hash_file(fpath)
            for alg, digest in ossl.items():
                assert eh_entry["hashes"][alg] == digest, f"OpenSSL mismatch on {fname} ({alg})"
        if is_win:
            ps = powershell_hash_file(fpath)
            for alg, digest in ps.items():
                assert eh_entry["hashes"][alg] == digest, f"PowerShell mismatch on {fname} ({alg})"

    # Confirm no source file content or mtime changed
    for p, mtime_old in mtimes_before.items():
        assert p.stat().st_mtime_ns == mtime_old, f"Source file mtime modified: {p}"

    print(f"       OK (Python hashlib+zlib, OpenSSL={has_openssl}, PowerShell={is_win})")


def test_multithread_parity(exe: Path, tmp: Path):
    print("[2/10] Single-thread vs multi-thread determinism...")
    ev = tmp / "mt_parity"
    ev.mkdir()
    for i in range(24):
        (ev / f"item_{i:02d}.bin").write_bytes(os.urandom(32768))

    p1 = run_eh(
        exe,
        ["--directory", ev, "--algorithm", "all", "--threads", "1", "--format", "json", "--no-progress"],
        expect_rc=0,
    )
    p8 = run_eh(
        exe,
        ["--directory", ev, "--algorithm", "all", "--threads", "8", "--format", "json", "--no-progress"],
        expect_rc=0,
    )
    j1 = json.loads(p1.stdout)
    j8 = json.loads(p8.stdout)
    assert j1["files"] == j8["files"], "1-thread and 8-thread file results differ!"

    c1 = run_eh(
        exe,
        ["--directory", ev, "--algorithm", "md5,sha256", "--threads", "1", "--format", "csv", "--no-progress"],
        expect_rc=0,
    )
    c8 = run_eh(
        exe,
        ["--directory", ev, "--algorithm", "md5,sha256", "--threads", "8", "--format", "csv", "--no-progress"],
        expect_rc=0,
    )
    assert c1.stdout == c8.stdout, "1-thread and 8-thread CSV output differ!"
    print("       OK")


def test_verify_hash(exe: Path, tmp: Path):
    print("[3/10] Single-file --verify-hash (match, uppercase, mismatch, md5)...")
    f = tmp / "verify_target.bin"
    f.write_bytes(b"chain of custody verification")
    expected = py_hash_file(f)

    run_eh(exe, ["--file", f, "--verify-hash", expected["sha256"], "--no-progress"], expect_rc=0)
    run_eh(exe, ["--file", f, "--verify-hash", expected["sha256"].upper(), "--no-progress"], expect_rc=0)
    run_eh(exe, ["--file", f, "--algorithm", "md5", "--verify-hash", expected["md5"], "--no-progress"], expect_rc=0)

    wrong = "0" * 64
    p_bad = run_eh(
        exe, ["--file", f, "--verify-hash", wrong, "--format", "json", "--no-progress"], expect_rc=2
    )
    assert json.loads(p_bad.stdout)["match"] is False
    print("       OK")


def test_duplicates(exe: Path, tmp: Path):
    print("[4/10] Duplicate grouping via SHA-256 (--duplicates)...")
    ev = tmp / "dups"
    ev.mkdir()
    (ev / "a1.bin").write_bytes(b"IDENTICAL_PAYLOAD_1")
    (ev / "a2.bin").write_bytes(b"IDENTICAL_PAYLOAD_1")
    (ev / "b1.bin").write_bytes(b"IDENTICAL_PAYLOAD_2")
    (ev / "b2.bin").write_bytes(b"IDENTICAL_PAYLOAD_2")
    (ev / "b3.bin").write_bytes(b"IDENTICAL_PAYLOAD_2")
    (ev / "unique.bin").write_bytes(b"UNIQUE_CONTENT")

    p = run_eh(
        exe,
        ["--directory", ev, "--duplicates", "--format", "json", "--no-progress"],
        expect_rc=0,
    )
    j = json.loads(p.stdout)
    assert len(j["duplicate_groups"]) == 2
    sizes = sorted(len(g["files"]) for g in j["duplicate_groups"])
    assert sizes == [2, 3]

    # Also test --duplicates when user only asked for --algorithm md5 (must still compute SHA-256 internally)
    p2 = run_eh(
        exe,
        ["--directory", ev, "--algorithm", "md5", "--duplicates", "--format", "json", "--no-progress"],
        expect_rc=0,
    )
    j2 = json.loads(p2.stdout)
    assert len(j2["duplicate_groups"]) == 2
    print("       OK")


def test_manifest_lifecycle(exe: Path, tmp: Path):
    print("[5/10] Manifest creation & verification (clean, modified, deleted, added)...")
    ev = tmp / "manifest_ev"
    (ev / "sub").mkdir(parents=True)
    (ev / "alpha.txt").write_text("alpha evidence", encoding="utf-8")
    (ev / "beta.txt").write_text("beta evidence", encoding="utf-8")
    (ev / "sub" / "türkçe.txt").write_text("gamma Türkçe", encoding="utf-8")

    manifest = tmp / "evidence_manifest.json"
    run_eh(
        exe,
        ["--directory", ev, "--recursive", "--algorithm", "sha256,sha512",
         "--manifest", manifest, "--no-progress", "--quiet"],
        expect_rc=0,
    )

    mdata = json.loads(manifest.read_text(encoding="utf-8"))
    assert mdata["entry_count"] == 3
    rel_paths = [e["path"] for e in mdata["entries"]]
    assert rel_paths == ["alpha.txt", "beta.txt", "sub/türkçe.txt"], f"Unexpected relative paths: {rel_paths}"

    # 1. Clean verification -> exit 0
    p_ok = run_eh(
        exe,
        ["--verify-manifest", manifest, "--directory", ev, "--format", "json", "--no-progress"],
        expect_rc=0,
    )
    v_ok = json.loads(p_ok.stdout)
    assert v_ok["verified"] is True
    assert v_ok["summary"]["matched"] == 3

    # 2. Tamper: modify alpha.txt, delete beta.txt, add rogue.txt -> exit 2
    (ev / "alpha.txt").write_text("TAMPERED alpha evidence", encoding="utf-8")
    (ev / "beta.txt").unlink()
    (ev / "sub" / "rogue.txt").write_text("unauthorized added file", encoding="utf-8")

    p_fail = run_eh(
        exe,
        ["--verify-manifest", manifest, "--directory", ev, "--format", "json", "--no-progress"],
        expect_rc=2,
    )
    v_fail = json.loads(p_fail.stdout)
    assert v_fail["verified"] is False
    assert v_fail["summary"]["matched"] == 1
    assert v_fail["summary"]["modified"] == 1
    assert v_fail["summary"]["missing"] == 1
    assert v_fail["summary"]["added"] == 1
    statuses = {e["path"]: e["status"] for e in v_fail["entries"]}
    assert statuses["alpha.txt"] == "MODIFIED"
    assert statuses["beta.txt"] == "MISSING"
    assert statuses["sub/türkçe.txt"] == "MATCHED"
    assert statuses["sub/rogue.txt"] == "ADDED"
    # 3. Non-recursive manifest creation & verification (must NOT flag subdirectory files as ADDED)
    nonrec_ev = tmp / "manifest_nonrec"
    (nonrec_ev / "sub").mkdir(parents=True)
    (nonrec_ev / "top.txt").write_text("top level", encoding="utf-8")
    (nonrec_ev / "sub" / "ignored.txt").write_text("sub level", encoding="utf-8")
    nonrec_manifest = tmp / "nonrec_manifest.json"
    run_eh(
        exe,
        ["--directory", nonrec_ev, "--manifest", nonrec_manifest, "--no-progress", "--quiet"],
        expect_rc=0,
    )
    run_eh(
        exe,
        ["--verify-manifest", nonrec_manifest, "--directory", nonrec_ev, "--no-progress"],
        expect_rc=0,
    )

    # 4. Duplicate key in manifest JSON must be rejected
    dup_key_manifest = tmp / "dup_key.json"
    dup_key_manifest.write_text(
        '{"entries":[{"path":"top.txt","size":9,"hashes":{"sha256":"' + "0" * 64 + '","sha256":"' + "1" * 64 + '"}}]}',
        encoding="utf-8",
    )
    run_eh(
        exe,
        ["--verify-manifest", dup_key_manifest, "--directory", nonrec_ev, "--no-progress"],
        expect_rc=1,
    )
    print("       OK")


def test_path_traversal_attack(exe: Path, tmp: Path):
    print("[6/10] Manifest path traversal defense...")
    ev = tmp / "traversal_ev"
    ev.mkdir()
    outside = tmp / "outside_secret.txt"
    outside.write_text("TOP SECRET", encoding="utf-8")
    outside_sha = py_hash_file(outside)["sha256"]

    malicious_manifest = tmp / "evil_manifest.json"
    malicious_manifest.write_text(
        json.dumps({
            "schema_version": "1.0",
            "algorithms": ["sha256"],
            "entries": [
                {"path": "../outside_secret.txt", "size": 10, "hashes": {"sha256": outside_sha}},
                {"path": "/etc/passwd", "size": 10, "hashes": {"sha256": outside_sha}},
                {"path": "C:\\Windows\\win.ini", "size": 10, "hashes": {"sha256": outside_sha}},
                {"path": "sub/../../outside_secret.txt", "size": 10, "hashes": {"sha256": outside_sha}},
            ],
        }),
        encoding="utf-8",
    )

    p = run_eh(
        exe,
        ["--verify-manifest", malicious_manifest, "--directory", ev, "--format", "json", "--no-progress"],
        expect_rc=2,
    )
    v = json.loads(p.stdout)
    assert v["verified"] is False
    assert v["summary"]["errors"] == 4
    assert all(e["status"] == "PATH_TRAVERSAL_BLOCKED" for e in v["entries"])
    print("       OK")


def test_csv_injection_and_json_escaping(exe: Path, tmp: Path):
    print("[7/10] CSV formula injection guard & RFC 8259 JSON escaping...")
    ev = tmp / "escaping_ev"
    ev.mkdir()
    (ev / "=cmd_payload.txt").write_text("a", encoding="utf-8")
    (ev / "+plus_formula.txt").write_text("b", encoding="utf-8")
    (ev / "-minus_formula.txt").write_text("c", encoding="utf-8")
    (ev / "@at_formula.txt").write_text("d", encoding="utf-8")
    (ev / "comma,name.txt").write_text("e", encoding="utf-8")

    csv_out = tmp / "escaped.csv"
    run_eh(
        exe,
        ["--directory", ev, "--format", "csv", "--output", csv_out, "--no-progress"],
        expect_rc=0,
    )
    rows = list(csv.DictReader(io.StringIO(csv_out.read_text(encoding="utf-8"))))
    paths = [r["path"] for r in rows]
    for pval in paths:
        if "formula" in pval or "payload" in pval:
            assert pval.startswith("'"), f"CSV formula injection NOT neutralized: {pval!r}"

    p_json = run_eh(
        exe,
        ["--directory", ev, "--format", "json", "--no-progress"],
        expect_rc=0,
    )
    j = json.loads(p_json.stdout)
    assert len(j["files"]) == 5
    print("       OK")


def test_overwrite_protection(exe: Path, tmp: Path):
    print("[8/10] Source evidence overwrite protection...")
    ev = tmp / "overwrite_ev"
    ev.mkdir()
    src = ev / "original.bin"
    original_bytes = b"DO NOT OVERWRITE EVIDENCE"
    src.write_bytes(original_bytes)

    # Attempt to overwrite single source file
    run_eh(exe, ["--file", src, "--output", src, "--no-progress"], expect_rc=1)
    assert src.read_bytes() == original_bytes

    # Attempt to write manifest inside evidence directory
    run_eh(exe, ["--directory", ev, "--manifest", ev / "manifest.json", "--no-progress"], expect_rc=1)
    assert not (ev / "manifest.json").exists()

    # Attempt to write CSV report inside evidence directory
    run_eh(exe, ["--directory", ev, "--format", "csv", "--output", ev / "report.csv", "--no-progress"], expect_rc=1)
    assert not (ev / "report.csv").exists()

    # Attempt to use same file for --output and --manifest
    same_dest = tmp / "collide.json"
    run_eh(exe, ["--directory", ev, "--output", same_dest, "--manifest", same_dest, "--no-progress"], expect_rc=1)
    assert not same_dest.exists()

    # Attempt hard-link overwrite of evidence file inside --directory
    hl = tmp / "hardlink_to_evidence.bin"
    try:
        os.link(src, hl)
    except OSError:
        hl = None
    if hl is not None:
        run_eh(exe, ["--directory", ev, "--output", hl, "--no-progress"], expect_rc=1)
        assert src.read_bytes() == original_bytes
    print("       OK")


def test_symlink_loop_protection(exe: Path, tmp: Path):
    print("[9/10] Symlink / reparse point loop protection...")
    ev = tmp / "loop_ev"
    sub = ev / "sub"
    sub.mkdir(parents=True)
    (ev / "real.txt").write_text("safe file", encoding="utf-8")

    loop_link = sub / "loop_to_root"
    created = False
    if platform.system() == "Windows":
        # Directory junction works without elevated privileges on standard NTFS
        res = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(loop_link), str(ev)],
            capture_output=True, text=True,
        )
        created = (res.returncode == 0)
        if not created:
            try:
                os.symlink(str(ev), str(loop_link), target_is_directory=True)
                created = True
            except OSError:
                created = False
    else:
        os.symlink(str(ev), str(loop_link))
        created = True

    if not created:
        if os.environ.get("EH_REQUIRE_SYMLINK_TEST") == "1" or platform.system() != "Windows":
            raise AssertionError("Failed to create symlink/junction for loop test")
        print("       SKIPPED (host environment restricts Windows reparse-point creation)")
        return

    try:
        p = run_eh(
            exe,
            ["--directory", ev, "--recursive", "--format", "json", "--no-progress"],
            expect_rc=3,
        )
        j = json.loads(p.stdout)
        statuses = {e["path"]: e["status"] for e in j["files"]}
        assert statuses["real.txt"] == "OK"
        assert statuses["sub/loop_to_root"] == "SYMLINK_LOOP", f"Got statuses: {statuses}"
    finally:
        if platform.system() == "Windows":
            subprocess.run(["cmd", "/c", "rmdir", str(loop_link)], capture_output=True)
        elif loop_link.is_symlink():
            loop_link.unlink()
    print("       OK")


def test_live_modification_and_unreadable(exe: Path, tmp: Path):
    print("[10/10] Unreadable file reporting & live-modification (TOCTOU) detection...")
    # A. Non-existent file check
    missing = tmp / "does_not_exist.bin"
    run_eh(exe, ["--file", missing, "--no-progress"], expect_rc=1)

    # B. Unreadable file check (Windows exclusive lock / POSIX chmod 000)
    if platform.system() == "Windows":
        import ctypes
        unreadable_dir = tmp / "unreadable_ev"
        unreadable_dir.mkdir()
        secret = unreadable_dir / "locked.bin"
        secret.write_bytes(b"exclusively locked evidence")
        GENERIC_READ = 0x80000000
        GENERIC_WRITE = 0x40000000
        OPEN_EXISTING = 3
        INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
        kernel32 = ctypes.windll.kernel32
        kernel32.CreateFileW.restype = ctypes.c_void_p
        h = kernel32.CreateFileW(str(secret), GENERIC_READ | GENERIC_WRITE, 0, None, OPEN_EXISTING, 0, None)
        assert h != INVALID_HANDLE_VALUE, "Failed to exclusively lock test file"
        try:
            p = run_eh(
                exe,
                ["--directory", unreadable_dir, "--format", "json", "--no-progress"],
                expect_rc=3,
            )
            j = json.loads(p.stdout)
            assert j["files"][0]["status"] == "UNREADABLE", f"Got: {j['files']}"
            assert j["files"][0]["hashes"] == {}
        finally:
            kernel32.CloseHandle(ctypes.c_void_p(h))
    elif os.geteuid() != 0:
        unreadable_dir = tmp / "unreadable_ev"
        unreadable_dir.mkdir()
        secret = unreadable_dir / "locked.bin"
        secret.write_bytes(b"locked")
        os.chmod(secret, 0)
        try:
            p = run_eh(
                exe,
                ["--directory", unreadable_dir, "--format", "json", "--no-progress"],
                expect_rc=3,
            )
            j = json.loads(p.stdout)
            assert j["files"][0]["status"] == "UNREADABLE"
            assert j["files"][0]["hashes"] == {}
        finally:
            os.chmod(secret, stat.S_IRUSR | stat.S_IWUSR)

    # C. Live modification during hashing (stream 96 MiB with ALL 8 algorithms while mutating continuously)
    mut_file = tmp / "live_mutating.bin"
    block = os.urandom(1024 * 1024)
    with open(mut_file, "wb") as f:
        for _ in range(96):
            f.write(block)

    stop_evt = threading.Event()

    def mutate_continuously():
        while not stop_evt.is_set():
            try:
                with open(mut_file, "ab") as wf:
                    wf.write(b"LIVE_TAMPER_1234")
            except OSError:
                pass
            time.sleep(0.002)

    t = threading.Thread(target=mutate_continuously)
    t.start()
    try:
        proc = run_eh(
            exe,
            ["--file", mut_file, "--algorithm", "all", "--format", "json", "--no-progress"],
            expect_rc=3,
        )
    finally:
        stop_evt.set()
        t.join()

    j = json.loads(proc.stdout)
    assert j["files"][0]["status"] == "MODIFIED_DURING_HASH", f"Expected MODIFIED_DURING_HASH, got {j}"
    assert j["files"][0]["hashes"] == {}, "Unreliable hash must NOT be emitted!"
    print("       OK (TOCTOU live mutation caught and unreliable digest discarded)")


def main():
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <path-to-evidence-hasher>")
        return 1

    exe = Path(sys.argv[1]).resolve()
    if not exe.exists():
        print(f"Executable not found: {exe}")
        return 1

    print(f"Testing binary: {exe}")
    with tempfile.TemporaryDirectory(prefix="eh_integration_") as td:
        tmp = Path(td)
        test_cross_validation(exe, tmp)
        test_multithread_parity(exe, tmp)
        test_verify_hash(exe, tmp)
        test_duplicates(exe, tmp)
        test_manifest_lifecycle(exe, tmp)
        test_path_traversal_attack(exe, tmp)
        test_csv_injection_and_json_escaping(exe, tmp)
        test_overwrite_protection(exe, tmp)
        test_symlink_loop_protection(exe, tmp)
        test_live_modification_and_unreadable(exe, tmp)

    print("\nALL 10 INTEGRATION & SECURITY TEST SUITES PASSED.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
