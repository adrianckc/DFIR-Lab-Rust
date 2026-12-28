"""Release regression: run two built executables against the same synthetic fixtures."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

baseline, candidate, fixtures = (Path(arg).resolve() for arg in sys.argv[1:])
bins = (baseline, candidate)


def run(binary, *args, expected=0):
    p = subprocess.run([str(binary), *map(str, args)], capture_output=True)
    assert p.returncode == expected, (args, p.returncode, p.stdout, p.stderr)
    return p


def digest(data):
    return hashlib.sha256(data).hexdigest()


def manifest(path):
    raw = (path / "manifest.json").read_bytes()
    return raw, json.loads(raw)


def junction(path, target):
    subprocess.run(["cmd.exe", "/d", "/c", "mklink", "/J", str(path), str(target)],
                   check=True, capture_output=True)
    assert os.path.isjunction(path)


with tempfile.TemporaryDirectory(prefix="dfir-cross-") as temp:
    root = Path(temp)
    row = (fixtures / "v3-journal.jsonl").read_bytes().splitlines()[0]
    near = root / "near.jsonl"
    near.write_bytes((row.ljust(511) + b"\n") * 16384)
    rows = root / "rows.jsonl"
    rows.write_bytes((row + b"\n") * 30000)
    datasets = (
        ("journal", "journal", fixtures / "v3-journal.jsonl", ()),
        ("auth", "auth", fixtures / "v3-auth.txt", ("--year", "2025", "--offset", "+08:00", "--boot", "b1")),
        ("audit", "audit", fixtures / "v3-audit.txt", ("--boot", "boot-a")),
        ("near", "journal", near, ()),
        ("rows", "journal", rows, ()),
    )
    for label, fmt, source, options in datasets:
        cases = [root / f"{label}-{k}" for k in range(2)]
        receipts = [root / f"{label}-{k}.sha256" for k in range(2)]
        reports = []
        manifests = []
        for binary, case, receipt in zip(bins, cases, receipts):
            run(binary, "analyze", case, fmt, source, *options, "--receipt", receipt)
            raw, m = manifest(case)
            assert receipt.read_bytes() == (digest(raw) + "\n").encode()
            files = {p.name: p.read_bytes() for p in case.iterdir() if p.name != "manifest.json"}
            assert files["evidence.raw"] == source.read_bytes()
            assert m["files"] == {name: digest(data) for name, data in files.items()}
            reports.append(files)
            manifests.append(re.sub(rb'"created_utc_micros":\d+', b'"created_utc_micros":0', raw))
            for verifier in bins:
                run(verifier, "verify-v3", case, "--receipt", receipt)
        assert reports[0] == reports[1] and manifests[0] == manifests[1]
        print(f"{label}: exact artifacts and normalized manifest, both receipts and cross-replay verified")
    case = root / "journal-1"
    report = case / "report.json"
    original = report.read_bytes()
    original_manifest = (case / "manifest.json").read_bytes()
    for mutant in (original[:-1], original + b" ", b"X" + original[1:]):
        report.write_bytes(mutant)
        assert b"Hash mismatch" in run(candidate, "verify-v3", case, expected=2).stderr
        (case / "manifest.json").write_bytes(original_manifest.replace(digest(original).encode(), digest(mutant).encode()))
        assert b"Report does not match replayed evidence" in run(candidate, "verify-v3", case, expected=2).stderr
        (case / "manifest.json").write_bytes(original_manifest)
    with report.open("wb") as f:
        f.truncate(16 * 1024 * 1024 + 1)
    run(candidate, "verify-v3", case, expected=2)
    report.write_bytes(original)
    huge = root / "too-large"
    with huge.open("wb") as f:
        f.truncate(8 * 1024 * 1024 + 1)
    run(candidate, "analyze", root / "reject", "journal", huge, expected=2)
    too_many = root / "too-many"
    too_many.write_bytes(b"\n" * 30001)
    run(candidate, "analyze", root / "reject-lines", "journal", too_many, expected=2)
    receipt = root / "journal-1.sha256"
    saved = receipt.read_bytes()
    receipt.write_bytes(b"0" * 64 + b"\n")
    run(candidate, "verify-v3", case, "--receipt", receipt, expected=2)
    receipt.write_bytes(saved)
    # Report tampering with a real symlink: mandatory on Linux. Windows
    # environments without symlink privilege still must exercise actual junctions.
    report.unlink()
    file_link = False
    try:
        report.symlink_to(root / "journal-0" / "report.json")
        file_link = True
    except OSError as e:
        if os.name != "nt" or e.winerror != 1314:
            raise
        print("Windows file symlink denied (1314); exercising actual junction reparse controls")
    if file_link:
        run(candidate, "verify-v3", case, expected=2)
        report.unlink()
        print("Actual file symlink report rejection verified")
    if os.name == "nt":
        junction(report, root / "journal-0")
        run(candidate, "verify-v3", case, expected=2)
        report.rmdir()
        link = root / "linked-case"
        junction(link, case)
        run(candidate, "verify-v3", link, expected=2)
        link.rmdir()
        print("Actual Windows report-leaf and case-directory junction reparse rejection verified")
    report.write_bytes(original)
    run(candidate, "verify-v3", case, "--receipt", receipt)
    print("Tamper, caps, reparse and restored receipt verified")
