#!/usr/bin/env python3
"""Run one Kani harness of src/proofs.rs under a resident-memory cap.

    python3 scripts/kani/run.py <harness> [--mutant FILE OLD NEW --expect ASSERTION...] [--timeout S]

One harness per call. Before the run, the system must report at least 25 %
free memory; otherwise the driver waits and, if that does not happen, exits
without running. The whole process group is killed above 4096 MB resident or
past the timeout: such a run has no verdict, never a proof.

Baseline (no --mutant): every assertion must succeed and every cover must be
Satisfied. Mutant: OLD must occur exactly once in FILE; FILE is backed up,
mutated, verified, then restored from the backup with cp and compared with
cmp. The mutant is killed only if exactly the named assertions fail and
every other check is a success.

A receipt (command, verdict, time, peak RSS, the Kani JSON and the log) is
written to a new directory under $KANI_REPORTS (default: target/kani-reports).
"""
import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
VERIF = Path("/Users/lupodevelop/Git/GitHub/skeg-verification")
sys.path.insert(0, str(VERIF / "models/metric-space-lab"))
from scilab_guard import run_capped  # noqa: E402

LAUNCHER = VERIF / ".tools/kani-installer/bin/cargo-kani"
PREFIX = "proofs::harnesses::"
RSS_CAP_MB = 4096
MIN_FREE_PCT = 25


def free_pct():
    out = subprocess.run(["memory_pressure"], capture_output=True, text=True).stdout
    return int(re.search(r"free percentage: (\d+)%", out).group(1))


def wait_for_memory(limit_s=600):
    t0 = time.monotonic()
    while (pct := free_pct()) < MIN_FREE_PCT:
        if time.monotonic() - t0 > limit_s:
            raise SystemExit(f"free memory {pct}% stayed below {MIN_FREE_PCT}%: not run")
        time.sleep(30)
    return pct


def judge(data, harness, expect):
    rows = data["verification_results"]["results"]
    if data["metadata"]["kani_version"] != "0.68.0":
        return "kani version"
    if [r["harness_id"] for r in rows] != [harness]:
        return "incomplete harness set"
    row = rows[0]
    if row.get("status") not in ("Success", "Failure") or not row["checks"]:
        return f"no verdict: {row.get('status')}"
    failed, asserts = set(), 0
    for c in row["checks"]:
        d = c["description"].strip('"')
        if c["category"] == "cover":
            if expect is None and c["status"] != "Satisfied":
                return f"cover not satisfied: {d}"
        elif c["category"] == "assertion":
            asserts += 1
            if c["status"] == "Failure":
                failed.add(d)
            elif c["status"] not in ("Success", "Unreachable"):
                return f"undetermined assertion {d}: {c['status']}"
        elif c["status"] not in ("Success", "Unreachable"):
            return f"{c['category']} check {c['status']}: {d}"
    if asserts == 0:
        return "no assertion"
    want = set(expect or ())
    if failed != want:
        return f"failed {sorted(failed)}, expected {sorted(want)}"
    return None


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("harness")
    ap.add_argument("--mutant", nargs=3, metavar=("FILE", "OLD", "NEW"))
    ap.add_argument("--expect", action="append", help="an assertion the mutant must fail (repeatable)")
    ap.add_argument("--name", default="baseline")
    ap.add_argument("--timeout", type=float, default=900)
    a = ap.parse_args()
    if bool(a.mutant) != bool(a.expect):
        raise SystemExit("--mutant and --expect go together")
    harness = PREFIX + a.harness
    reports = Path(os.environ.get("KANI_REPORTS", ROOT / "target/kani-reports"))
    case = reports / f"{time.strftime('%Y%m%d-%H%M%S')}-{a.harness}-{a.name}"
    case.mkdir(parents=True)
    receipt = {"harness": harness, "case": a.name, "verdict": "INCONCLUSIVE",
               "head": subprocess.check_output(["git", "-C", str(ROOT), "rev-parse", "HEAD"], text=True).strip(),
               "src_sha256": {str(f.relative_to(ROOT)): hashlib.sha256(f.read_bytes()).hexdigest()
                              for f in sorted((ROOT / "src").rglob("*.rs"))}}

    target = backup = None
    if a.mutant:
        target = ROOT / a.mutant[0]
        src = target.read_bytes()
        old, new = a.mutant[1].encode(), a.mutant[2].encode()
        if src.count(old) != 1:
            raise SystemExit(f"mutation is not unique in {a.mutant[0]}")
        backup = case / (target.name + ".orig")
        shutil.copy2(target, backup)
        receipt["mutant"] = {"file": a.mutant[0], "old": a.mutant[1], "new": a.mutant[2], "expect": a.expect,
                             "orig_sha256": hashlib.sha256(src).hexdigest()}
        target.write_bytes(src.replace(old, new))
    try:
        receipt["free_pct_before"] = wait_for_memory()
        env = dict(os.environ, KANI_HOME=str(VERIF / ".tools/kani"), CARGO_BUILD_JOBS="1",
                   CARGO_INCREMENTAL="0", CARGO_NET_OFFLINE="true")
        argv = ["nice", "-n", "15", str(LAUNCHER), "kani", "--lib", "-Z", "unstable-options",
                "--export-json", str(case / "result.json"), "--harness-timeout", f"{int(a.timeout)}s",
                "--harness", harness, "--exact"]
        receipt["argv"] = argv
        t0 = time.monotonic()
        try:
            r = run_capped(argv, timeout=a.timeout + 600, rss_cap_mb=RSS_CAP_MB, env=env)
        except (MemoryError, TimeoutError) as e:
            receipt["reason"] = f"{type(e).__name__}: {e}"
        else:
            receipt.update(returncode=r.returncode, seconds=round(time.monotonic() - t0, 1),
                           peak_rss_mb=round(r.peak_rss_mb))
            (case / "kani.log").write_text(r.stdout + r.stderr)
            m = re.search(r"Verification Time: ([\d.]+)s", r.stdout)
            receipt["verification_seconds"] = float(m.group(1)) if m else None
            result = case / "result.json"
            if not result.exists():
                receipt["reason"] = "no result.json"
            else:
                reason = judge(json.loads(result.read_text()), harness, a.expect)
                receipt["reason"] = reason
                if reason is None:
                    receipt["verdict"] = "KILLED" if a.mutant else "PASSED"
                elif not reason.startswith("no verdict"):
                    receipt["verdict"] = "SURVIVED" if a.mutant else "FAILED"
    finally:
        if backup is not None:
            subprocess.run(["cp", str(backup), str(target)], check=True)
            same = subprocess.run(["cmp", str(backup), str(target)]).returncode == 0
            receipt["restored"] = same
            if not same:
                receipt["verdict"] = "RESTORE_FAILED"
        (case / "receipt.json").write_text(json.dumps(receipt, indent=1) + "\n")
    print(json.dumps({k: receipt.get(k) for k in ("harness", "case", "verdict", "reason", "seconds",
                                                    "verification_seconds", "peak_rss_mb", "restored")}))
    return 0 if receipt["verdict"] in ("PASSED", "KILLED") else 1


if __name__ == "__main__":
    sys.exit(main())
