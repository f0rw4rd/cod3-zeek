#!/usr/bin/env python3
"""Run every trace through Zeek and compare the notices it raises with the
`expected_notices` list in the trace's sidecar JSON.

A sidecar with a list (possibly empty) is a test: the set of notice types
raised must equal it exactly. An optional "expected_notice_src" maps a
notice type to the address it must name as src. A sidecar without the key is informational:
its notices are printed, not judged. Logged analyzer violations always
fail, as do reporter.log warnings and errors. A "zeek_args" list is appended to the Zeek command line (option
redefs).

Runs inside the toolchain container:

    tools/run-zeek.sh python3 tools/check_expected.py [TRACE_GLOB ...] [-v]
    python3 tools/check_expected.py --dir examples      # the zkg test_command

Exit status is non-zero when any test trace fails or no trace is found.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TRACES = ROOT / "testing" / "Traces"
HLTO = ROOT / "build" / "codesys.hlto"
SCRIPTS = ROOT / "scripts"


def zeek_log(path: Path) -> list[dict]:
    """Parse a Zeek TSV log into dicts (empty if the log is absent)."""
    if not path.exists():
        return []
    fields: list[str] = []
    rows = []
    for line in path.read_text(errors="replace").splitlines():
        if line.startswith("#fields"):
            fields = line.split("\t")[1:]
        elif line and not line.startswith("#"):
            rows.append(dict(zip(fields, line.split("\t"))))
    return rows


def run_trace(pcap: Path, zeek_args: list[str]) -> tuple[list[dict], list[str]]:
    with tempfile.TemporaryDirectory() as tmp:
        proc = subprocess.run(
            ["zeek", "-C", "-r", str(pcap), str(HLTO), str(SCRIPTS), *zeek_args],
            cwd=tmp, capture_output=True, text=True,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"zeek failed on {pcap.name}:\n{proc.stderr}")
        notices = zeek_log(Path(tmp) / "notice.log")
        violations = [
            f"{r.get('analyzer_name')}: {r.get('failure_reason')}"
            for r in zeek_log(Path(tmp) / "analyzer.log")
            if "CODESYS" in r.get("analyzer_name", "")
        ]
        # Script warnings and errors (runtime errors, iterator invalidation,
        # ...) are bugs too.
        violations += [
            f"reporter {r.get('level')}: {r.get('message')} ({r.get('location')})"
            for r in zeek_log(Path(tmp) / "reporter.log")
            if r.get("level") in ("Reporter::WARNING", "Reporter::ERROR")
        ]
    return notices, violations


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("globs", nargs="*", help="trace globs under the trace directory (default: every trace)")
    ap.add_argument("--dir", type=Path, default=TRACES,
                    help="trace directory (default: testing/Traces; --dir examples uses the bundled capture)")
    ap.add_argument("-v", "--verbose", action="store_true", help="print each notice message")
    args = ap.parse_args()

    traces = args.dir if args.dir.is_absolute() else ROOT / args.dir
    # testing/Traces has one folder per section; --dir folders are flat.
    globs = args.globs or (["*/*.pcap*"] if traces == TRACES else ["*.pcap*"])
    pcaps = sorted({p for g in globs for p in traces.glob(g) if p.suffix in (".pcap", ".pcapng")})
    if not pcaps:
        print(f"no traces found in {traces}", file=sys.stderr)
        return 1
    failed = passed = info = 0
    for pcap in pcaps:
        sidecar = pcap.with_suffix(".json")
        meta = json.loads(sidecar.read_text()) if sidecar.exists() else {}
        expected = meta.get("expected_notices")
        notices, violations = run_trace(pcap, list(meta.get("zeek_args") or []))
        got = sorted({n["note"] for n in notices})
        name = str(pcap.relative_to(traces).with_suffix(""))

        # Optional: {note: source address} that notice must name as src.
        wrong_src = []
        for note, src in (meta.get("expected_notice_src") or {}).items():
            srcs = {n.get("src") for n in notices if n["note"] == note}
            if srcs and srcs != {src}:
                wrong_src.append(f"{note}: src={sorted(srcs)} expected {src}")

        if violations or wrong_src:
            status = "FAIL"
        elif expected is None:
            status = "INFO"
        else:
            status = "PASS" if got == sorted(set(expected)) else "FAIL"

        failed += status == "FAIL"
        passed += status == "PASS"
        info += status == "INFO"

        line = f"{status}  {name:58s} got={got}"
        if expected is not None and status == "FAIL":
            line += f" expected={sorted(set(expected))}"
        print(line)
        for v in violations:
            print(f"      violation: {v}")
        for w in wrong_src:
            print(f"      wrong source: {w}")
        if args.verbose or status == "FAIL":
            for n in notices:
                print(f"      {n['note']}: {n['msg']}")

    print(f"\n{passed} passed, {failed} failed, {info} informational ({len(pcaps)} traces)")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
