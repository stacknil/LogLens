#!/usr/bin/env python3
"""Compare two Linux LogLens CLIs on matched synthetic username and source counts."""
import argparse
import json
import os
from pathlib import Path
from statistics import median
import subprocess
import time

REPORTS = ("report.json", "report.md", "findings.csv", "warnings.csv")
PAIRS = 6


def write_input(path, lines, users, sources, hosts=None):
    with path.open("w", encoding="ascii") as log:
        for i in range(lines):
            if hosts:
                # Five attempts per subject, or one source with varying usernames.
                source = i // 5 if sources > 1 else 0
                log.write(f"Mar 10 08:11:22 example-host-{1 + i % hosts} sshd[4200]: "
                          f"Failed password for user-{i % users:05} from "
                          f"2001:db8:{source:04x}::1 port 50101 ssh2\n")
                continue
            # Keep one source inside 10 minutes, or space repeat sources over 15 minutes apart.
            second = i // 8 if sources == 1 else i
            clock = f"{second // 3600:02}:{second // 60 % 60:02}:{second % 60:02}"
            log.write(f"Mar 10 {clock} example-host sshd[4200]: Failed password for "
                      f"user-{i % users:05} from 2001:db8:{i % sources:04x}::1 port 50101 ssh2\n")


def check_reference(directory, lines, users, sources=1, hosts=None):
    report = json.loads((directory / "report.json").read_text(encoding="utf-8"))
    if report["parsed_event_count"] != lines or report["warning_count"] != 0:
        raise ValueError(f"Unexpected parse counts in {directory}")
    if hosts:
        expected_count = sources + int(users > 1)
        summaries = report.get("host_summaries", [])
        expected_hosts = [f"example-host-{i + 1}" for i in range(hosts)] if hosts > 1 else []
        if ([s["hostname"] for s in summaries] != expected_hosts
                or len(report["findings"]) != expected_count
                or report["finding_count"] != expected_count
                or any(s["finding_count"] != expected_count or s["parsed_event_count"] != lines // hosts
                       for s in summaries)):
            raise ValueError(f"Unexpected host attribution in {directory}")
        if users == 1:
            subjects = {f"2001:db8:{i:04x}::1" for i in range(sources)}
            actual = {f["subject"] for f in report["findings"] if f["rule"] == "brute_force"}
            if actual != subjects:
                raise ValueError(f"Unexpected brute-force subjects in {directory}")
            return
    expected = {"brute_force", "multi_user_probing"} if users > 1 else set()
    findings = {item["rule"]: item for item in report["findings"]}
    if findings.keys() != expected or len(report["findings"]) != len(expected):
        raise ValueError(f"Unexpected findings in {directory}")
    if expected:
        probing = findings["multi_user_probing"]
        names = [f"user-{i:05}" for i in range(users)]
        if probing["usernames"] != names or probing["observed_count"] != users:
            raise ValueError(f"Unexpected username set in {directory}")
        ids = [f"line:{i + 1}" for i in range(lines)]
        for item in findings.values():
            if item["event_count"] != lines or item["evidence_event_ids"] != ids:
                raise ValueError(f"Unexpected evidence in {directory}")


def measure(case, builds, lines, users, sources, hosts=None):
    case.mkdir()
    source = case / "input.log"
    write_input(source, lines, users, sources, hosts)
    samples = []
    reference = case / "baseline-0"
    for trial in range(PAIRS + 1):
        # Warm up both binaries once, then balance which build runs first.
        order = builds if trial == 0 or trial % 2 else builds[::-1]
        for label, binary in order:
            target = case / f"{label}-{trial}"
            metrics = target.with_suffix(".rss")
            command = ["/usr/bin/time", "-f", "%M", "-o", metrics.name, str(binary),
                       "--mode", "syslog", "--year", "2026", "--csv", source.name, target.name]
            start = time.perf_counter_ns()
            # Wait for pipe EOF so timed waits do not round short runs up to a polling interval.
            run = subprocess.run(command, cwd=case, capture_output=True, check=True, timeout=60)
            wall_ms = (time.perf_counter_ns() - start) / 1e6
            if run.stderr:
                raise ValueError(f"Unexpected diagnostics for {target}: {run.stderr!r}")
            if target == reference:
                check_reference(reference, lines, users, sources, hosts)
            for name in REPORTS:
                if (target / name).read_bytes() != (reference / name).read_bytes():
                    raise ValueError(f"Output mismatch in {target / name}")
            if trial:
                samples.append(dict(trial=trial, build=label, wall_ms=wall_ms,
                                    peak_rss_kib=int(metrics.read_text())))
    result = dict(lines=lines, users=users, sources=sources, input_bytes=source.stat().st_size,
                  samples=samples)
    if hosts:
        result["hosts"] = hosts
    for label, _ in builds:
        rows = [row for row in samples if row["build"] == label]
        result[label] = {key: median(row[key] for row in rows) for key in ("wall_ms", "peak_rss_kib")}
    print(case.name, result["baseline"], result["candidate"], flush=True)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", type=Path, required=True)
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--host-summaries", action="store_true",
                        help="Add matched single- and multi-host report workloads")
    args = parser.parse_args()
    if args.baseline.samefile(args.candidate):
        parser.error("Supply distinct baseline and candidate binaries")
    builds = [("baseline", args.baseline.resolve()), ("candidate", args.candidate.resolve())]
    cpu = min(os.sched_getaffinity(0))
    os.sched_setaffinity(0, {cpu})
    args.output.mkdir(parents=True)
    cases = []
    for lines in (1024, 2048, 4096):
        for users in (8, lines):
            case = args.output / f"lines-{lines}-users-{users}"
            cases.append(measure(case, builds, lines, users, 1))
    for sources in (1024, 65536):
        case = args.output / f"lines-65536-sources-{sources}"
        cases.append(measure(case, builds, 65536, 1, sources))
    if args.host_summaries:
        for lines in (5000, 10000, 20000):
            for users, sources in ((1, 1), (1, lines // 5), (lines, 1)):
                for hosts in (1, 2):
                    case = args.output / f"lines-{lines}-users-{users}-sources-{sources}-hosts-{hosts}"
                    cases.append(measure(case, builds, lines, users, sources, hosts))
    results = dict(cpu=cpu, pairs=PAIRS, cases=cases)
    (args.output / "results.json").write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
