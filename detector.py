#!/usr/bin/env python3
"""
Defensive process scanner for input-device access.

This script enumerates running processes and checks for open file descriptors
pointing to input devices under /dev/input or /dev/uinput. It also applies a
very simple name heuristic to highlight potentially suspicious processes.

This is a defensive awareness tool, not a forensic scanner.
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import json
import os
import pwd
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, List, Tuple

# Only treat these device paths as input activity signals.
INPUT_PREFIXES = (
    "/dev/input/",
    "/dev/uinput",
)

# Simple name/command heuristics. Tune via config if needed.
SUSPICIOUS_NAME_PATTERNS = (
    r"keylog",
    r"keystroke",
    r"keyboard",
    r"hook",
    r"spy",
    r"stealth",
    r"sniffer",
)

# Common desktop processes that may legitimately access input devices.
ALLOWLIST = {
    "at-spi-bus-launcher",
    "at-spi2-registryd",
    "gdm",
    "gdm3",
    "gdm-session-worker",
    "gdm-x-session",
    "gnome-shell",
    "gnome-session-binary",
    "gnome-settings-daemon",
    "ibus-daemon",
    "ibus-portal",
    "ibus-x11",
    "mutter",
    "Xorg",
    "Xwayland",
    "systemd-logind",
    "pipewire",
    "wireplumber",
    "pulseaudio",
    "udevd",
}


@dataclass
class ProcessFinding:
    pid: int
    name: str
    cmdline: str
    user: str
    ppid: int
    exe: str
    start_time: str
    input_devices: List[str]
    suspicious_name: bool
    allowlisted: bool

    @property
    def score(self) -> int:
        # Heuristic scoring used for filtering and sort order.
        score = 0
        if self.input_devices:
            score += 3
        if self.suspicious_name:
            score += 2
        return score


def iter_pids() -> List[int]:
    # /proc lists active processes as numeric directories.
    return [int(entry) for entry in os.listdir("/proc") if entry.isdigit()]


def read_comm(pid: int) -> str:
    # Short process name from kernel.
    try:
        return Path(f"/proc/{pid}/comm").read_text(encoding="utf-8", errors="ignore").strip()
    except OSError:
        return ""


def read_cmdline(pid: int) -> str:
    # Full command line may contain useful context.
    try:
        raw = Path(f"/proc/{pid}/cmdline").read_bytes()
    except OSError:
        return ""
    if not raw:
        return ""
    parts = [p.decode(errors="ignore") for p in raw.split(b"\0") if p]
    return " ".join(parts)


def read_user(pid: int) -> str:
    # Map real UID to a username for quick triage.
    try:
        status = Path(f"/proc/{pid}/status").read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return "?"
    for line in status.splitlines():
        if line.startswith("Uid:"):
            parts = line.split()
            if len(parts) >= 2:
                try:
                    return pwd.getpwuid(int(parts[1])).pw_name
                except KeyError:
                    return parts[1]
    return "?"


def read_exe(pid: int) -> str:
    # Resolved executable path, if available.
    try:
        return os.readlink(f"/proc/{pid}/exe")
    except OSError:
        return ""


def read_proc_btime() -> int:
    # System boot time, used to compute process start time.
    try:
        for line in Path("/proc/stat").read_text(encoding="utf-8", errors="ignore").splitlines():
            if line.startswith("btime "):
                return int(line.split()[1])
    except OSError:
        return 0
    return 0


def read_ppid_and_start(pid: int, btime: int, clock_ticks: int) -> Tuple[int, str]:
    # Parse /proc/<pid>/stat to extract PPID and start time.
    try:
        raw = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return 0, ""
    end = raw.rfind(")")
    if end == -1:
        return 0, ""
    rest = raw[end + 1 :].strip()
    parts = rest.split()
    if len(parts) < 20:
        return 0, ""
    try:
        ppid = int(parts[1])
        start_ticks = int(parts[19])
    except ValueError:
        return 0, ""
    if btime <= 0 or clock_ticks <= 0:
        return ppid, ""
    start_ts = btime + (start_ticks / clock_ticks)
    start_time = dt.datetime.fromtimestamp(start_ts).strftime("%Y-%m-%d %H:%M:%S")
    return ppid, start_time


def find_input_fds(pid: int) -> List[str]:
    # Enumerate FDs that point to input devices.
    fd_dir = Path(f"/proc/{pid}/fd")
    if not fd_dir.exists():
        return []
    devices: List[str] = []
    try:
        for fd in fd_dir.iterdir():
            try:
                target = os.readlink(fd)
            except OSError:
                continue
            if any(target.startswith(prefix) for prefix in INPUT_PREFIXES):
                devices.append(target)
    except OSError:
        return []
    return sorted(set(devices))


def is_suspicious_name(name: str, cmdline: str, patterns: Iterable[str]) -> bool:
    # Regex match over process name + cmdline.
    combined = f"{name} {cmdline}".lower()
    return any(re.search(pattern, combined) for pattern in patterns)


def load_config(path: str | None) -> Tuple[set[str], List[str]]:
    # Merge defaults with optional JSON config.
    allowlist = set(ALLOWLIST)
    patterns = list(SUSPICIOUS_NAME_PATTERNS)
    if not path:
        return allowlist, patterns
    try:
        raw = Path(path).read_text(encoding="utf-8")
        payload = json.loads(raw)
    except (OSError, json.JSONDecodeError) as exc:
        raise SystemExit(f"Failed to load config: {exc}") from exc

    if isinstance(payload, dict):
        if "allowlist" in payload:
            allowlist = {str(item) for item in payload["allowlist"]}
        if "suspicious_patterns" in payload:
            patterns = [str(item) for item in payload["suspicious_patterns"]]
    return allowlist, patterns


def save_baseline(path: str, findings: List[ProcessFinding]) -> None:
    # Baseline focuses on identity + input device usage.
    payload = [
        {
            "pid": f.pid,
            "name": f.name,
            "cmdline": f.cmdline,
            "user": f.user,
            "ppid": f.ppid,
            "exe": f.exe,
            "start_time": f.start_time,
            "input_devices": f.input_devices,
        }
        for f in findings
    ]
    Path(path).write_text(json.dumps(payload, indent=2), encoding="utf-8")


def load_baseline(path: str) -> List[Dict[str, object]]:
    # Basic validation to avoid confusing inputs.
    try:
        raw = Path(path).read_text(encoding="utf-8")
        payload = json.loads(raw)
    except (OSError, json.JSONDecodeError) as exc:
        raise SystemExit(f"Failed to load baseline: {exc}") from exc
    if not isinstance(payload, list):
        raise SystemExit("Baseline file is not a list")
    return [item for item in payload if isinstance(item, dict)]


def compare_baseline(baseline: List[Dict[str, object]], current: List[ProcessFinding]) -> str:
    # Compare by name/cmdline/exe tuple to avoid volatile PIDs.
    def key_from_item(item: Dict[str, object]) -> Tuple[str, str, str]:
        return (
            str(item.get("name", "")),
            str(item.get("cmdline", "")),
            str(item.get("exe", "")),
        )

    def key_from_finding(finding: ProcessFinding) -> Tuple[str, str, str]:
        return (finding.name, finding.cmdline, finding.exe)

    baseline_map = {key_from_item(item): item for item in baseline}
    current_map = {key_from_finding(f): f for f in current}

    new_keys = sorted(k for k in current_map if k not in baseline_map)
    missing_keys = sorted(k for k in baseline_map if k not in current_map)

    device_changes: List[str] = []
    for key, finding in current_map.items():
        if key not in baseline_map:
            continue
        base_devices = set(baseline_map[key].get("input_devices", []) or [])
        current_devices = set(finding.input_devices)
        added = sorted(current_devices - base_devices)
        if added:
            device_changes.append(f"{finding.name} ({finding.pid}) new devices: {', '.join(added)}")

    lines: List[str] = ["Baseline comparison:"]
    if new_keys:
        lines.append(f"- New processes: {len(new_keys)}")
        lines.extend(f"  - {name} :: {cmdline}" for name, cmdline, _ in new_keys[:10])
        if len(new_keys) > 10:
            lines.append(f"  - ... {len(new_keys) - 10} more")
    else:
        lines.append("- New processes: 0")

    if missing_keys:
        lines.append(f"- Missing processes: {len(missing_keys)}")
        lines.extend(f"  - {name} :: {cmdline}" for name, cmdline, _ in missing_keys[:10])
        if len(missing_keys) > 10:
            lines.append(f"  - ... {len(missing_keys) - 10} more")
    else:
        lines.append("- Missing processes: 0")

    if device_changes:
        lines.append(f"- New input-device usage: {len(device_changes)}")
        lines.extend(f"  - {line}" for line in device_changes[:10])
        if len(device_changes) > 10:
            lines.append(f"  - ... {len(device_changes) - 10} more")
    else:
        lines.append("- New input-device usage: 0")

    return "\n".join(lines)


def collect_findings(
    allowlist: set[str],
    patterns: Iterable[str],
    min_score: int,
    hide_allowlisted: bool,
) -> List[ProcessFinding]:
    # Main scan loop: gather metadata, score, and filter.
    findings: List[ProcessFinding] = []
    btime = read_proc_btime()
    clock_ticks = int(os.sysconf("SC_CLK_TCK"))
    for pid in iter_pids():
        name = read_comm(pid)
        cmdline = read_cmdline(pid)
        input_devices = find_input_fds(pid)
        suspicious = is_suspicious_name(name, cmdline, patterns)
        allowlisted = name in allowlist
        user = read_user(pid)
        exe = read_exe(pid)
        ppid, start_time = read_ppid_and_start(pid, btime, clock_ticks)

        finding = ProcessFinding(
            pid=pid,
            name=name or "?",
            cmdline=cmdline,
            user=user,
            ppid=ppid,
            exe=exe,
            start_time=start_time,
            input_devices=input_devices,
            suspicious_name=suspicious,
            allowlisted=allowlisted,
        )

        # Only return interesting entries unless explicitly allowed.
        if not (input_devices or suspicious):
            continue
        if hide_allowlisted and allowlisted:
            continue
        if finding.score < min_score:
            continue
        findings.append(finding)
    return sorted(findings, key=lambda f: (-f.score, f.pid))


def format_table(findings: List[ProcessFinding]) -> str:
    # Human-readable table output for CLI.
    if not findings:
        return "No suspicious input-device activity detected."

    rows: List[Tuple[str, str, str, str, str, str, str, str]] = []
    for f in findings:
        devices = ", ".join(f.input_devices) if f.input_devices else "-"
        exe = Path(f.exe).name if f.exe else "-"
        start = f.start_time or "-"
        rows.append(
            (
                str(f.pid),
                f.name,
                f.user,
                str(f.ppid) if f.ppid else "-",
                exe,
                start,
                "yes" if f.suspicious_name else "no",
                "yes" if f.allowlisted else "no",
                devices,
            )
        )

    headers = (
        "PID",
        "NAME",
        "USER",
        "PPID",
        "EXE",
        "START",
        "SUSPICIOUS_NAME",
        "ALLOWLISTED",
        "INPUT_DEVICES",
    )
    widths = [len(h) for h in headers]
    for row in rows:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], len(cell))

    def fmt_row(row: Tuple[str, ...]) -> str:
        # Pad each column to align output.
        return "  ".join(cell.ljust(widths[i]) for i, cell in enumerate(row))

    lines = [fmt_row(headers), "  ".join("-" * w for w in widths)]
    lines.extend(fmt_row(r) for r in rows)
    return "\n".join(lines)


def write_csv(findings: List[ProcessFinding], path: str) -> None:
    # CSV export for easy spreadsheet or SIEM import.
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(
            [
                "pid",
                "name",
                "cmdline",
                "user",
                "ppid",
                "exe",
                "start_time",
                "input_devices",
                "suspicious_name",
                "allowlisted",
                "score",
            ]
        )
        for f in findings:
            writer.writerow(
                [
                    f.pid,
                    f.name,
                    f.cmdline,
                    f.user,
                    f.ppid,
                    f.exe,
                    f.start_time,
                    ";".join(f.input_devices),
                    f.suspicious_name,
                    f.allowlisted,
                    f.score,
                ]
            )


def main() -> int:
    # CLI entry point with optional baseline and output formats.
    parser = argparse.ArgumentParser(description="Defensive input-device process scanner")
    parser.add_argument("--json", action="store_true", help="output JSON")
    parser.add_argument("--csv", metavar="PATH", help="write CSV to file")
    parser.add_argument("--config", metavar="PATH", help="load allowlist/patterns JSON config")
    parser.add_argument("--min-score", type=int, default=0, help="minimum score to include")
    parser.add_argument("--hide-allowlisted", action="store_true", help="hide allowlisted entries")
    parser.add_argument("--baseline-save", metavar="PATH", help="save baseline JSON")
    parser.add_argument("--baseline-compare", metavar="PATH", help="compare against baseline JSON")
    args = parser.parse_args()

    if args.json and args.csv:
        raise SystemExit("Choose only one output format: --json or --csv")
    if args.baseline_compare and (args.json or args.csv):
        raise SystemExit("Baseline compare cannot be combined with --json or --csv")

    allowlist, patterns = load_config(args.config)
    findings = collect_findings(
        allowlist=allowlist,
        patterns=patterns,
        min_score=args.min_score,
        hide_allowlisted=args.hide_allowlisted,
    )

    if args.baseline_compare:
        baseline = load_baseline(args.baseline_compare)
        print(compare_baseline(baseline, findings))
        print()

    if args.baseline_save:
        save_baseline(args.baseline_save, findings)
        print(f"Saved baseline to {args.baseline_save}")
        print()

    if args.csv:
        write_csv(findings, args.csv)
        print(f"Wrote CSV to {args.csv}")
    elif args.json:
        payload = [
            {
                "pid": f.pid,
                "name": f.name,
                "cmdline": f.cmdline,
                "user": f.user,
                "ppid": f.ppid,
                "exe": f.exe,
                "start_time": f.start_time,
                "input_devices": f.input_devices,
                "suspicious_name": f.suspicious_name,
                "allowlisted": f.allowlisted,
                "score": f.score,
            }
            for f in findings
        ]
        print(json.dumps(payload, indent=2))
    else:
        print(format_table(findings))

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
