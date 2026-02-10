# Defensive Keylogger Awareness Tools

This document provides a detailed, client-ready overview of the Keylogger Defense Tools project. It explains goals, capabilities, usage, configuration, limitations, and how to collaborate or integrate the tools into a broader security workflow.

## Executive Summary

This repository contains two small, defensive utilities designed for awareness and triage:

- **Process Detector**: A heuristic scanner that identifies processes accessing input devices (e.g., `/dev/input/*`) and flags suspicious process names.
- **Consent-Based Demo App**: A controlled GUI demonstration that captures keystrokes only inside its own window to explain how key events can be recorded safely and ethically.

These tools do **not** capture system-wide keystrokes, do **not** bypass OS security controls, and are intended for authorized, local use only.

## Intended Audience

- Security teams validating input-device access on Linux workstations.
- IT administrators performing awareness training and controlled demonstrations.
- Developers and collaborators who want a lightweight, transparent scanner.

## Core Principles

- **Defensive only**: No system-wide key capture and no persistence mechanisms.
- **Transparency**: Simple, readable code intended for inspection and audits.
- **Least privilege**: Runs as a user process and relies on standard `/proc` data.
- **Consent first**: The demo app explicitly communicates that consent is required.

## Project Structure

- `detector.py`: Input-device process scanner with CSV/JSON export, filters, and baseline compare.
- `demo_app.py`: GUI demo that logs keys only inside its own window.
- `README.md`: Quick-start usage notes.
- `DOCUMENTATION.md`: Extended, client-ready documentation.

## Architecture Overview

### Detector Flow

1. Enumerate PIDs from `/proc`.
2. Read process metadata (name, cmdline, user, PPID, executable path, start time).
3. Inspect each process file descriptor for paths under `/dev/input/*` or `/dev/uinput`.
4. Apply a simple heuristic based on suspicious keywords.
5. Optionally filter and output results (table, JSON, or CSV).
6. Optionally save or compare against a baseline snapshot.

### Demo App Flow

1. Display a consent banner.
2. Log keypresses only while the app window is focused.
3. Highlight special keys (e.g., Enter, Backspace).
4. Provide Start/Stop logging toggle and event count status.
5. Allow export to TXT or CSV.

## Features in Detail

### Detector Features

- **Input Device Scan**: Detects processes with open FDs to input devices.
- **Heuristic Name Check**: Flags names or cmdlines with suspicious keywords.
- **Allowlist**: Filters known, expected desktop processes.
- **Output Formats**: Human-readable table, JSON, or CSV.
- **Filtering**: Minimum score and hide-allowlisted options.
- **Baseline Save/Compare**: Capture a known-good state and compare later.

### Demo App Features

- **Consent Banner**: Explicit warning for ethical usage.
- **Window-Only Logging**: No system-wide key capture.
- **Start/Stop Logging**: Pause event logging without closing the app.
- **Status Bar**: Shows logging state and event count.
- **Export**: Save logs to TXT or CSV.

## Installation

Requirements:

- Python 3.8+ (tested on Ubuntu; no external packages required)

Optional:

- `tkinter` for the demo app (usually bundled with Python on Linux)

## Usage

### Run Detector (Table Output)

```bash
python3 detector.py
```

### JSON Output

```bash
python3 detector.py --json
```

### CSV Output

```bash
python3 detector.py --csv findings.csv
```

### Filter by Score and Hide Allowlisted

```bash
python3 detector.py --min-score 3 --hide-allowlisted
```

### Save Baseline

```bash
python3 detector.py --baseline-save baseline.json
```

### Compare Against Baseline

```bash
python3 detector.py --baseline-compare baseline.json
```

### Run Demo App

```bash
python3 demo_app.py
```

## Detector Output Details

### Table Columns

- **PID**: Process ID
- **NAME**: Kernel process name
- **USER**: Effective user
- **PPID**: Parent PID
- **EXE**: Executable filename
- **START**: Human-readable start time
- **SUSPICIOUS_NAME**: Heuristic match (yes/no)
- **ALLOWLISTED**: Known safe process (yes/no)
- **INPUT_DEVICES**: Input device file paths

### JSON Schema (Example)

```json
[
  {
    "pid": 1234,
    "name": "example",
    "cmdline": "/usr/bin/example --flag",
    "user": "alice",
    "ppid": 1,
    "exe": "/usr/bin/example",
    "start_time": "2026-02-10 11:22:33",
    "input_devices": ["/dev/input/event3"],
    "suspicious_name": false,
    "allowlisted": false,
    "score": 3
  }
]
```

### CSV Columns

- `pid`, `name`, `cmdline`, `user`, `ppid`, `exe`, `start_time`,
  `input_devices`, `suspicious_name`, `allowlisted`, `score`

## Configuration

You can provide a JSON config file to customize allowlists and suspicious patterns.

### Example Config

```json
{
  "allowlist": ["gnome-shell", "Xorg"],
  "suspicious_patterns": ["keylog", "keyboard", "hook"]
}
```

### Config Usage

```bash
python3 detector.py --config detector_config.json
```

## Baseline Workflow

A baseline captures a snapshot of current findings, focusing on process identity
and input-device access.

Typical workflow:

1. Save baseline on a clean, known-good system.
2. Run compare mode during routine checks or incident triage.
3. Investigate new processes or new input-device usage.

## Security and Privacy Notes

- This tool does **not** monitor keyboard input globally.
- The demo app only logs keys typed inside its own window.
- Detector results may include process names and command lines; treat output as sensitive.

## Limitations

- Access to `/proc/<pid>/fd` may be restricted on hardened systems.
- This does not detect kernel-level or firmware-based keyloggers.
- Name heuristics are intentionally simple and may produce false positives.

## Troubleshooting

- **No findings**: The system may restrict `/proc`, or no processes currently access `/dev/input`.
- **Unexpected allowlisted process**: Update the allowlist in config to match your environment.
- **Demo app does not open**: Ensure `tkinter` is available for your Python install.

## Ethical Use Policy

- Use only with explicit consent and in accordance with local law.
- Do not deploy as a monitoring tool.
- This project is for defensive awareness and education only.

## Roadmap Ideas

- Optional PID ownership checks against user sessions.
- Diff output in JSON format for automated pipelines.
- Expanded allowlist templates per desktop environment.

## Collaboration Guide

- Keep changes small and well-documented.
- Prefer simple, readable logic over complex heuristics.
- Update `DOCUMENTATION.md` when adding features.

## Contact and Support

If you are evaluating this project for internal adoption or collaboration,
open an issue or reach out through your standard engineering channel.
