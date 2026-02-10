# Defensive Keylogger Awareness Tools (Ubuntu)

This repository contains two small, defensive utilities:

1) `detector.py` - Heuristic process scanner that looks for processes accessing input devices and flags suspicious names. This is for awareness and triage only.
2) `demo_app.py` - A consent-based demo that logs keystrokes only inside its own window to illustrate how keystroke data can be captured in a controlled, safe way.

## Legal and Ethical Notice

- Do not use these tools to monitor anyone without their explicit consent.
- These tools are meant for defensive education and local, authorized testing only.
- Laws vary by jurisdiction. You are responsible for compliance.

## What This Does

- Lists processes that currently have file descriptors open to `/dev/input/*` or `/dev/uinput`.
- Flags processes with suspicious names (very simple heuristic).
- Provides a minimal keystroke demo that stays inside its own app window.

## What This Does NOT Do

- It does not capture system-wide keystrokes.
- It does not bypass OS protections or security controls.
- It does not install drivers, hooks, or kernel modules.

## Requirements

- Python 3.8+ (Ubuntu default is fine)
- No external packages

## Usage

### 1) Run the detector

```bash
python3 detector.py
```

Optional output in JSON:

```bash
python3 detector.py --json
```

Optional output in CSV:

```bash
python3 detector.py --csv findings.csv
```

Filter by score and hide allowlisted entries:

```bash
python3 detector.py --min-score 3 --hide-allowlisted
```

Load a JSON config (allowlist + suspicious patterns):

```bash
python3 detector.py --config detector_config.json
```

Save a baseline and compare later:

```bash
python3 detector.py --baseline-save baseline.json
python3 detector.py --baseline-compare baseline.json
```

Config format example:

```json
{

  "allowlist": ["gnome-shell", "Xorg"],
  "suspicious_patterns": ["keylog", "keyboard", "hook"]
}
```

### 2) Run the demo app

```bash
python3 demo_app.py
```

Type inside the window to see logged key events. Use Save TXT/CSV to write a local log file.
Use Start/Stop to pause logging, and watch the status bar for event count.

## Interpreting Detector Results

- A process accessing `/dev/input/*` is not necessarily malicious. Desktop shells, login managers, and accessibility tools often require access.
- Suspicious names are just a heuristic. False positives are expected.
- If a process looks unusual, investigate it with system tools (`ps`, `lsof`, `systemctl status`, etc.).

## Limitations

- Access to `/proc/<pid>/fd` can be restricted; some processes may be hidden.
- This does not detect kernel-level malware or firmware-based logging.
- It does not analyze network traffic or persistence mechanisms.

## Precautions

- Never run untrusted binaries as root.
- Keep your system updated.
- Use MFA for important accounts.
- Monitor security logs for unusual activity.

## Uninstall

Delete the folder. No system changes are made.
