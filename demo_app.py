#!/usr/bin/env python3
"""
Consent-based keystroke demo.

Logs key presses only inside this application window.
This is meant for awareness and education, not monitoring.
"""

from __future__ import annotations

import csv
import datetime as dt
import tkinter as tk
from tkinter import filedialog, messagebox


class KeystrokeDemoApp(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title("Keystroke Demo (Window Only)")
        self.geometry("720x420")

        # In-memory event store for CSV export.
        self.logging_enabled = True
        self.events: list[dict[str, str]] = []

        # Consent banner clarifies scope and intent.
        banner = tk.Label(
            self,
            text=(
                "Consent required: this demo logs keys only inside this window. "
                "Do not use without explicit permission."
            ),
            justify="left",
            wraplength=680,
        )
        banner.pack(fill="x", padx=12, pady=(12, 4))

        # Main log display.
        self.text = tk.Text(self, wrap="word", height=18)
        self.text.pack(fill="both", expand=True, padx=12, pady=12)
        self.text.tag_configure("special", foreground="#B00020")

        # Control bar.
        controls = tk.Frame(self)
        controls.pack(fill="x", padx=12, pady=(0, 12))

        tk.Button(controls, text="Start/Stop", command=self.toggle_logging).pack(side="left")
        tk.Button(controls, text="Clear", command=self.clear_log).pack(side="left", padx=8)
        tk.Button(controls, text="Save TXT", command=self.save_log).pack(side="left", padx=8)
        tk.Button(controls, text="Save CSV", command=self.save_csv).pack(side="left", padx=8)
        tk.Label(
            controls,
            text="Click here and type inside the window to log keys.",
        ).pack(side="left", padx=8)

        # Status bar pinned to the bottom.
        self.status_var = tk.StringVar(value="")
        status = tk.Label(
            self,
            textvariable=self.status_var,
            anchor="w",
            relief="sunken",
            borderwidth=1,
            background="#F2F2F2",
        )
        status.pack(side="bottom", fill="x", padx=12, pady=(0, 8))
        self.update_status()

        # Only logs keys while this app has focus.
        self.bind("<Key>", self.on_key)

    def on_key(self, event: tk.Event) -> None:
        # Ignore events when logging is paused.
        if not self.logging_enabled:
            return
        ts = dt.datetime.now().strftime("%H:%M:%S")
        key = event.keysym
        char = event.char or ""
        line = f"[{ts}] keysym={key} char={char}\n"
        # Track line range so special keys can be highlighted.
        start = self.text.index("end-1c")
        self.text.insert("end", line)
        end = self.text.index("end-1c")
        if self.is_special_key(key, char):
            self.text.tag_add("special", start, end)
        self.text.see("end")
        # Persist event details for CSV export.
        self.events.append({"timestamp": ts, "keysym": key, "char": char})
        self.update_status()

    def is_special_key(self, keysym: str, char: str) -> bool:
        # Highlight non-printable or control keys in the log.
        if not char:
            return True
        return keysym in {"Return", "BackSpace", "Tab", "Escape", "Delete"}

    def toggle_logging(self) -> None:
        # Toggle UI logging without changing focus behavior.
        self.logging_enabled = not self.logging_enabled
        self.update_status()

    def clear_log(self) -> None:
        # Clear both the UI and the in-memory CSV data.
        self.text.delete("1.0", "end")
        self.events.clear()
        self.update_status()

    def save_log(self) -> None:
        # Save a plain-text snapshot of the visible log.
        path = filedialog.asksaveasfilename(
            title="Save Log",
            defaultextension=".txt",
            filetypes=[("Text Files", "*.txt")],
        )
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(self.text.get("1.0", "end"))
        except OSError as exc:
            messagebox.showerror("Save Failed", str(exc))

    def save_csv(self) -> None:
        # Save structured events for later analysis.
        path = filedialog.asksaveasfilename(
            title="Save Log as CSV",
            defaultextension=".csv",
            filetypes=[("CSV Files", "*.csv")],
        )
        if not path:
            return
        try:
            with open(path, "w", newline="", encoding="utf-8") as handle:
                writer = csv.writer(handle)
                writer.writerow(["timestamp", "keysym", "char"])
                for row in self.events:
                    writer.writerow([row["timestamp"], row["keysym"], row["char"]])
        except OSError as exc:
            messagebox.showerror("Save Failed", str(exc))

    def update_status(self) -> None:
        # Keep the user informed about logging state and volume.
        state = "ON" if self.logging_enabled else "OFF"
        self.status_var.set(f"Logging: {state} | Events: {len(self.events)}")


def main() -> int:
    # App entry point.
    app = KeystrokeDemoApp()
    app.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
