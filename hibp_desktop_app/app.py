"""
PwnedGuard Desktop — Have I Been Pwned Password Checker.

Modern desktop GUI integrating the official Have I Been Pwned (Pwned Passwords v3) API
with SHA-1 / NTLM k-Anonymity and Cloudflare response padding.
"""

from __future__ import annotations

import argparse
import queue
import sys
import threading
import tkinter as tk
from typing import Callable

import customtkinter as ctk

from hibp_client import (
    EntropyReport,
    PwnedCheckResult,
    check_password_pwned,
    estimate_entropy,
)

# Color Palette
BG_CARD = "#161B22"
BG_SUBCARD = "#0D1117"
ACCENT_BLUE = "#2F81F7"
COLOR_SAFE = "#238636"
COLOR_WARN = "#D29922"
COLOR_DANGER = "#DA3633"
COLOR_TEXT_MUTED = "#8B949E"


class PwnedGuardApp(ctk.CTk):
    def __init__(self) -> None:
        super().__init__()

        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("blue")

        self.title("PwnedGuard — Have I Been Pwned Password Checker")
        self.geometry("920x720")
        self.minsize(820, 650)

        self._ui_queue: queue.Queue[Callable[[], None]] = queue.Queue()
        self._is_checking = False
        self._show_password = False

        self._build_header()
        self._build_tabs()
        self._poll_ui_queue()

    def _build_header(self) -> None:
        header = ctk.CTkFrame(self, fg_color=BG_CARD, corner_radius=12)
        header.pack(fill="x", padx=20, pady=(18, 10))

        title_row = ctk.CTkFrame(header, fg_color="transparent")
        title_row.pack(fill="x", padx=18, pady=(14, 4))

        ctk.CTkLabel(
            title_row,
            text="PwnedGuard Desktop",
            font=ctk.CTkFont(size=24, weight="bold"),
        ).pack(side="left")

        badge = ctk.CTkLabel(
            title_row,
            text="k-Anonymity + Padding Protected",
            font=ctk.CTkFont(size=12, weight="bold"),
            fg_color="#1F6FEB",
            corner_radius=6,
            padx=10,
            pady=3,
        )
        badge.pack(side="right")

        ctk.CTkLabel(
            header,
            text=(
                "Check any password against 900M+ real-world breached credentials via the official "
                "Have I Been Pwned API — your password and full hash never leave your computer."
            ),
            font=ctk.CTkFont(size=13),
            text_color=COLOR_TEXT_MUTED,
            anchor="w",
            justify="left",
            wraplength=840,
        ).pack(fill="x", padx=18, pady=(0, 14))

    def _build_tabs(self) -> None:
        self.tabview = ctk.CTkTabview(self, corner_radius=12)
        self.tabview.pack(fill="both", expand=True, padx=20, pady=(0, 18))

        self.tab_single = self.tabview.add("Single Password Check")
        self.tab_batch = self.tabview.add("Batch Audit")
        self.tab_about = self.tabview.add("How k-Anonymity Works")

        self._build_single_tab()
        self._build_batch_tab()
        self._build_about_tab()

    # ------------------------------------------------------------------
    # Tab 1: Single Password Check
    # ------------------------------------------------------------------
    def _build_single_tab(self) -> None:
        input_card = ctk.CTkFrame(self.tab_single, fg_color=BG_CARD, corner_radius=10)
        input_card.pack(fill="x", padx=10, pady=(8, 10))

        ctk.CTkLabel(
            input_card,
            text="Enter a password to test:",
            font=ctk.CTkFont(size=14, weight="bold"),
        ).pack(anchor="w", padx=16, pady=(14, 6))

        entry_row = ctk.CTkFrame(input_card, fg_color="transparent")
        entry_row.pack(fill="x", padx=16, pady=(0, 10))

        self.password_var = tk.StringVar()
        self.password_var.trace_add("write", self._on_password_typing)

        self.password_entry = ctk.CTkEntry(
            entry_row,
            textvariable=self.password_var,
            placeholder_text="Type or paste any password...",
            show="•",
            height=42,
            font=ctk.CTkFont(family="Consolas", size=15),
        )
        self.password_entry.pack(side="left", fill="x", expand=True, padx=(0, 8))
        self.password_entry.bind("<Return>", lambda _event: self._start_single_check())

        self.toggle_btn = ctk.CTkButton(
            entry_row,
            text="Show",
            width=74,
            height=42,
            fg_color="#30363D",
            hover_color="#484F58",
            command=self._toggle_password_visibility,
        )
        self.toggle_btn.pack(side="left", padx=(0, 8))

        self.clear_btn = ctk.CTkButton(
            entry_row,
            text="Clear",
            width=74,
            height=42,
            fg_color="#30363D",
            hover_color="#484F58",
            command=self._clear_single,
        )
        self.clear_btn.pack(side="left", padx=(0, 8))

        self.check_btn = ctk.CTkButton(
            entry_row,
            text="Check Breach Status",
            width=175,
            height=42,
            font=ctk.CTkFont(size=14, weight="bold"),
            fg_color=ACCENT_BLUE,
            command=self._start_single_check,
        )
        self.check_btn.pack(side="left")

        # Options + Live Entropy Row
        options_row = ctk.CTkFrame(input_card, fg_color="transparent")
        options_row.pack(fill="x", padx=16, pady=(0, 14))

        ctk.CTkLabel(options_row, text="Hash Mode:", text_color=COLOR_TEXT_MUTED).pack(
            side="left", padx=(0, 6)
        )
        self.mode_var = ctk.StringVar(value="SHA-1")
        self.mode_menu = ctk.CTkSegmentedButton(
            options_row,
            values=["SHA-1", "NTLM"],
            variable=self.mode_var,
            width=140,
        )
        self.mode_menu.pack(side="left", padx=(0, 18))

        self.padding_var = ctk.BooleanVar(value=True)
        self.padding_switch = ctk.CTkSwitch(
            options_row,
            text="Add-Padding Header (Anti-Fingerprinting)",
            variable=self.padding_var,
        )
        self.padding_switch.pack(side="left")

        self.live_entropy_label = ctk.CTkLabel(
            options_row,
            text="Local Complexity: —",
            font=ctk.CTkFont(size=12, weight="bold"),
            text_color=COLOR_TEXT_MUTED,
        )
        self.live_entropy_label.pack(side="right")

        # Status Verdict Card
        self.verdict_card = ctk.CTkFrame(
            self.tab_single, fg_color=BG_CARD, corner_radius=10, border_width=2, border_color="#30363D"
        )
        self.verdict_card.pack(fill="x", padx=10, pady=(0, 10))

        self.verdict_title = ctk.CTkLabel(
            self.verdict_card,
            text="Ready to Check",
            font=ctk.CTkFont(size=20, weight="bold"),
        )
        self.verdict_title.pack(anchor="w", padx=18, pady=(14, 4))

        self.verdict_subtitle = ctk.CTkLabel(
            self.verdict_card,
            text="Enter a password above and click 'Check Breach Status' to query Have I Been Pwned.",
            font=ctk.CTkFont(size=13),
            text_color=COLOR_TEXT_MUTED,
            wraplength=800,
            justify="left",
        )
        self.verdict_subtitle.pack(anchor="w", padx=18, pady=(0, 14))

        # k-Anonymity Inspector Card
        inspector = ctk.CTkFrame(self.tab_single, fg_color=BG_CARD, corner_radius=10)
        inspector.pack(fill="both", expand=True, padx=10, pady=(0, 8))

        ctk.CTkLabel(
            inspector,
            text="Live k-Anonymity & API Telemetry Inspector",
            font=ctk.CTkFont(size=14, weight="bold"),
        ).pack(anchor="w", padx=18, pady=(12, 8))

        grid = ctk.CTkFrame(inspector, fg_color=BG_SUBCARD, corner_radius=8)
        grid.pack(fill="both", expand=True, padx=16, pady=(0, 14))
        grid.grid_columnconfigure(1, weight=1)

        self.inspector_fields: dict[str, ctk.CTkLabel] = {}
        rows = [
            ("full_hash", "Full Local Hash (Never Sent):"),
            ("prefix_sent", "5-Char Prefix Sent to HIBP:"),
            ("suffix_local", "Remaining Suffix Matched Locally:"),
            ("api_endpoint", "HTTPS Endpoint Queried:"),
            ("api_stats", "Response Candidates & Padding:"),
            ("entropy_detail", "Local Entropy Estimate:"),
        ]
        for idx, (key, label_text) in enumerate(rows):
            ctk.CTkLabel(
                grid,
                text=label_text,
                font=ctk.CTkFont(size=12, weight="bold"),
                text_color=COLOR_TEXT_MUTED,
                anchor="w",
            ).grid(row=idx, column=0, sticky="w", padx=(14, 12), pady=6)

            val_label = ctk.CTkLabel(
                grid,
                text="—",
                font=ctk.CTkFont(family="Consolas", size=12),
                anchor="w",
                justify="left",
            )
            val_label.grid(row=idx, column=1, sticky="ew", padx=(0, 14), pady=6)
            self.inspector_fields[key] = val_label

    # ------------------------------------------------------------------
    # Tab 2: Batch Audit
    # ------------------------------------------------------------------
    def _build_batch_tab(self) -> None:
        top_bar = ctk.CTkFrame(self.tab_batch, fg_color="transparent")
        top_bar.pack(fill="x", padx=10, pady=(6, 6))

        ctk.CTkLabel(
            top_bar,
            text="Enter one candidate password per line (audited strictly in-memory):",
            font=ctk.CTkFont(size=13, weight="bold"),
        ).pack(side="left")

        ctk.CTkButton(
            top_bar,
            text="Run Batch Audit",
            width=145,
            fg_color=ACCENT_BLUE,
            font=ctk.CTkFont(size=13, weight="bold"),
            command=self._start_batch_check,
        ).pack(side="right")

        ctk.CTkButton(
            top_bar,
            text="Load Demo Samples",
            width=145,
            fg_color="#30363D",
            hover_color="#484F58",
            command=self._load_demo_batch,
        ).pack(side="right", padx=(0, 8))

        self.batch_input = ctk.CTkTextbox(
            self.tab_batch,
            height=140,
            font=ctk.CTkFont(family="Consolas", size=13),
            fg_color=BG_SUBCARD,
        )
        self.batch_input.pack(fill="x", padx=10, pady=(0, 8))

        self.batch_status = ctk.CTkLabel(
            self.tab_batch,
            text="Idle — click 'Load Demo Samples' or paste passwords above.",
            text_color=COLOR_TEXT_MUTED,
            anchor="w",
        )
        self.batch_status.pack(fill="x", padx=12, pady=(0, 6))

        self.batch_output = ctk.CTkTextbox(
            self.tab_batch,
            font=ctk.CTkFont(family="Consolas", size=12),
            fg_color=BG_CARD,
            state="disabled",
        )
        self.batch_output.pack(fill="both", expand=True, padx=10, pady=(0, 8))

    # ------------------------------------------------------------------
    # Tab 3: How k-Anonymity Works
    # ------------------------------------------------------------------
    def _build_about_tab(self) -> None:
        box = ctk.CTkTextbox(
            self.tab_about,
            font=ctk.CTkFont(size=13),
            fg_color=BG_CARD,
            wrap="word",
        )
        box.pack(fill="both", expand=True, padx=10, pady=8)
        explanation = (
            "HOW HAVE I BEEN PWNED PROTECTS YOUR PASSWORD PRIVACY\n"
            "=====================================================\n\n"
            "1. Local Hashing (Zero Plaintext Transmission)\n"
            "   Your password is never sent across the internet. Instead, PwnedGuard computes its "
            "cryptographic SHA-1 (40 hex chars) or NTLM (32 hex chars) digest locally in memory.\n\n"
            "2. k-Anonymity Range Queries (1,048,576 Hash Buckets)\n"
            "   Only the FIRST 5 hexadecimal characters of the hash (e.g., '21BD1') are sent to:\n"
            "   https://api.pwnedpasswords.com/range/21BD1\n\n"
            "   Because there are 16^5 = 1,048,576 prefixes and over 900 million breached hashes, "
            "each 5-character prefix matches roughly 800–1,200 completely unrelated password hashes. "
            "Have I Been Pwned cannot tell which suffix in that bucket belongs to you.\n\n"
            "3. Response Padding ('Add-Padding: true')\n"
            "   Without padding, an attacker monitoring encrypted packet sizes could guess whether a "
            "prefix bucket was unusually large or small. Enabling 'Add-Padding: true' instructs Cloudflare "
            "and HIBP to append randomized dummy hash suffixes with a breach count of ':0'. PwnedGuard "
            "automatically filters out ':0' padding entries during local constant-time comparison.\n\n"
            "4. Constant-Time Suffix Comparison & Zero Disk Logging\n"
            "   PwnedGuard compares returned suffixes using Python's `hmac.compare_digest` and never "
            "writes checked passwords or hashes to disk."
        )
        box.insert("1.0", explanation)
        box.configure(state="disabled")

    # ------------------------------------------------------------------
    # Event Handlers
    # ------------------------------------------------------------------
    def _poll_ui_queue(self) -> None:
        while True:
            try:
                callback = self._ui_queue.get_nowait()
            except queue.Empty:
                break
            callback()
        self.after(50, self._poll_ui_queue)

    def _toggle_password_visibility(self) -> None:
        self._show_password = not self._show_password
        self.password_entry.configure(show="" if self._show_password else "•")
        self.toggle_btn.configure(text="Hide" if self._show_password else "Show")

    def _clear_single(self) -> None:
        self.password_var.set("")
        self.verdict_card.configure(border_color="#30363D")
        self.verdict_title.configure(text="Ready to Check", text_color="white")
        self.verdict_subtitle.configure(
            text="Enter a password above and click 'Check Breach Status' to query Have I Been Pwned."
        )
        for lbl in self.inspector_fields.values():
            lbl.configure(text="—")

    def _on_password_typing(self, *_args: object) -> None:
        pwd = self.password_var.get()
        if not pwd:
            self.live_entropy_label.configure(text="Local Complexity: —", text_color=COLOR_TEXT_MUTED)
            return
        ent: EntropyReport = estimate_entropy(pwd)
        color = (
            COLOR_DANGER
            if ent.entropy_bits < 50
            else (COLOR_WARN if ent.entropy_bits < 75 else COLOR_SAFE)
        )
        self.live_entropy_label.configure(
            text=f"Local Complexity: {ent.strength_label} ({ent.entropy_bits} bits)",
            text_color=color,
        )

    def _start_single_check(self) -> None:
        if self._is_checking:
            return
        pwd = self.password_var.get()
        if not pwd:
            self.verdict_card.configure(border_color=COLOR_WARN)
            self.verdict_title.configure(text="Please enter a password first", text_color=COLOR_WARN)
            self.verdict_subtitle.configure(text="Type any password or passphrase into the input box above.")
            return

        mode = "ntlm" if self.mode_var.get() == "NTLM" else "sha1"
        use_padding = bool(self.padding_var.get())

        self._is_checking = True
        self.check_btn.configure(state="disabled", text="Checking API...")
        self.verdict_title.configure(text="Querying Have I Been Pwned...", text_color=ACCENT_BLUE)
        self.verdict_subtitle.configure(text="Computing local hash and sending 5-character range prefix...")

        def worker() -> None:
            try:
                res = check_password_pwned(pwd, mode=mode, use_padding=use_padding)
                self._ui_queue.put(lambda: self._render_single_result(res))
            except Exception as exc:
                err_msg = str(exc)
                self._ui_queue.put(lambda: self._render_single_error(err_msg))

        threading.Thread(target=worker, daemon=True).start()

    def _render_single_result(self, res: PwnedCheckResult) -> None:
        self._is_checking = False
        self.check_btn.configure(state="normal", text="Check Breach Status")

        if res.is_pwned:
            border = COLOR_DANGER
            headline = f"PWNED — Seen {res.breach_count:,} times in data breaches!"
            title_color = "#FF7B72"
        elif res.severity == "UNBREACHED_WEAK":
            border = COLOR_WARN
            headline = "Not Found in Breaches (0 hits) — Weak Complexity"
            title_color = "#E3B341"
        else:
            border = COLOR_SAFE
            headline = "SAFE — Not Found in Any Known Data Breaches (0 hits)"
            title_color = "#56D364"

        self.verdict_card.configure(border_color=border)
        self.verdict_title.configure(text=headline, text_color=title_color)
        self.verdict_subtitle.configure(text=res.recommendation)

        self.inspector_fields["full_hash"].configure(
            text=f"{res.full_hash}  ({res.hash_mode})"
        )
        self.inspector_fields["prefix_sent"].configure(
            text=f"{res.prefix_sent}  (Only these 5 chars left your device)"
        )
        self.inspector_fields["suffix_local"].configure(text=res.suffix_kept_local)
        self.inspector_fields["api_endpoint"].configure(text=res.api_url)
        real_entries = res.total_candidates_returned - res.padded_entries_filtered
        self.inspector_fields["api_stats"].configure(
            text=(
                f"{res.total_candidates_returned:,} total lines | "
                f"{real_entries:,} real + {res.padded_entries_filtered:,} padded (:0) ignored | "
                f"{res.elapsed_ms} ms"
            )
        )
        self.inspector_fields["entropy_detail"].configure(
            text=(
                f"{res.entropy.entropy_bits} bits "
                f"(Length: {res.entropy.length}, Pool: {res.entropy.pool_size} chars — {res.entropy.strength_label})"
            )
        )

    def _render_single_error(self, err_msg: str) -> None:
        self._is_checking = False
        self.check_btn.configure(state="normal", text="Check Breach Status")
        self.verdict_card.configure(border_color=COLOR_DANGER)
        self.verdict_title.configure(text="API Lookup Failed", text_color="#FF7B72")
        self.verdict_subtitle.configure(text=err_msg)

    def _load_demo_batch(self) -> None:
        samples = [
            "password123",
            "qwerty2024",
            "P@ssw0rd",
            "admin",
            "Tr0ub4dor&3",
            "K9#mP7$vQ2!xL8@zR5&wN4",
        ]
        self.batch_input.delete("1.0", "end")
        self.batch_input.insert("1.0", "\n".join(samples))

    def _start_batch_check(self) -> None:
        raw = self.batch_input.get("1.0", "end")
        candidates = [line.strip() for line in raw.splitlines() if line.strip()]
        if not candidates:
            self.batch_status.configure(text="Please enter at least one password line above.")
            return

        mode = "ntlm" if self.mode_var.get() == "NTLM" else "sha1"
        use_padding = bool(self.padding_var.get())
        self.batch_status.configure(text=f"Auditing {len(candidates)} password(s) via HIBP API...")

        def worker() -> None:
            lines_out = [
                f"{'#':<4} {'MASKED CANDIDATE':<22} {'STATUS':<12} {'BREACH COUNT':>15}   {'ENTROPY':<16} {'PREFIX'}",
                "-" * 88,
            ]
            pwned_total = 0
            for idx, pwd in enumerate(candidates, start=1):
                masked = (
                    pwd[0] + ("•" * max(1, min(len(pwd) - 2, 14))) + pwd[-1]
                    if len(pwd) > 2
                    else "•" * len(pwd)
                )
                try:
                    res = check_password_pwned(pwd, mode=mode, use_padding=use_padding)
                    status_txt = "PWNED" if res.is_pwned else "SAFE"
                    if res.is_pwned:
                        pwned_total += 1
                    lines_out.append(
                        f"{idx:<4} {masked:<22} {status_txt:<12} {res.breach_count:>15,}   "
                        f"{res.entropy.entropy_bits:>5.1f}b ({res.entropy.strength_label:<8}) {res.prefix_sent}"
                    )
                except Exception as exc:
                    lines_out.append(f"{idx:<4} {masked:<22} {'ERROR':<12} {str(exc)}")

            summary = (
                f"Completed: {pwned_total}/{len(candidates)} compromised, "
                f"{len(candidates) - pwned_total}/{len(candidates)} clean."
            )
            report_text = "\n".join(lines_out)

            def update_ui() -> None:
                self.batch_status.configure(text=summary)
                self.batch_output.configure(state="normal")
                self.batch_output.delete("1.0", "end")
                self.batch_output.insert("1.0", report_text)
                self.batch_output.configure(state="disabled")

            self._ui_queue.put(update_ui)

        threading.Thread(target=worker, daemon=True).start()


def main() -> int:
    parser = argparse.ArgumentParser(description="PwnedGuard Desktop — HIBP Password Checker")
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Instantiate GUI widgets, run a live API sanity check, and exit cleanly.",
    )
    args = parser.parse_args()

    app = PwnedGuardApp()
    if args.self_test:
        app.update_idletasks()
        sample = check_password_pwned("P@ssw0rd", mode="sha1", use_padding=True)
        app._render_single_result(sample)
        app.update_idletasks()
        app.destroy()
        print(
            f"Self-test OK: prefix={sample.prefix_sent}, is_pwned={sample.is_pwned}, "
            f"count={sample.breach_count:,}, padded_filtered={sample.padded_entries_filtered}"
        )
        return 0

    app.mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
