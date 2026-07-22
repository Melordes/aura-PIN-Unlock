#!/usr/bin/env python3
"""pinauth — friendly desktop app to set up a short unlock PIN."""
from __future__ import annotations

import getpass
import os
import sys
import tempfile
from pathlib import Path

_SRC = Path(__file__).resolve().parents[1]
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from PyQt6.QtCore import Qt, QThread, pyqtSignal
from PyQt6.QtGui import QFont, QIcon
from PyQt6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QFrame,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QPushButton,
    QSpinBox,
    QTabWidget,
    QTextEdit,
    QVBoxLayout,
    QWidget,
    QScrollArea,
)

from pinauth_gui import __version__
from pinauth_gui.friendly import explain_admin_prompt, summarize_doctor, summarize_status
from pinauth_gui.runner import run_pinauth


# Aura blue palette (matches icon gradient: #3daee9 → #1d6fa5)
# Aura-50-ish: #e8f4fc  accent: #3daee9  deep: #1d6fa5  navy: #0f3d5c
STYLE = """
QMainWindow {
    font-size: 14px;
    background-color: #141a22;
}
QWidget {
    font-size: 14px;
    color: #e8eef4;
}
QScrollArea {
    background: transparent;
    border: none;
}
QScrollArea > QWidget > QWidget {
    background: transparent;
}

/* Tabs */
QTabWidget::pane {
    border: 1px solid #2a4a66;
    border-radius: 10px;
    top: -1px;
    padding: 12px;
    background-color: #1a222d;
}
QTabBar::tab {
    padding: 10px 16px;
    margin-right: 3px;
    border-top-left-radius: 8px;
    border-top-right-radius: 8px;
    background-color: #1e2834;
    color: #a8c0d4;
    border: 1px solid #2a3a4a;
    border-bottom: none;
}
QTabBar::tab:hover {
    background-color: #243446;
    color: #e8f4fc;
}
QTabBar::tab:selected {
    font-weight: 600;
    background-color: #1a222d;
    color: #ffffff;
    border: 1px solid #3daee9;
    border-bottom: 2px solid #3daee9;
}

/* Group boxes */
QGroupBox {
    font-weight: 600;
    color: #b8d4ec;
    border: 1px solid #2a4a66;
    border-radius: 12px;
    margin-top: 18px;
    padding: 18px 14px 14px 14px;
    background-color: #1a2430;
}
QGroupBox::title {
    subcontrol-origin: margin;
    left: 14px;
    padding: 0 8px;
    color: #6ec1f0;
}

/* --- Buttons --- */
QPushButton {
    padding: 9px 18px;
    border-radius: 8px;
    min-height: 24px;
    min-width: 100px;
    font-weight: 500;
    background-color: #243548;
    color: #e8f4fc;
    border: 1px solid #3d6a8c;
}
QPushButton:hover {
    background-color: #2c4560;
    border: 1px solid #3daee9;
    color: #ffffff;
}
QPushButton:pressed {
    background-color: #1a3048;
    border: 1px solid #6ec1f0;
}
QPushButton:disabled {
    background-color: #1e2830;
    color: #667788;
    border: 1px solid #334455;
}
QPushButton:focus {
    border: 2px solid #3daee9;
}

QPushButton#primary {
    font-weight: 600;
    padding: 11px 20px;
    min-width: 140px;
    background-color: #1d6fa5;
    border: 1px solid #3daee9;
    color: #ffffff;
}
QPushButton#primary:hover {
    background-color: #258fd0;
    border: 1px solid #6ec1f0;
}
QPushButton#primary:pressed {
    background-color: #165a86;
}
QPushButton#primary:disabled {
    background-color: #2a4055;
    color: #88aacc;
    border: 1px solid #3a5566;
}

QPushButton#danger {
    font-weight: 600;
    background-color: #5a3040;
    border: 1px solid #c45c7a;
    color: #ffffff;
}
QPushButton#danger:hover {
    background-color: #7a3850;
    border: 1px solid #e07090;
}
QPushButton#danger:pressed {
    background-color: #402030;
}

/* Labels */
QLabel#title {
    font-size: 24px;
    font-weight: 700;
    color: #6ec1f0;
    padding-bottom: 2px;
}
QLabel#subtitle {
    font-size: 14px;
    color: #c5d8e8;
}
QLabel#hint {
    font-size: 13px;
    color: #9bb8d0;
    padding: 4px 0 8px 0;
}
QLabel#bodyText {
    font-size: 14px;
    color: #d8e6f0;
    padding: 2px 0 4px 0;
}
QLabel#stateOn {
    font-size: 18px;
    font-weight: 700;
    color: #3dd68c;
    padding: 2px 0;
}
QLabel#stateOff {
    font-size: 18px;
    font-weight: 700;
    color: #f0c14b;
    padding: 2px 0;
}
QLabel#statusOk {
    font-size: 14px;
    font-weight: 600;
    color: #3dd68c;
    padding: 6px 0;
}
QLabel#statusOff {
    font-size: 14px;
    font-weight: 600;
    color: #f0c14b;
    padding: 6px 0;
}
QLabel#statusMuted {
    font-size: 13px;
    color: #c5d8e8;
    padding: 4px 0 8px 0;
}
QLabel#cardTitle {
    font-size: 15px;
    font-weight: 600;
    color: #6ec1f0;
}

/* Cards */
QFrame#card {
    border: 1px solid #2a5a82;
    border-radius: 12px;
    background-color: #162030;
    padding: 10px;
}

QTextEdit#report {
    background: transparent;
    border: none;
    font-size: 14px;
    color: #e0ebf4;
    padding: 0;
    selection-background-color: #1d6fa5;
}

/* Inputs */
QLineEdit, QSpinBox, QComboBox {
    padding: 7px 10px;
    min-height: 22px;
    border-radius: 6px;
    border: 1px solid #3d6a8c;
    background-color: #121a24;
    color: #e8f4fc;
    selection-background-color: #1d6fa5;
}
QLineEdit:focus, QSpinBox:focus, QComboBox:focus {
    border: 2px solid #3daee9;
    background-color: #152030;
}
QLineEdit:hover, QSpinBox:hover, QComboBox:hover {
    border: 1px solid #6ec1f0;
}
QComboBox::drop-down {
    border: none;
    width: 24px;
}
QComboBox QAbstractItemView {
    background-color: #1a2430;
    color: #e8f4fc;
    selection-background-color: #1d6fa5;
    border: 1px solid #3daee9;
    outline: none;
}

QCheckBox {
    spacing: 8px;
    padding: 4px 0;
    color: #d8e6f0;
}
QCheckBox::indicator {
    width: 18px;
    height: 18px;
    border-radius: 4px;
    border: 1px solid #3d6a8c;
    background: #121a24;
}
QCheckBox::indicator:hover {
    border: 1px solid #3daee9;
}
QCheckBox::indicator:checked {
    background: #1d6fa5;
    border: 1px solid #6ec1f0;
}

QStatusBar {
    background-color: #121820;
    color: #8ab4d4;
    border-top: 1px solid #2a4a66;
}
"""


class Worker(QThread):
    finished_ok = pyqtSignal(int, str)

    def __init__(self, args: list[str], root: bool = False, input_text: str | None = None):
        super().__init__()
        self.args = args
        self.root = root
        self.input_text = input_text

    def run(self):
        code, out = run_pinauth(self.args, root=self.root, input_text=self.input_text)
        self.finished_ok.emit(code, out)


def _hint(text: str) -> QLabel:
    lab = QLabel(text)
    lab.setObjectName("hint")
    lab.setWordWrap(True)
    return lab


def _title(text: str) -> QLabel:
    lab = QLabel(text)
    lab.setObjectName("title")
    return lab


def _subtitle(text: str) -> QLabel:
    lab = QLabel(text)
    lab.setObjectName("subtitle")
    lab.setWordWrap(True)
    return lab


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Aura PIN Unlock")
        self.resize(780, 620)
        self._workers: list[Worker] = []
        self.user = os.environ.get("USER") or getpass.getuser()
        self._busy = False

        icon = self._load_icon()
        if not icon.isNull():
            self.setWindowIcon(icon)

        self.setStyleSheet(STYLE)

        self.tabs = QTabWidget()
        self.tabs.setDocumentMode(True)
        # "&&" shows a single & in Qt tab titles (one & is a shortcut marker)
        self.tabs.addTab(self._tab_home(), "Home")
        self.tabs.addTab(self._tab_pin(), "My PIN")
        self.tabs.addTab(self._tab_look(), "Look && feel")
        self.tabs.addTab(self._tab_more(), "More options")
        self.tabs.currentChanged.connect(self._on_tab_changed)
        self.setCentralWidget(self.tabs)

        self.statusBar().showMessage("Ready")
        self._tech_log: list[str] = []
        self.refresh_home()
        # First-run wizard after the window is visible and status can be checked
        from PyQt6.QtCore import QTimer

        QTimer.singleShot(400, self._maybe_show_first_run_wizard)

    def _load_icon(self) -> QIcon:
        for p in (
            Path(__file__).resolve().parents[2] / "data" / "icons" / "pinauth.svg",
            Path("/usr/share/icons/hicolor/scalable/apps/pinauth.svg"),
            Path.home() / ".local/share/icons/hicolor/scalable/apps/pinauth.svg",
        ):
            if p.is_file():
                return QIcon(str(p))
        return QIcon.fromTheme("system-lock-screen")

    # ---- plumbing ----------------------------------------------------------

    def _log(self, text: str) -> None:
        self._tech_log.append(text)
        if hasattr(self, "tech_log_view"):
            self.tech_log_view.append(text)
            self.tech_log_view.append("")

    def _run(
        self,
        args: list[str],
        *,
        root: bool = False,
        input_text: str | None = None,
        on_done=None,
        busy_msg: str = "Please wait…",
        success_msg: str | None = None,
        error_title: str = "Something went wrong",
        background: bool = False,
    ) -> None:
        """
        background=True: status refreshes that may run in parallel (no global lock / no spam).
        """
        if not background and self._busy:
            QMessageBox.information(
                self,
                "Please wait",
                "Another action is still running. Give it a moment, then try again.",
            )
            return
        if not background:
            self._busy = True
        self.statusBar().showMessage(busy_msg)
        if not background:
            self._log("$ " + ("(needs password) " if root else "") + "pinauth " + " ".join(args))
            if root:
                self._log(explain_admin_prompt())

        w = Worker(args, root=root, input_text=input_text)
        self._workers.append(w)

        def _done(code: int, out: str):
            if not background:
                self._busy = False
            if not self._workers or all(x.isFinished() for x in self._workers if x is not w):
                # only clear status when nothing important pending
                if background or not self._busy:
                    self.statusBar().showMessage("Ready")
            else:
                self.statusBar().showMessage("Ready")
            if out and not background:
                self._log(out)
            elif out and background:
                # keep a light trail for helpers
                self._log(out)
            if code != 0 and error_title and not background:
                msg = out.strip() if out else "The action could not be completed."
                if "pkexec" in msg.lower() or "polkit" in msg.lower():
                    msg = (
                        "This change needs your permission, but the system "
                        "could not show the password dialog.\n\n"
                        "Try again, or run the setup from a terminal with sudo."
                    )
                elif "not found" in msg.lower() and "pinauth" in msg.lower():
                    msg = "The PIN helper program was not found. Reinstall the app or contact support."
                QMessageBox.warning(self, error_title, msg)
            elif code == 0 and success_msg:
                QMessageBox.information(self, "Done", success_msg)
            if on_done:
                on_done(code, out)
            if w in self._workers:
                self._workers.remove(w)

        w.finished_ok.connect(_done)
        w.start()

    def _yes(self, title: str, body: str) -> bool:
        return (
            QMessageBox.question(self, title, body)
            == QMessageBox.StandardButton.Yes
        )

    # ---- Home --------------------------------------------------------------

    def _tab_home(self) -> QWidget:
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)

        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setSpacing(16)
        lay.setContentsMargins(8, 8, 8, 8)

        lay.addWidget(_title("Aura PIN Unlock"))
        lay.addWidget(
            _subtitle(
                "Use a short number code to unlock your screen — like a phone passcode. "
                "Your normal password stays for backup and for admin tasks."
            )
        )

        # Big on/off state
        state_card = QFrame()
        state_card.setObjectName("card")
        sc = QVBoxLayout(state_card)
        sc.setSpacing(8)
        self.home_state = QLabel("Checking…")
        self.home_state.setObjectName("stateOff")
        self.home_state.setWordWrap(True)
        self.home_state_detail = QLabel("")
        self.home_state_detail.setObjectName("bodyText")
        self.home_state_detail.setWordWrap(True)
        sc.addWidget(self.home_state)
        sc.addWidget(self.home_state_detail)
        lay.addWidget(state_card)

        # Primary enable / disable
        row = QHBoxLayout()
        row.setSpacing(12)
        self.btn_enable = QPushButton("Turn PIN unlock ON")
        self.btn_enable.setObjectName("primary")
        self.btn_enable.setMinimumHeight(48)
        self.btn_enable.clicked.connect(self.enable_pin_feature)
        self.btn_disable = QPushButton("Turn PIN unlock OFF")
        self.btn_disable.setObjectName("danger")
        self.btn_disable.setMinimumHeight(48)
        self.btn_disable.clicked.connect(self.disable_pin_feature)
        row.addWidget(self.btn_enable)
        row.addWidget(self.btn_disable)
        lay.addLayout(row)

        lay.addWidget(
            _hint(
                "ON turns PIN unlock on (you’ll choose a PIN). "
                "OFF goes back to password-only unlock."
            )
        )

        row2 = QHBoxLayout()
        row2.setSpacing(12)
        self.btn_refresh = QPushButton("Refresh status")
        self.btn_refresh.clicked.connect(self.refresh_home)
        self.btn_lock = QPushButton("Lock screen now")
        self.btn_lock.setToolTip("Same as Super (Windows key) + L")
        self.btn_lock.clicked.connect(self.lock_now)
        row2.addWidget(self.btn_refresh)
        row2.addWidget(self.btn_lock)
        row2.addStretch()
        lay.addLayout(row2)

        # Single readable report (HTML) — avoids stacked QLabel overlap
        report_card = QFrame()
        report_card.setObjectName("card")
        rc = QVBoxLayout(report_card)
        rc.setSpacing(6)
        report_title = QLabel("Status report")
        report_title.setObjectName("cardTitle")
        rc.addWidget(report_title)
        self.home_report = QTextEdit()
        self.home_report.setObjectName("report")
        self.home_report.setReadOnly(True)
        self.home_report.setMinimumHeight(360)
        self.home_report.setFrameShape(QFrame.Shape.NoFrame)
        self.home_report.setHtml(
            "<p style='margin:0;'>Loading status…</p>"
        )
        # Let the report grow with the window
        from PyQt6.QtWidgets import QSizePolicy

        self.home_report.setSizePolicy(
            QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding
        )
        rc.addWidget(self.home_report, stretch=1)
        lay.addWidget(report_card, stretch=1)

        scroll.setWidget(w)

        # Keep aliases so older refresh bits don’t break if referenced
        self.home_status_title = report_title
        self.home_status_body = self.home_report
        self.home_good = self.home_report
        self.home_fix = self.home_report
        return scroll

    def _set_feature_state(self, on: bool, detail: str) -> None:
        if on:
            self.home_state.setText("PIN unlock is ON")
            self.home_state.setObjectName("stateOn")
            self.btn_enable.setEnabled(True)
            self.btn_enable.setText("Update PIN unlock")
            self.btn_disable.setEnabled(True)
        else:
            self.home_state.setText("PIN unlock is OFF")
            self.home_state.setObjectName("stateOff")
            self.btn_enable.setEnabled(True)
            self.btn_enable.setText("Turn PIN unlock ON")
            self.btn_disable.setEnabled(False)
        self.home_state_detail.setText(detail)
        self.home_state.style().unpolish(self.home_state)
        self.home_state.style().polish(self.home_state)

    def _set_home_report(
        self,
        *,
        summary: str = "",
        headline: str = "",
        good: list[str] | None = None,
        fix: list[str] | None = None,
    ) -> None:
        """Build a clean HTML status report (no overlapping labels)."""
        good = good or []
        fix = fix or []

        def esc(s: str) -> str:
            return (
                s.replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
                .replace("\n", "<br>")
            )

        parts: list[str] = []
        parts.append(
            "<div style='font-size:14px; line-height:1.5; color:#e0ebf4;'>"
        )

        if headline:
            parts.append(
                f"<p style='margin:0 0 12px 0; font-size:16px; font-weight:600; color:#6ec1f0;'>"
                f"{esc(headline)}</p>"
            )

        if summary:
            parts.append("<p style='margin:0 0 14px 0; color:#d0e0ec;'>")
            for block in summary.split("\n\n"):
                block = block.strip()
                if block:
                    parts.append(f"{esc(block)}<br><br>")
            parts.append("</p>")

        if good:
            parts.append(
                "<p style='margin:8px 0 4px 0; font-weight:600; color:#3dd68c;'>"
                "Working well</p><ul style='margin:0 0 12px 18px; padding:0; color:#d0e0ec;'>"
            )
            for g in good[:8]:
                parts.append(f"<li style='margin:4px 0;'>{esc(g)}</li>")
            parts.append("</ul>")

        if fix:
            parts.append(
                "<p style='margin:8px 0 4px 0; font-weight:600; color:#f0c14b;'>"
                "Suggestions</p><ul style='margin:0 0 8px 18px; padding:0; color:#d0e0ec;'>"
            )
            for f in fix[:8]:
                # Soften leftover jargon in suggestions for display
                nice = f
                if "KDF=" in nice or "argon2" in nice.lower() or "pbkdf2" in nice.lower():
                    nice = (
                        "Optional stronger PIN storage is available "
                        "(advanced — safe to ignore at home)."
                    )
                if "more private" in nice.lower() or "0700" in nice:
                    nice = (
                        "Some PIN files could use stricter privacy permissions "
                        "(optional safety tweak)."
                    )
                parts.append(f"<li style='margin:4px 0;'>{esc(nice)}</li>")
            parts.append("</ul>")

        if not summary and not good and not fix and not headline:
            parts.append("<p style='margin:0;'>No details yet. Press Refresh status.</p>")

        parts.append("</div>")
        self.home_report.setHtml("".join(parts))

    def refresh_home(self) -> None:
        self.home_state.setText("Checking…")
        self.home_state_detail.setText("")
        self._set_home_report(headline="Loading…")
        self._status_cache = ""
        self._doctor_cache = None

        def after_status(code, out):
            self._status_cache = out or ""
            enrolled = bool(out and "Enrolled: yes" in out)
            pam_line = ""
            for ln in (out or "").splitlines():
                if ln.strip().startswith("PAM:"):
                    pam_line = ln.split("PAM:", 1)[-1].strip().lower()
                    break
            pam_on = bool(pam_line and "none" not in pam_line)

            feature_on = enrolled and pam_on
            if feature_on:
                detail = (
                    "You can unlock with your PIN. "
                    "Your normal password still works as a backup."
                )
            elif enrolled and not pam_on:
                detail = (
                    "You have a PIN saved, but unlock is not turned on yet. "
                    "Press “Turn PIN unlock ON” to finish."
                )
            else:
                detail = (
                    "Unlock uses your normal password only. "
                    "Press “Turn PIN unlock ON” to create a PIN and enable it."
                )
            self._set_feature_state(feature_on, detail)

            summary = (
                summarize_status(out)
                if code == 0 and out
                else "Could not read full status — you can still turn PIN unlock on or off."
            )
            # Merge with doctor when it arrives
            if self._doctor_cache:
                h, g, f = self._doctor_cache
                self._set_home_report(summary=summary, headline=h, good=g, fix=f)
            else:
                self._set_home_report(summary=summary, headline="Your setup")

            self._run(
                ["doctor", "-u", self.user],
                on_done=after_doctor,
                busy_msg="Checking…",
                error_title="",
                background=True,
            )

        def after_doctor(code, out):
            if out:
                h, g, f = summarize_doctor(out)
                self._doctor_cache = (h, g, f)
            else:
                self._doctor_cache = ("", [], [])
            summary = (
                summarize_status(self._status_cache)
                if self._status_cache
                else ""
            )
            h, g, f = self._doctor_cache
            self._set_home_report(
                summary=summary,
                headline=h or "Your setup",
                good=g,
                fix=f,
            )

        self._run(
            ["status", "-u", self.user],
            on_done=after_status,
            busy_msg="Checking…",
            error_title="",
            background=True,
        )

    def _show_setup_wizard_again(self) -> None:
        """Manual re-open of first-run wizard (does not reset first_run flag unless completed)."""
        from pinauth_gui.wizard import FirstRunWizard

        wiz = FirstRunWizard(self)
        wiz.setWindowTitle("Aura PIN Unlock — setup")
        if wiz.exec() != QDialog.DialogCode.Accepted:
            return
        pin = wiz.selected_pin()
        if pin:
            self._enable_with_pin(pin, install_pad=wiz.want_number_pad())

    def _feature_on_from_status(self, out: str) -> bool:
        enrolled = "Enrolled: yes" in (out or "")
        pam_line = ""
        for ln in (out or "").splitlines():
            if ln.strip().startswith("PAM:"):
                pam_line = ln.split("PAM:", 1)[-1].strip().lower()
                break
        pam_on = bool(pam_line and "none" not in pam_line)
        return enrolled and pam_on

    def _maybe_show_first_run_wizard(self) -> None:
        """Show guided setup once for new users."""
        from pinauth_gui.first_run import mark_first_run_done, should_show_wizard
        from pinauth_gui.runner import run_pinauth
        from pinauth_gui.wizard import FirstRunWizard

        code, out = run_pinauth(["status", "-u", self.user])
        already_on = code == 0 and self._feature_on_from_status(out)
        if not should_show_wizard(already_on):
            return

        wiz = FirstRunWizard(self)
        # User cancelled = still mark done so we don't nag every launch
        result = wiz.exec()
        mark_first_run_done()
        if result != QDialog.DialogCode.Accepted:
            self.statusBar().showMessage("Setup skipped — you can turn PIN unlock on anytime")
            return

        pin = wiz.selected_pin()
        if not pin:
            return
        self._enable_with_pin(pin, install_pad=wiz.want_number_pad())

    def enable_pin_feature(self) -> None:
        """Full flow: choose PIN → save → turn on unlock (+ optional number pad)."""
        from pinauth_gui.wizard import FirstRunWizard

        wiz = FirstRunWizard(self)
        wiz.setWindowTitle("Aura PIN Unlock — turn on")
        if wiz.exec() != QDialog.DialogCode.Accepted:
            return
        pin = wiz.selected_pin()
        if not pin:
            return
        self._enable_with_pin(pin, install_pad=wiz.want_number_pad())

    def _enable_with_pin(self, pin: str, *, install_pad: bool, force_weak: bool = False) -> None:
        fd, path = tempfile.mkstemp(prefix="pinauth-", text=True)
        try:
            os.write(fd, (pin + "\n").encode())
            os.close(fd)
            os.chmod(path, 0o600)
        except Exception as e:
            QMessageBox.critical(self, "Error", str(e))
            return

        args = ["set", "-u", self.user, "--from-file", path, "--skip-password-check"]
        if force_weak:
            args.append("--force-weak")

        def after_set(code, out):
            if code != 0:
                if out and "weak" in out.lower() and not force_weak:
                    if self._yes(
                        "Simple PIN",
                        "That PIN is easy to guess.\n\nUse it anyway?",
                    ):
                        self._enable_with_pin(pin, install_pad=install_pad, force_weak=True)
                    return
                QMessageBox.warning(
                    self,
                    "Could not save PIN",
                    self._friendly_fail(out) or "Try a different PIN.",
                )
                return

            # Step 2: enable PAM
            def after_enable(c2, o2):
                if c2 != 0:
                    QMessageBox.warning(
                        self,
                        "Almost done",
                        "PIN was saved, but turning unlock on failed.\n\n"
                        "Try “Turn PIN unlock ON” again, or check More options.",
                    )
                    self.refresh_home()
                    return

                def finish(c3=0, o3=""):
                    try:
                        from pinauth_gui.first_run import mark_first_run_done

                        mark_first_run_done()
                    except Exception:
                        pass
                    self.refresh_home()
                    QMessageBox.information(
                        self,
                        "PIN unlock is ON",
                        "You’re set.\n\n"
                        "• Lock with Super+L and try your PIN\n"
                        "• Your normal password still works as backup\n"
                        "• Use “Turn PIN unlock OFF” anytime to go back",
                    )

                if install_pad:
                    self._run(
                        [
                            "plasma",
                            "install",
                            "-u",
                            self.user,
                            "--pin-length",
                            str(len(pin)),
                            "--pin-screen",
                            "middle",
                        ],
                        on_done=lambda c, o: finish(),
                        busy_msg="Adding number pad…",
                        error_title="",
                        success_msg=None,
                    )
                else:
                    finish()

            self._run(
                ["enable", "--target", "plasma"],
                root=True,
                on_done=after_enable,
                busy_msg="Turning unlock on…",
                error_title="",
                success_msg=None,
            )

        self._run(
            args,
            root=True,
            on_done=after_set,
            busy_msg="Saving PIN…",
            error_title="",
            success_msg=None,
        )

    def disable_pin_feature(self) -> None:
        """Turn off PIN unlock → password only; optionally forget saved PIN."""
        box = QMessageBox(self)
        box.setWindowTitle("Turn PIN unlock OFF")
        box.setIcon(QMessageBox.Icon.Question)
        box.setText(
            "Go back to password-only unlock?\n\n"
            "You will unlock with your normal password again, like before."
        )
        box.setInformativeText(explain_admin_prompt())
        forget = QCheckBox("Also forget my saved PIN (remove it completely)")
        forget.setChecked(True)
        box.setCheckBox(forget)
        box.setStandardButtons(
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
        )
        box.button(QMessageBox.StandardButton.Yes).setText("Turn OFF")
        if box.exec() != QMessageBox.StandardButton.Yes:
            return

        remove_pin = forget.isChecked()

        def after_disable(code, out):
            if code != 0:
                QMessageBox.warning(
                    self,
                    "Could not turn off",
                    out or "Try again, or use More options.",
                )
                self.refresh_home()
                return

            def after_remove(c2=0, o2=""):
                # Best-effort: leave plasma UI; user can remove pad separately
                self.refresh_home()
                QMessageBox.information(
                    self,
                    "PIN unlock is OFF",
                    "Password unlock is restored.\n\n"
                    "Use Super+L and enter your normal password.\n"
                    "You can turn PIN unlock on again anytime from this screen.",
                )

            if remove_pin:
                self._run(
                    ["remove", "-u", self.user],
                    root=True,
                    on_done=lambda c, o: after_remove(),
                    busy_msg="Removing saved PIN…",
                    error_title="",
                    success_msg=None,
                )
            else:
                after_remove()

        self._run(
            ["disable", "--target", "plasma"],
            root=True,
            on_done=after_disable,
            busy_msg="Turning PIN unlock off…",
            error_title="",
            success_msg=None,
        )

    def lock_now(self) -> None:
        import subprocess

        try:
            subprocess.Popen(
                [
                    "qdbus6",
                    "org.freedesktop.ScreenSaver",
                    "/ScreenSaver",
                    "org.freedesktop.ScreenSaver.Lock",
                ]
            )
            self.statusBar().showMessage("Screen lock requested")
        except Exception:
            QMessageBox.information(
                self,
                "Lock screen",
                "Could not lock automatically.\n\n"
                "Press Super+L (Windows key + L) to lock manually.",
            )

    def turn_on_pin_unlock(self) -> None:
        """Enable unlock for an existing PIN (My PIN tab)."""
        if not self._yes(
            "Turn on PIN unlock",
            "Allow your saved PIN on the login and lock screens?\n\n"
            "Your full password will still work as a backup.\n\n"
            + explain_admin_prompt(),
        ):
            return
        self._run(
            ["enable", "--target", "plasma"],
            root=True,
            success_msg=(
                "PIN unlock is on.\n\n"
                "Try Super+L, then enter your PIN.\n"
                "Your normal password still works if needed."
            ),
            on_done=lambda c, o: self.refresh_home(),
            busy_msg="Turning on PIN unlock…",
        )

    # ---- My PIN ------------------------------------------------------------

    def _tab_pin(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setSpacing(12)
        self._pending_enable_after_pin = False

        lay.addWidget(_title("My PIN"))
        lay.addWidget(
            _subtitle(
                "This is the short code you type to unlock. "
                "It does not replace the password used for system changes."
            )
        )

        g = QGroupBox("Create or change your PIN")
        form = QFormLayout(g)
        self.pin1 = QLineEdit()
        self.pin1.setEchoMode(QLineEdit.EchoMode.Password)
        self.pin1.setPlaceholderText("e.g. 6 digits")
        self.pin1.setMaxLength(12)
        self.pin2 = QLineEdit()
        self.pin2.setEchoMode(QLineEdit.EchoMode.Password)
        self.pin2.setPlaceholderText("Type it again")
        self.pin2.setMaxLength(12)
        self.show_pin = QCheckBox("Show digits while typing")
        self.show_pin.toggled.connect(self._toggle_pin_visibility)
        form.addRow("New PIN", self.pin1)
        form.addRow("Confirm PIN", self.pin2)
        form.addRow(self.show_pin)
        form.addRow(_hint("Use numbers only. 6 digits is a good balance of easy and safe."))

        btn = QPushButton("Save my PIN")
        btn.setObjectName("primary")
        btn.clicked.connect(self.do_set_pin)
        form.addRow(btn)
        lay.addWidget(g)

        g2 = QGroupBox("If something goes wrong")
        v2 = QVBoxLayout(g2)
        row = QHBoxLayout()
        b_test = QPushButton("Try my PIN")
        b_test.clicked.connect(self.do_test_pin)
        b_clear = QPushButton("I mistyped too many times")
        b_clear.setToolTip("Clears the temporary “too many wrong tries” pause")
        b_clear.clicked.connect(self.do_clear_lockout)
        b_rem = QPushButton("Remove my PIN")
        b_rem.clicked.connect(self.do_remove_pin)
        row.addWidget(b_test)
        row.addWidget(b_clear)
        row.addWidget(b_rem)
        v2.addLayout(row)
        v2.addWidget(
            _hint(
                "“I mistyped too many times” unlocks the pause after several wrong attempts. "
                "You’ll need your account password for that."
            )
        )
        lay.addWidget(g2)

        b_on = QPushButton("Turn on PIN unlock")
        b_on.setObjectName("primary")
        b_on.clicked.connect(self.turn_on_pin_unlock)
        lay.addWidget(b_on)
        lay.addWidget(
            _hint("Do this once after you save a PIN, so the lock screen accepts it.")
        )
        lay.addStretch()
        return w

    def _toggle_pin_visibility(self, on: bool) -> None:
        mode = QLineEdit.EchoMode.Normal if on else QLineEdit.EchoMode.Password
        self.pin1.setEchoMode(mode)
        self.pin2.setEchoMode(mode)

    def do_set_pin(self) -> None:
        p1, p2 = self.pin1.text().strip(), self.pin2.text().strip()
        if not p1:
            QMessageBox.warning(self, "PIN needed", "Please type a PIN first.")
            return
        if not p1.isdigit():
            QMessageBox.warning(self, "Numbers only", "Your PIN should use digits 0–9 only.")
            return
        if p1 != p2:
            QMessageBox.warning(self, "Not the same", "The two PIN fields don’t match. Try again.")
            return
        if len(p1) < 4:
            QMessageBox.warning(self, "Too short", "Use at least 4 digits (6 is better).")
            return

        fd, path = tempfile.mkstemp(prefix="pinauth-", text=True)
        try:
            os.write(fd, (p1 + "\n").encode())
            os.close(fd)
            os.chmod(path, 0o600)
            args = ["set", "-u", self.user, "--from-file", path, "--skip-password-check"]
            # auto allow weak only if user insists after failure — first try strict

            def done(code, out):
                if code == 0:
                    self.pin1.clear()
                    self.pin2.clear()
                    again = self._yes(
                        "PIN saved",
                        "Your PIN was saved.\n\n"
                        "Turn on PIN unlock for the login and lock screens now?",
                    )
                    if again or getattr(self, "_pending_enable_after_pin", False):
                        self._pending_enable_after_pin = False
                        self.turn_on_pin_unlock()
                    self.refresh_home()
                else:
                    # Offer force weak if rejected as weak
                    if out and "weak" in out.lower():
                        if self._yes(
                            "Simple PIN",
                            "That PIN is easy to guess (like a sequence or repeated numbers).\n\n"
                            "Save it anyway? (Not recommended.)",
                        ):
                            self._save_pin_force(p1)
                        return
                    QMessageBox.warning(
                        self,
                        "Could not save PIN",
                        self._friendly_fail(out) or "Please try a different PIN.",
                    )

            self._run(
                args,
                root=True,
                on_done=done,
                busy_msg="Saving your PIN…",
                error_title="",  # handled in done
            )
        except Exception as e:
            QMessageBox.critical(self, "Error", str(e))

    def _save_pin_force(self, pin: str) -> None:
        fd, path = tempfile.mkstemp(prefix="pinauth-", text=True)
        os.write(fd, (pin + "\n").encode())
        os.close(fd)
        os.chmod(path, 0o600)
        self._run(
            [
                "set",
                "-u",
                self.user,
                "--from-file",
                path,
                "--skip-password-check",
                "--force-weak",
            ],
            root=True,
            success_msg="PIN saved. Consider changing to a less obvious code later.",
            on_done=lambda c, o: self.refresh_home(),
            busy_msg="Saving…",
        )

    def _friendly_fail(self, out: str) -> str:
        o = (out or "").lower()
        if "exactly" in o and "digit" in o:
            return (
                "Your PIN length doesn’t match what this computer expects.\n\n"
                "Open “More options” → adjust PIN length, or use the same number of digits as before."
            )
        if "weak" in o:
            return "That PIN is too easy to guess. Try a less obvious number."
        if "match" in o:
            return "The two fields didn’t match."
        return out.strip()[:500] if out else ""

    def do_test_pin(self) -> None:
        from PyQt6.QtWidgets import QInputDialog

        pin, ok = QInputDialog.getText(
            self,
            "Try my PIN",
            "Type your PIN to check it works:",
            QLineEdit.EchoMode.Password,
        )
        if not ok or not pin:
            return

        def done(code, out):
            if code == 0 or (out and out.strip().upper().endswith("OK")):
                QMessageBox.information(self, "Success", "That PIN works.")
            else:
                QMessageBox.warning(
                    self,
                    "Not accepted",
                    "That PIN was not accepted.\n\n"
                    "Check you typed it correctly, or save a new PIN.",
                )

        self._run(
            ["test", "-u", self.user],
            input_text=pin + "\n",
            on_done=done,
            busy_msg="Checking PIN…",
            error_title="",
        )

    def do_clear_lockout(self) -> None:
        if not self._yes(
            "Clear pause",
            "Clear the temporary lock after too many wrong tries?\n\n"
            + explain_admin_prompt(),
        ):
            return
        self._run(
            ["unlock", "-u", self.user],
            root=True,
            success_msg="You can try unlocking again now.",
            busy_msg="Clearing…",
        )

    def do_remove_pin(self) -> None:
        if not self._yes(
            "Remove PIN",
            "Remove your PIN?\n\n"
            "You’ll unlock with your normal password only.\n\n"
            + explain_admin_prompt(),
        ):
            return
        self._run(
            ["remove", "-u", self.user],
            root=True,
            success_msg="PIN removed. Password unlock still works.",
            on_done=lambda c, o: self.refresh_home(),
            busy_msg="Removing PIN…",
        )

    def _on_tab_changed(self, index: int) -> None:
        # Look and feel tab index 2 — load live status so the page isn’t “empty”
        if index == 2:
            self.refresh_look_status()

    # ---- Look & feel -------------------------------------------------------

    def _tab_look(self) -> QWidget:
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setSpacing(14)

        lay.addWidget(_title("Look and feel"))
        lay.addWidget(
            _subtitle(
                "Optional extras for how unlock looks. "
                "Your PIN still works from the keyboard even without these."
            )
        )

        # Live status card (this is the “data” people expect to see)
        status_card = QFrame()
        status_card.setObjectName("card")
        sc = QVBoxLayout(status_card)
        sc.addWidget(QLabel("Current setup"))
        self.look_pad_status = QLabel("Checking number pad…")
        self.look_pad_status.setObjectName("statusMuted")
        self.look_pad_status.setWordWrap(True)
        self.look_boot_status = QLabel("Checking startup PIN…")
        self.look_boot_status.setObjectName("statusMuted")
        self.look_boot_status.setWordWrap(True)
        sc.addWidget(self.look_pad_status)
        sc.addWidget(self.look_boot_status)
        lay.addWidget(status_card)

        g = QGroupBox("On-screen number pad (recommended)")
        form = QFormLayout(g)
        form.addRow(
            _hint(
                "Shows big number buttons when you lock the screen (Super+L). "
                "Does not change your wallpaper or desktop icons."
            )
        )
        self.spin_pin_len = QSpinBox()
        self.spin_pin_len.setRange(4, 12)
        self.spin_pin_len.setValue(6)
        self.spin_pin_len.setToolTip("Should match how many digits your PIN has.")
        self.combo_screen = QComboBox()
        self.combo_screen.addItem("Middle monitor (usual)", "middle")
        self.combo_screen.addItem("Main monitor", "primary")
        self.combo_screen.addItem("Every monitor", "all")
        self.combo_screen.addItem("Only DP-2 connector", "name:DP-2")
        form.addRow("How many digits", self.spin_pin_len)
        form.addRow("Show pad on", self.combo_screen)

        row = QHBoxLayout()
        b_in = QPushButton("Install number pad")
        b_in.setObjectName("primary")
        b_in.clicked.connect(self.do_plasma_install)
        b_out = QPushButton("Remove number pad")
        b_out.clicked.connect(self.do_plasma_uninstall)
        b_refresh = QPushButton("Refresh status")
        b_refresh.clicked.connect(self.refresh_look_status)
        row.addWidget(b_in)
        row.addWidget(b_out)
        row.addWidget(b_refresh)
        form.addRow(row)
        lay.addWidget(g)

        g2 = QGroupBox("PIN right after turning the computer on")
        v2 = QVBoxLayout(g2)
        v2.addWidget(
            _hint(
                "Optional. Skips the first login screen and asks for your PIN "
                "as soon as your desktop starts. Convenient on a private home PC, "
                "but a bit less strict."
            )
        )
        row2 = QHBoxLayout()
        b_be = QPushButton("Turn on")
        b_be.clicked.connect(self.do_boot_enable)
        b_bd = QPushButton("Turn off")
        b_bd.clicked.connect(self.do_boot_disable)
        row2.addWidget(b_be)
        row2.addWidget(b_bd)
        row2.addStretch()
        v2.addLayout(row2)
        lay.addWidget(g2)

        g3 = QGroupBox("Different login screen (advanced — usually ignore)")
        v3 = QVBoxLayout(g3)
        v3.addWidget(
            _hint(
                "Only for computers that use an “SDDM” login screen. "
                "Your CachyOS Plasma setup normally does not need this. "
                "If you’re not sure, leave it alone."
            )
        )
        self.look_sddm_status = QLabel("")
        self.look_sddm_status.setObjectName("statusMuted")
        self.look_sddm_status.setWordWrap(True)
        v3.addWidget(self.look_sddm_status)
        row3 = QHBoxLayout()
        b_si = QPushButton("Install SDDM number pad")
        b_si.clicked.connect(self.do_sddm_install)
        row3.addWidget(b_si)
        row3.addStretch()
        v3.addLayout(row3)
        lay.addWidget(g3)

        lay.addStretch()
        scroll.setWidget(w)
        return scroll

    def refresh_look_status(self) -> None:
        """Fill the Look and feel page with real status (not an empty form)."""
        if not hasattr(self, "look_pad_status"):
            return
        self.look_pad_status.setText("Checking number pad…")
        self.look_pad_status.setObjectName("statusMuted")
        self.look_boot_status.setText("Checking startup PIN…")
        self.look_boot_status.setObjectName("statusMuted")
        if hasattr(self, "look_sddm_status"):
            self.look_sddm_status.setText("Checking…")

        def pad_done(code, out):
            installed = bool(out and "installed: yes" in out.lower())
            if installed:
                self.look_pad_status.setObjectName("statusOk")
                self.look_pad_status.setText(
                    "✓ On-screen number pad is installed.\n"
                    "  Lock with Super+L to use the buttons."
                )
            else:
                self.look_pad_status.setObjectName("statusOff")
                self.look_pad_status.setText(
                    "○ On-screen number pad is not installed yet.\n"
                    "  Click “Install number pad” below if you want it."
                )
            # force style refresh after objectName change
            self.look_pad_status.style().unpolish(self.look_pad_status)
            self.look_pad_status.style().polish(self.look_pad_status)

        def boot_done(code, out):
            o = out or ""
            auto_on = "autostart:     yes" in o
            if auto_on:
                self.look_boot_status.setObjectName("statusOk")
                self.look_boot_status.setText(
                    "✓ “PIN after startup” helper is on "
                    "(auto-lock after login)."
                )
            else:
                self.look_boot_status.setObjectName("statusMuted")
                self.look_boot_status.setText(
                    "○ “PIN after startup” is off (optional)."
                )
            self.look_boot_status.style().unpolish(self.look_boot_status)
            self.look_boot_status.style().polish(self.look_boot_status)

        def sddm_done(code, out):
            if not hasattr(self, "look_sddm_status"):
                return
            o = (out or "").lower()
            if "sddm binary:  no" in o or "no (install sddm" in o:
                self.look_sddm_status.setText(
                    "SDDM is not used on this computer — you can ignore this section."
                )
            elif "pinauth active: yes" in o:
                self.look_sddm_status.setText("✓ pinauth SDDM theme is active.")
            elif "theme files:  yes" in o:
                self.look_sddm_status.setText(
                    "Theme files are installed, but not set as the active login theme."
                )
            else:
                self.look_sddm_status.setText("SDDM theme is not installed (optional).")

        self._run(
            ["plasma", "status", "-u", self.user],
            on_done=pad_done,
            busy_msg="Checking look and feel…",
            error_title="",
            background=True,
        )
        self._run(
            ["boot-keypad", "status", "-u", self.user],
            on_done=boot_done,
            busy_msg="Checking look and feel…",
            error_title="",
            background=True,
        )
        self._run(
            ["sddm", "status"],
            on_done=sddm_done,
            busy_msg="Checking look and feel…",
            error_title="",
            background=True,
        )

    def _plain_boot_status(self, o: str) -> str:
        if not o:
            return "No information."
        auto = "yes" in o.lower() and "autostart:     yes" in o.lower()
        lines = ["Here’s the simple version:"]
        if "autostart:     yes" in o:
            lines.append("• Automatic lock after login is on.")
        else:
            lines.append("• Automatic lock after login is off.")
        if "autologin:" in o and "(none)" not in o.split("autologin:")[-1][:40]:
            lines.append("• The computer may skip the first password screen (autologin).")
        lines.append("\nTechnical detail is in More options → Details for helpers.")
        return "\n".join(lines)

    def do_plasma_install(self) -> None:
        screen = self.combo_screen.currentData() or self.combo_screen.currentText()
        args = [
            "plasma",
            "install",
            "-u",
            self.user,
            "--pin-length",
            str(self.spin_pin_len.value()),
            "--pin-screen",
            str(screen),
        ]
        def done(c, o):
            self.refresh_look_status()
            self.refresh_home()

        self._run(
            args,
            success_msg=(
                "Number pad installed.\n\n"
                "Press Super+L to lock, then try the buttons or your keyboard."
            ),
            busy_msg="Installing number pad…",
            on_done=done,
        )

    def do_plasma_uninstall(self) -> None:
        if not self._yes("Remove number pad", "Remove the on-screen number pad?"):
            return
        self._run(
            ["plasma", "uninstall", "-u", self.user],
            success_msg="Number pad removed. PIN unlock can still work with the keyboard.",
            busy_msg="Removing…",
        )

    def do_plasma_status(self) -> None:
        def done(c, o):
            if o and "installed: yes" in o.lower():
                QMessageBox.information(
                    self, "Number pad", "The on-screen number pad is installed."
                )
            else:
                QMessageBox.information(
                    self,
                    "Number pad",
                    "The on-screen number pad is not installed yet.\n\n"
                    "Click “Install number pad” if you want it.",
                )

        self._run(["plasma", "status", "-u", self.user], on_done=done, error_title="")

    def do_boot_enable(self) -> None:
        if not self._yes(
            "PIN after boot",
            "Turn on PIN right after startup?\n\n"
            "The computer will sign you in automatically, then show the PIN pad.\n"
            "Best for a private home PC only.\n\n"
            + explain_admin_prompt(),
        ):
            return
        self._run(
            ["boot-keypad", "enable", "-u", self.user],
            root=True,
            success_msg="Enabled. After the next restart, you should see the PIN pad sooner.",
            busy_msg="Enabling…",
        )

    def do_boot_disable(self) -> None:
        self._run(
            ["boot-keypad", "disable", "-u", self.user],
            root=True,
            success_msg="Turned off.",
            busy_msg="Disabling…",
        )

    def do_sddm_install(self) -> None:
        if not self._yes(
            "SDDM number pad",
            "Install the SDDM login number pad?\n\n"
            "Only needed if you use SDDM. If unsure, cancel.\n\n"
            + explain_admin_prompt(),
        ):
            return
        self._run(
            ["sddm", "install", "--pin-length", str(self.spin_pin_len.value())],
            root=True,
            success_msg="SDDM theme installed (if SDDM is your login screen).",
            busy_msg="Installing…",
        )

    # ---- More options ------------------------------------------------------

    def _tab_more(self) -> QWidget:
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setSpacing(12)

        lay.addWidget(_title("More options"))
        lay.addWidget(
            _subtitle(
                "You can ignore this tab unless you want finer control. "
                "Everyday setup is on Home and My PIN."
            )
        )

        g0 = QGroupBox("Setup help")
        v0 = QVBoxLayout(g0)
        b_wiz = QPushButton("Show setup guide again")
        b_wiz.clicked.connect(self._show_setup_wizard_again)
        v0.addWidget(b_wiz)
        v0.addWidget(
            _hint("Opens the same step-by-step guide that appears the first time you run the app.")
        )
        lay.addWidget(g0)

        g = QGroupBox("Safety extras")
        v = QVBoxLayout(g)
        self.chk_strict = QCheckBox("Use stricter pauses after wrong tries (15 minutes)")
        self.chk_pin_only = QCheckBox("PIN only — don’t accept the long password on unlock")
        self.chk_no_faillock = QCheckBox("Don’t change system pause settings")
        v.addWidget(self.chk_strict)
        v.addWidget(
            _hint("Stricter pauses are better for shared or portable computers.")
        )
        v.addWidget(self.chk_pin_only)
        v.addWidget(
            _hint(
                "PIN-only is riskier: if you forget the PIN, unlock is harder. "
                "Keep a recovery plan."
            )
        )
        v.addWidget(self.chk_no_faillock)
        b_h = QPushButton("Apply safety settings")
        b_h.clicked.connect(self.do_harden)
        v.addWidget(b_h)
        b_3 = QPushButton("Optional: shorter pause (3 minutes)")
        b_3.clicked.connect(self.do_personal_3min)
        v.addWidget(b_3)
        v.addWidget(
            _hint(
                "“Short pause” is a personal choice for home use. "
                "New installs for other people still default to longer pauses."
            )
        )
        lay.addWidget(g)

        g2 = QGroupBox("Where PIN unlock works")
        form = QFormLayout(g2)
        self.combo_target = QComboBox()
        # Friendly labels, technical values as data
        for label, val in (
            ("Plasma login + lock (usual on this PC)", "plasma"),
            ("Lock screen only", "kde"),
            ("Plasma login only", "plasmalogin"),
            ("SDDM login screen", "sddm"),
            ("GNOME style login", "gdm"),
            ("LightDM login", "lightdm"),
        ):
            self.combo_target.addItem(label, val)
        form.addRow("Apply to", self.combo_target)
        row = QHBoxLayout()
        b_en = QPushButton("Turn on")
        b_en.clicked.connect(self.do_enable_friendly)
        b_dis = QPushButton("Turn off")
        b_dis.clicked.connect(self.do_disable_friendly)
        row.addWidget(b_en)
        row.addWidget(b_dis)
        form.addRow(row)
        lay.addWidget(g2)

        g3 = QGroupBox("Details for helpers (optional)")
        v3 = QVBoxLayout(g3)
        v3.addWidget(
            _hint(
                "If someone is helping you online, they may ask for this text. "
                "You don’t need to read it."
            )
        )
        self.tech_log_view = QTextEdit()
        self.tech_log_view.setReadOnly(True)
        self.tech_log_view.setFont(QFont("monospace", 9))
        self.tech_log_view.setMinimumHeight(160)
        v3.addWidget(self.tech_log_view)
        b_clear = QPushButton("Clear details")
        b_clear.clicked.connect(self.tech_log_view.clear)
        v3.addWidget(b_clear)
        lay.addWidget(g3)

        lay.addStretch()
        scroll.setWidget(w)
        return scroll

    def do_harden(self) -> None:
        args = ["harden"]
        if self.chk_strict.isChecked():
            args.append("--strict")
        if self.chk_pin_only.isChecked():
            args.append("--pin-only")
        if self.chk_no_faillock.isChecked():
            args.append("--no-faillock")
        if not self._yes(
            "Apply safety settings",
            "Apply the selected safety options?\n\n" + explain_admin_prompt(),
        ):
            return
        self._run(
            args,
            root=True,
            success_msg="Safety settings applied.",
            on_done=lambda c, o: self.refresh_home(),
            busy_msg="Applying…",
        )

    def do_personal_3min(self) -> None:
        if not self._yes(
            "Short pause",
            "Use a 3-minute pause after too many wrong PINs as an optional home setting?\n\n"
            "(Other people who install the app still get longer pauses by default.)",
        ):
            return

        def step2(c, o):
            if c != 0:
                return
            self._run(
                ["config", "set", "FAILLOCK_UNLOCK_TIME=180"],
                root=True,
                success_msg="Short pause saved for this computer.",
                on_done=lambda c2, o2: self.refresh_home(),
                busy_msg="Saving…",
                error_title="",
            )

        self._run(
            ["config", "set", "LOCKOUT_SECONDS=180"],
            root=True,
            on_done=step2,
            busy_msg="Saving…",
            error_title="",
        )

    def do_enable_friendly(self) -> None:
        target = self.combo_target.currentData()
        self._run(
            ["enable", "--target", target],
            root=True,
            success_msg="PIN unlock turned on for that screen.",
            on_done=lambda c, o: self.refresh_home(),
            busy_msg="Turning on…",
        )

    def do_disable_friendly(self) -> None:
        target = self.combo_target.currentData()
        if not self._yes("Turn off", "Stop using PIN unlock there?"):
            return
        self._run(
            ["disable", "--target", target],
            root=True,
            success_msg="Turned off.",
            on_done=lambda c, o: self.refresh_home(),
            busy_msg="Turning off…",
        )


def main() -> int:
    os.environ.setdefault("QT_AUTO_SCREEN_SCALE_FACTOR", "1")
    app = QApplication(sys.argv)
    app.setApplicationName("Aura PIN Unlock")
    app.setApplicationDisplayName("Aura PIN Unlock")
    app.setDesktopFileName("pinauth-gui")
    # Prefer a style that respects our QSS borders/hover
    try:
        app.setStyle("Fusion")
    except Exception:
        pass
    win = MainWindow()
    # Detect light vs dark for optional class (buttons still have explicit colors)
    try:
        from PyQt6.QtGui import QPalette

        bg = app.palette().color(QPalette.ColorRole.Window)
        if bg.lightness() > 128:
            win.setProperty("styleClass", "light")
            win.style().unpolish(win)
            win.style().polish(win)
    except Exception:
        pass
    win.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
