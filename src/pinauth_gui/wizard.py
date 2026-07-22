"""Friendly first-run setup wizard."""
from __future__ import annotations

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import (
    QCheckBox,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QVBoxLayout,
    QWizard,
    QWizardPage,
)

from pinauth_gui.friendly import explain_admin_prompt


class WelcomePage(QWizardPage):
    def __init__(self):
        super().__init__()
        self.setTitle("Welcome to Aura PIN Unlock")
        self.setSubTitle("Set up a short PIN to unlock your screen — like a phone passcode.")
        lay = QVBoxLayout(self)
        body = QLabel(
            "<p style='font-size:14px; line-height:1.5;'>"
            "This takes about a minute:</p>"
            "<ol style='font-size:14px; line-height:1.6;'>"
            "<li>Choose a PIN (numbers only)</li>"
            "<li>Turn PIN unlock on for your lock screen</li>"
            "<li>Optionally add big on-screen number buttons</li>"
            "</ol>"
            "<p style='font-size:14px; line-height:1.5;'>"
            "Your <b>normal password</b> still works as a backup and for installing software.<br>"
            "You can turn PIN unlock off anytime from the Home screen."
            "</p>"
        )
        body.setWordWrap(True)
        body.setTextFormat(Qt.TextFormat.RichText)
        lay.addWidget(body)
        lay.addStretch()


class PinPage(QWizardPage):
    def __init__(self):
        super().__init__()
        self.setTitle("Choose your PIN")
        self.setSubTitle("Use digits only. Six digits is a good balance of easy and safe.")
        lay = QVBoxLayout(self)
        form = QFormLayout()
        self.pin1 = QLineEdit()
        self.pin1.setEchoMode(QLineEdit.EchoMode.Password)
        self.pin1.setMaxLength(12)
        self.pin1.setPlaceholderText("e.g. 6 digits")
        self.pin2 = QLineEdit()
        self.pin2.setEchoMode(QLineEdit.EchoMode.Password)
        self.pin2.setMaxLength(12)
        self.pin2.setPlaceholderText("Type it again")
        self.show = QCheckBox("Show digits while typing")
        self.show.toggled.connect(self._toggle)
        form.addRow("PIN", self.pin1)
        form.addRow("Confirm", self.pin2)
        form.addRow(self.show)
        lay.addLayout(form)
        tip = QLabel(
            "Avoid 123456, 000000, or your birthday.\n"
            "Don’t reuse the same number as your full computer password."
        )
        tip.setWordWrap(True)
        tip.setStyleSheet("margin-top: 12px;")
        lay.addWidget(tip)
        self._error = QLabel("")
        self._error.setStyleSheet("color: #e07070; font-weight: 600;")
        self._error.setWordWrap(True)
        lay.addWidget(self._error)
        lay.addStretch()
        self.registerField("pin*", self.pin1)
        self.pin1.textChanged.connect(self.completeChanged)
        self.pin2.textChanged.connect(self.completeChanged)

    def _toggle(self, on: bool) -> None:
        mode = QLineEdit.EchoMode.Normal if on else QLineEdit.EchoMode.Password
        self.pin1.setEchoMode(mode)
        self.pin2.setEchoMode(mode)

    def isComplete(self) -> bool:
        p1, p2 = self.pin1.text().strip(), self.pin2.text().strip()
        if not p1 or not p1.isdigit() or len(p1) < 4:
            return False
        return p1 == p2

    def validatePage(self) -> bool:
        p1, p2 = self.pin1.text().strip(), self.pin2.text().strip()
        if not p1.isdigit():
            self._error.setText("Use numbers only (0–9).")
            return False
        if len(p1) < 4:
            self._error.setText("Use at least 4 digits (6 is better).")
            return False
        if p1 != p2:
            self._error.setText("The two PIN fields don’t match.")
            return False
        self._error.setText("")
        return True

    def pin(self) -> str:
        return self.pin1.text().strip()


class OptionsPage(QWizardPage):
    def __init__(self):
        super().__init__()
        self.setTitle("Almost done")
        self.setSubTitle("Choose extras, then finish. Your computer will ask for your account password.")
        lay = QVBoxLayout(self)
        self.install_pad = QCheckBox("Install the on-screen number pad (recommended)")
        self.install_pad.setChecked(True)
        lay.addWidget(self.install_pad)
        tip = QLabel(
            "The number pad shows big buttons when you lock the screen (Super+L). "
            "You can always type the PIN on the keyboard too."
        )
        tip.setWordWrap(True)
        lay.addWidget(tip)
        admin = QLabel(explain_admin_prompt())
        admin.setWordWrap(True)
        admin.setStyleSheet("margin-top: 16px; padding: 10px; border-radius: 8px;")
        lay.addWidget(admin)
        lay.addStretch()

    def want_pad(self) -> bool:
        return self.install_pad.isChecked()


class FirstRunWizard(QWizard):
    """Multi-step first launch: welcome → PIN → options → accept runs enable flow."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Aura PIN Unlock — setup")
        self.setWizardStyle(QWizard.WizardStyle.ModernStyle)
        self.setMinimumSize(520, 420)
        self.setOption(QWizard.WizardOption.NoBackButtonOnStartPage, True)

        self._welcome = WelcomePage()
        self._pin = PinPage()
        self._opts = OptionsPage()
        self.addPage(self._welcome)
        self.addPage(self._pin)
        self.addPage(self._opts)

        self.setButtonText(QWizard.WizardButton.FinishButton, "Turn PIN unlock ON")
        self.setButtonText(QWizard.WizardButton.CancelButton, "Not now")
        self.setButtonText(QWizard.WizardButton.NextButton, "Next")

    def selected_pin(self) -> str:
        return self._pin.pin()

    def want_number_pad(self) -> bool:
        return self._opts.want_pad()
