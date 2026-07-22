/*
    On-screen PIN number pad for the lock screen.
    Touch/mouse + keyboard (via bound password field).
*/

import QtQuick
import QtQuick.Layouts

import org.kde.plasma.components as PlasmaComponents3
import org.kde.kirigami as Kirigami

Item {
    id: root

    property Item passwordField
    property bool lockedOut: false
    property int pinLength: 5

    signal submitRequested()

    readonly property int btn: Math.round(Kirigami.Units.gridUnit * 3.2)
    readonly property int gap: Math.round(Kirigami.Units.smallSpacing * 1.5)

    implicitWidth: btn * 3 + gap * 2
    implicitHeight: btn * 4 + gap * 3 + Math.round(btn * 0.85) + gap
    width: implicitWidth
    height: implicitHeight

    function appendDigit(d) {
        if (lockedOut || !passwordField) {
            return;
        }
        if (passwordField.text.length >= pinLength) {
            return;
        }
        passwordField.text = passwordField.text + String(d);
        passwordField.forceActiveFocus();
        // Auto-submit is handled by PinLockPanel onTextChanged (avoids double-fire).
    }

    function backspace() {
        if (lockedOut || !passwordField) {
            return;
        }
        passwordField.text = passwordField.text.slice(0, -1);
        passwordField.forceActiveFocus();
    }

    function clearAll() {
        if (lockedOut || !passwordField) {
            return;
        }
        passwordField.text = "";
        passwordField.forceActiveFocus();
    }

    component KeyBtn : PlasmaComponents3.Button {
        property string digit: ""
        property string keyAction: "" // back | clear | enter

        implicitWidth: root.btn
        implicitHeight: root.btn
        font.pointSize: Kirigami.Theme.defaultFont.pointSize + 4
        font.bold: true
        enabled: !root.lockedOut
        focusPolicy: Qt.NoFocus
        leftPadding: 0
        rightPadding: 0

        onClicked: {
            if (keyAction === "back") {
                root.backspace();
            } else if (keyAction === "clear") {
                root.clearAll();
            } else if (keyAction === "enter") {
                root.submitRequested();
            } else if (digit !== "") {
                root.appendDigit(digit);
            }
        }
    }

    ColumnLayout {
        anchors.fill: parent
        spacing: root.gap

        GridLayout {
            columns: 3
            rowSpacing: root.gap
            columnSpacing: root.gap
            Layout.alignment: Qt.AlignHCenter

            Repeater {
                model: 9
                KeyBtn {
                    digit: String(index + 1)
                    text: digit
                    Accessible.name: digit
                }
            }

            KeyBtn {
                keyAction: "clear"
                text: "C"
                Accessible.name: "Clear"
            }
            KeyBtn {
                digit: "0"
                text: "0"
                Accessible.name: "0"
            }
            KeyBtn {
                keyAction: "back"
                text: "⌫"
                Accessible.name: "Backspace"
            }
        }

        PlasmaComponents3.Button {
            Layout.preferredWidth: root.btn * 3 + root.gap * 2
            Layout.preferredHeight: Math.round(root.btn * 0.85)
            Layout.alignment: Qt.AlignHCenter
            text: "Unlock"
            icon.name: "unlock"
            font.bold: true
            enabled: !root.lockedOut && root.passwordField && root.passwordField.text.length > 0
            focusPolicy: Qt.NoFocus
            onClicked: root.submitRequested()
        }
    }
}
