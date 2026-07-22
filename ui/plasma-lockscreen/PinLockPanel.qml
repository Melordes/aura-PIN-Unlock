/*
    Clean PIN unlock panel: avatar → name → message → dots → numpad.
    Replaces the stock password row so nothing overlaps.
*/

import QtQuick
import QtQuick.Layouts
import QtQuick.Window

import org.kde.plasma.components as PlasmaComponents3
import org.kde.plasma.extras as PlasmaExtras
import org.kde.kirigami as Kirigami
import org.kde.breeze.components

Item {
    id: panel

    property bool lockScreenUiVisible: false
    property bool lockedOut: false
    property string notificationMessage: ""
    property alias mainPasswordBox: passwordBox
    property alias showPassword: passwordBox.showPassword
    property int pinLength: 6

    // Sleep / Hibernate / Switch User buttons
    property alias actionItems: actionItemsLayout.children
    property alias actionItemsVisible: actionItemsLayout.visible

    signal passwordResult(string password)
    signal userSelected()

    // For VirtualKeyboardLoader compatibility
    readonly property alias userList: dummyUserList
    property real visibleBoundary: height

    function startLogin() {
        const password = passwordBox.text;
        if (password.length === 0) {
            return;
        }
        // Avoid Qt crash when closing with focused TextField (QTBUG-55460)
        unlockButton.forceActiveFocus();
        passwordResult(password);
    }

    function clearPin() {
        passwordBox.text = "";
        passwordBox.forceActiveFocus();
    }

    // Dummy list so VirtualKeyboardLoader / clock math never explode
    Item {
        id: dummyUserList
        // Item already has final `y`; do not redeclare it.
        function decrementCurrentIndex() {}
        function incrementCurrentIndex() {}
    }

    // Hidden focus target used only to avoid QTBUG-55460
    Item {
        id: unlockButton
        width: 0
        height: 0
        focus: false
    }

    // Keyboard-capture field (visually replaced by PIN dots)
    PlasmaExtras.PasswordField {
        id: passwordBox
        anchors.horizontalCenter: parent.horizontalCenter
        y: -10000 // keep off-screen; still receives keys when focused
        width: 1
        height: 1
        opacity: 0
        focus: true
        enabled: !panel.lockedOut
        echoMode: TextInput.NoEcho
        inputMethodHints: Qt.ImhHiddenText | Qt.ImhSensitiveData | Qt.ImhNoPredictiveText
        text: (PasswordSync && PasswordSync.password !== undefined && PasswordSync.password !== null)
              ? PasswordSync.password
              : ""

        onAccepted: {
            // Always try unlock; after display-sleep the visible flag can race
            panel.startLogin();
        }

        onTextChanged: {
            // Numeric input of the configured length is a PIN and may submit
            // automatically. Other input remains available for the account
            // password recovery path in the PAM stack.
            if (/^[0-9]+$/.test(text) && text.length === panel.pinLength) {
                Qt.callLater(() => panel.startLogin());
            }
        }

        Connections {
            target: root
            function onClearPassword() {
                panel.clearPin();
                passwordBox.text = Qt.binding(() => (PasswordSync && PasswordSync.password) ? PasswordSync.password : "");
            }
        }
    }

    Binding {
        target: PasswordSync
        property: "password"
        value: passwordBox.text
    }

    ColumnLayout {
        id: column
        anchors.centerIn: parent
        width: Math.min(parent.width - Kirigami.Units.gridUnit * 2, Kirigami.Units.gridUnit * 18)
        spacing: Kirigami.Units.largeSpacing

        // Avatar
        Item {
            Layout.alignment: Qt.AlignHCenter
            Layout.preferredWidth: faceSize
            Layout.preferredHeight: faceSize
            readonly property int faceSize: Kirigami.Units.gridUnit * 6

            Rectangle {
                anchors.centerIn: parent
                width: parent.width
                height: parent.height
                radius: width / 2
                color: Kirigami.Theme.backgroundColor
                opacity: 0.55
            }

            Image {
                id: face
                anchors.fill: parent
                anchors.margins: 2
                source: {
                    if (typeof kscreenlocker_userImage === "undefined" || kscreenlocker_userImage === "") {
                        return "";
                    }
                    return "file://" + kscreenlocker_userImage.split("/").map(encodeURIComponent).join("/");
                }
                sourceSize: Qt.size(width * Screen.devicePixelRatio, height * Screen.devicePixelRatio)
                fillMode: Image.PreserveAspectCrop
                visible: status === Image.Ready
                layer.enabled: true
            }

            // Circular mask via opacity mask alternative: just clip with radius overlay
            Rectangle {
                anchors.fill: face
                radius: width / 2
                color: "transparent"
                border.color: Qt.rgba(1, 1, 1, 0.25)
                border.width: 2
            }

            Kirigami.Icon {
                anchors.centerIn: parent
                width: parent.width * 0.55
                height: width
                source: "user-identity"
                visible: !face.visible
            }
        }

        // Display name
        PlasmaComponents3.Label {
            Layout.alignment: Qt.AlignHCenter
            Layout.fillWidth: true
            horizontalAlignment: Text.AlignHCenter
            font.pointSize: Kirigami.Theme.defaultFont.pointSize + 3
            font.bold: true
            text: (typeof kscreenlocker_userName !== "undefined") ? kscreenlocker_userName : ""
            textFormat: Text.PlainText
            elide: Text.ElideRight
        }

        // Status / error
        PlasmaComponents3.Label {
            Layout.alignment: Qt.AlignHCenter
            Layout.fillWidth: true
            horizontalAlignment: Text.AlignHCenter
            font.pointSize: Kirigami.Theme.defaultFont.pointSize + 1
            font.italic: true
            wrapMode: Text.WordWrap
            opacity: text.length > 0 ? 1 : 0
            text: panel.notificationMessage.length > 0 ? panel.notificationMessage : "Enter PIN"
            textFormat: Text.PlainText
            color: panel.notificationMessage.length > 0
                   ? Kirigami.Theme.negativeTextColor
                   : Kirigami.Theme.textColor

            Behavior on opacity {
                NumberAnimation { duration: Kirigami.Units.shortDuration }
            }
        }

        // PIN dots
        Row {
            Layout.alignment: Qt.AlignHCenter
            Layout.topMargin: Kirigami.Units.smallSpacing
            Layout.bottomMargin: Kirigami.Units.smallSpacing
            spacing: Kirigami.Units.largeSpacing

            Repeater {
                model: panel.pinLength
                Rectangle {
                    width: Kirigami.Units.gridUnit * 1.1
                    height: width
                    radius: width / 2
                    color: index < passwordBox.text.length
                           ? Kirigami.Theme.highlightColor
                           : "transparent"
                    border.width: 2
                    border.color: index < passwordBox.text.length
                                  ? Kirigami.Theme.highlightColor
                                  : Qt.rgba(1, 1, 1, 0.55)

                    Behavior on color {
                        ColorAnimation { duration: Kirigami.Units.shortDuration }
                    }
                }
            }
        }

        // Numpad
        PinNumpad {
            id: pinNumpad
            Layout.alignment: Qt.AlignHCenter
            Layout.topMargin: Kirigami.Units.smallSpacing
            passwordField: passwordBox
            lockedOut: panel.lockedOut
            pinLength: panel.pinLength
            onSubmitRequested: panel.startLogin()
        }

        // Power / session actions under the pad
        GridLayout {
            id: actionItemsLayout
            Layout.alignment: Qt.AlignHCenter
            Layout.topMargin: Kirigami.Units.largeSpacing
            readonly property int spacing: Kirigami.Units.largeSpacing
            rowSpacing: spacing
            columnSpacing: spacing
            readonly property int buttonCount: visibleChildren.length
            readonly property int singleRowWidth: buttonCount > 0
                ? (children[0].implicitWidth * buttonCount) + (spacing * Math.max(0, buttonCount - 1))
                : 0
            columns: singleRowWidth < panel.width ? Math.max(buttonCount, 1) : Math.ceil(Math.max(buttonCount, 1) / 2)
        }
    }

    // Keep focus on the hidden field whenever the panel is active
    onLockScreenUiVisibleChanged: {
        if (lockScreenUiVisible) {
            passwordBox.forceActiveFocus();
        }
    }

    Component.onCompleted: passwordBox.forceActiveFocus()
}
