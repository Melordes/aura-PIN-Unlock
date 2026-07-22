/*
    pinauth SDDM login: user list + PIN dots + numpad.
    Password is still submitted to sddm.login() (PIN or password via pam_pinauth).
*/
import QtQuick
import QtQuick.Layouts
import QtQuick.Controls as QQC2
import QtQuick.Window

import org.kde.plasma.components as PlasmaComponents3
import org.kde.plasma.extras as PlasmaExtras
import org.kde.kirigami as Kirigami
import org.kde.breeze.components

Item {
    id: root

    property Item mainPasswordBox: passwordBox
    property bool showUsernamePrompt: !showUserList
    property string lastUserName
    property bool loginScreenUiVisible: true
    property real fontSize: Kirigami.Theme.defaultFont.pointSize
    property int pinLength: {
        // theme.conf General.pinLength if present
        if (typeof config !== "undefined" && config.pinLength !== undefined && config.pinLength !== "")
            return parseInt(config.pinLength)
        return 6
    }

    // API expected by Main.qml
    property alias userListModel: userListView.model
    property alias userListCurrentIndex: userListView.currentIndex
    property alias userList: userListView
    property bool showUserList: true
    property alias notificationMessage: notificationsLabel.text
    property alias actionItems: actionItemsLayout.children
    property alias actionItemsVisible: actionItemsLayout.visible

    property int visibleBoundary: height

    signal loginRequest(string username, string password)
    signal userSelected()

    function focusFirstVisibleFormControl() {
        if (userNameInput.visible)
            userNameInput.forceActiveFocus(Qt.TabFocusReason);
        else
            passwordBox.forceActiveFocus(Qt.TabFocusReason);
    }

    function startLogin() {
        const username = showUsernamePrompt ? userNameInput.text : userListView.selectedUser
        const password = passwordBox.text
        if (!password || password.length === 0)
            return;

        loginBusy = true

        // QTBUG-55460
        loginFocusSink.forceActiveFocus();
        loginRequest(username, password);
    }

    // Invisible sink so we unfocus TextField before greeter teardown
    Item {
        id: loginFocusSink
        width: 0
        height: 0
        focus: false
    }

    // Disabled while login is in-flight (Main also disables mainStack/footer)
    property bool loginBusy: false

    // ---- hidden password field (keyboard + numpad write here) ----
    PlasmaExtras.PasswordField {
        id: passwordBox
        y: -10000
        width: 1
        height: 1
        opacity: 0
        focus: true
        echoMode: TextInput.NoEcho
        inputMethodHints: Qt.ImhHiddenText | Qt.ImhSensitiveData | Qt.ImhNoPredictiveText
        // SDDM has no breeze icon set for reveal action
        rightActions: []

        onAccepted: {
            if (root.loginScreenUiVisible)
                startLogin();
        }

        onTextChanged: {
            // Preserve non-numeric/long input for account-password fallback.
            // Only an exact numeric PIN is safe to auto-submit.
            if (/^[0-9]+$/.test(text) && text.length === root.pinLength)
                Qt.callLater(() => root.startLogin());
        }

        Keys.onPressed: event => {
            if (event.key === Qt.Key_Left && !text) {
                userListView.decrementCurrentIndex();
                event.accepted = true;
            }
            if (event.key === Qt.Key_Right && !text) {
                userListView.incrementCurrentIndex();
                event.accepted = true;
            }
        }

        Connections {
            target: sddm
            function onLoginFailed() {
                passwordBox.clear();
                passwordBox.forceActiveFocus();
                loginBusy = false;
            }
        }
    }

    ColumnLayout {
        anchors.centerIn: parent
        width: Math.min(parent.width - Kirigami.Units.gridUnit * 2, Kirigami.Units.gridUnit * 20)
        spacing: Kirigami.Units.largeSpacing

        // User list (avatars)
        UserList {
            id: userListView
            Layout.fillWidth: true
            Layout.preferredHeight: showUserList ? Kirigami.Units.gridUnit * 9 : 0
            visible: showUserList && y > 0
            fontSize: root.fontSize + 1
            onUserSelected: {
                passwordBox.clear();
                root.userSelected();
                passwordBox.forceActiveFocus();
            }
        }

        // Explicit username (Other… prompt)
        PlasmaComponents3.TextField {
            id: userNameInput
            Layout.fillWidth: true
            font.pointSize: fontSize + 1
            text: lastUserName
            visible: showUsernamePrompt
            focus: showUsernamePrompt && !lastUserName
            placeholderText: i18ndc("plasma-desktop-sddm-theme", "@info:placeholder in textfield", "Username")
            onAccepted: passwordBox.forceActiveFocus()
        }

        PlasmaComponents3.Label {
            id: notificationsLabel
            Layout.fillWidth: true
            Layout.alignment: Qt.AlignHCenter
            horizontalAlignment: Text.AlignHCenter
            font.pointSize: fontSize + 1
            font.italic: true
            wrapMode: Text.WordWrap
            opacity: text.length ? 1 : 0
            text: ""
            color: text.indexOf("Failed") >= 0 || text.indexOf("failed") >= 0
                   ? Kirigami.Theme.negativeTextColor
                   : Kirigami.Theme.textColor
        }

        PlasmaComponents3.Label {
            Layout.alignment: Qt.AlignHCenter
            text: "Enter PIN"
            font.pointSize: fontSize + 2
            font.bold: true
            opacity: 0.9
        }

        // PIN dots
        Row {
            Layout.alignment: Qt.AlignHCenter
            spacing: Kirigami.Units.largeSpacing
            Repeater {
                model: root.pinLength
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

        PinNumpad {
            Layout.alignment: Qt.AlignHCenter
            passwordField: passwordBox
            pinLength: root.pinLength
            lockedOut: loginBusy
            onSubmitRequested: root.startLogin()
        }

        // Power / session actions (filled by Main.qml)
        GridLayout {
            id: actionItemsLayout
            Layout.alignment: Qt.AlignHCenter
            Layout.topMargin: Kirigami.Units.largeSpacing
            readonly property int spacing: Kirigami.Units.largeSpacing
            rowSpacing: spacing
            columnSpacing: spacing
            readonly property int buttonCount: visibleChildren.length
            columns: buttonCount > 0 && (visibleChildren[0].implicitWidth * buttonCount
                     + spacing * Math.max(0, buttonCount - 1)) < root.width
                     ? Math.max(buttonCount, 1)
                     : Math.max(1, Math.ceil(Math.max(buttonCount, 1) / 2))
        }
    }

    onShowUsernamePromptChanged: {
        if (!showUsernamePrompt)
            lastUserName = "";
    }

    QQC2.StackView.onActivating: Qt.callLater(focusFirstVisibleFormControl)
}
