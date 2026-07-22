/*
    SPDX-FileCopyrightText: 2014 Aleix Pol Gonzalez <aleixpol@blue-systems.com>
    SPDX-FileCopyrightText: pinauth PIN lock UI

    SPDX-License-Identifier: GPL-2.0-or-later
*/

import QtQml
import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import QtQuick.Window
import Qt5Compat.GraphicalEffects

import org.kde.plasma.components as PlasmaComponents3
import org.kde.plasma.workspace.components as PW
import org.kde.plasma.private.keyboardindicator as KeyboardIndicator
import org.kde.kirigami as Kirigami
import org.kde.kscreenlocker as ScreenLocker

import org.kde.plasma.private.sessions
import org.kde.breeze.components

Item {
    id: lockScreenUi

    readonly property bool softwareRendering: GraphicsInfo.api === GraphicsInfo.Software

    PinAuthUiSettings {
        id: uiSettings
    }

    // Which monitor shows the PIN pad (see uiSettings.pinScreen).
    readonly property bool isPinScreen: {
        const mode = uiSettings.pinScreen ? String(uiSettings.pinScreen) : "middle";

        if (mode === "all") {
            return true;
        }
        if (mode === "primary") {
            // Qt.application.screens[0] is not always primary; use Screen as current
            // and treat single-screen as always true.
            const screens = Qt.application.screens;
            if (!screens || screens.length <= 1) {
                return true;
            }
            // Prefer the screen with virtual (0,0) as a common primary convention
            for (let i = 0; i < screens.length; ++i) {
                if (screens[i].virtualX === 0 && screens[i].virtualY === 0) {
                    return Screen.name === screens[i].name;
                }
            }
            return true;
        }
        if (mode.indexOf("name:") === 0) {
            return Screen.name === mode.slice(5);
        }

        // default: "middle" — screen whose center is closest to desktop center
        const screens = Qt.application.screens;
        if (!screens || screens.length <= 1) {
            return true;
        }
        let minX = Infinity;
        let maxR = -Infinity;
        for (let i = 0; i < screens.length; ++i) {
            const s = screens[i];
            minX = Math.min(minX, s.virtualX);
            maxR = Math.max(maxR, s.virtualX + s.width);
        }
        const deskCenter = (minX + maxR) / 2;
        let bestName = Screen.name;
        let bestDist = Infinity;
        for (let i = 0; i < screens.length; ++i) {
            const s = screens[i];
            const cx = s.virtualX + s.width / 2;
            const d = Math.abs(cx - deskCenter);
            if (d < bestDist) {
                bestDist = d;
                bestName = s.name;
            }
        }
        return Screen.name === bestName;
    }

    function handleMessage(msg) {
        if (!root.notification) {
            root.notification += msg;
        } else if (root.notification.includes(msg)) {
            root.notificationRepeated();
        } else {
            root.notification += "\n" + msg;
        }
    }

    Kirigami.Theme.inherit: false
    Kirigami.Theme.colorSet: Kirigami.Theme.Complementary

    Connections {
        target: authenticator
        function onFailed(kind) {
            if (kind != 0) {
                return;
            }
            const msg = i18ndc("plasma_shell_org.kde.plasma.desktop", "@info:status", "Unlocking failed");
            lockScreenUi.handleMessage(msg);
            graceLockTimer.restart();
            notificationRemoveTimer.restart();
            rejectPasswordAnimation.start();
        }

        function onSucceeded() {
            if (authenticator.hadPrompt) {
                Qt.quit();
            } else {
                mainStack.replace(null, Qt.resolvedUrl("NoPasswordUnlock.qml"),
                    {
                        userListModel: users
                    },
                    StackView.Immediate,
                );
                mainStack.forceActiveFocus();
            }
        }

        function onInfoMessageChanged() {
            lockScreenUi.handleMessage(authenticator.infoMessage);
        }

        function onErrorMessageChanged() {
            lockScreenUi.handleMessage(authenticator.errorMessage);
        }

        function onPromptChanged(msg) {
            lockScreenUi.handleMessage(authenticator.prompt);
        }
        function onPromptForSecretChanged(msg) {
            mainBlock.showPassword = false;
            mainBlock.mainPasswordBox.forceActiveFocus();
        }
    }

    SessionManagement {
        id: sessionManagement
    }

    KeyboardIndicator.KeyState {
        id: capsLockState
        key: Qt.Key_CapsLock
    }

    Connections {
        target: sessionManagement
        function onAboutToSuspend() {
            root.clearPassword();
        }
    }

    RejectPasswordAnimation {
        id: rejectPasswordAnimation
        target: mainBlock
    }

    MouseArea {
        id: lockScreenRoot

        // PIN pad should be visible immediately (no "wake from screensaver" step)
        property bool uiVisible: true
        property bool seenPositionChange: false
        property bool blockUI: containsMouse
            || mainStack.depth > 1
            || (mainBlock && mainBlock.mainPasswordBox && mainBlock.mainPasswordBox.text.length > 0)
            || inputPanel.keyboardActive

        x: parent.x
        y: parent.y
        width: parent.width
        height: parent.height
        hoverEnabled: true
        cursorShape: Qt.ArrowCursor
        drag.filterChildren: true
        onPressed: uiVisible = true;
        onPositionChanged: {
            uiVisible = true;
            seenPositionChange = true;
        }
        onUiVisibleChanged: {
            if (uiVisible) {
                Window.window.requestActivate();
            }
            if (blockUI) {
                fadeoutTimer.running = false;
            } else if (uiVisible) {
                fadeoutTimer.restart();
            }
            authenticator.startAuthenticating();
        }
        onBlockUIChanged: {
            if (blockUI) {
                fadeoutTimer.running = false;
                uiVisible = true;
            } else {
                fadeoutTimer.restart();
            }
        }
        Keys.onEscapePressed: {
            if (uiVisible) {
                // Keep UI visible for PIN pad; just clear the PIN
                if (inputPanel.keyboardActive) {
                    inputPanel.showHide();
                }
                root.clearPassword();
            }
        }
        Keys.onPressed: event => {
            uiVisible = true;
            event.accepted = false;
        }
        Timer {
            id: fadeoutTimer
            interval: 60000
            onTriggered: {
                // Do not hide the PIN UI on idle; only dim is handled by wallpaper fader state.
                // Keep uiVisible true so keypad remains usable.
            }
        }
        Timer {
            id: notificationRemoveTimer
            interval: 3000
            onTriggered: root.notification = ""
        }
        Timer {
            id: graceLockTimer
            interval: 3000
            onTriggered: {
                root.clearPassword();
                authenticator.startAuthenticating();
            }
        }

        PropertyAnimation {
            id: launchAnimation
            target: lockScreenRoot
            property: "opacity"
            from: 0
            to: 1
            duration: Kirigami.Units.veryLongDuration * 2
        }

        Component.onCompleted: {
            launchAnimation.start();
            uiVisible = true;
            authenticator.startAuthenticating();
        }

        WallpaperFader {
            anchors.fill: parent
            state: "on"
            source: wallpaper
            mainStack: mainStack
            footer: footer
            clock: clock
            alwaysShowClock: false
        }

        DropShadow {
            id: clockShadow
            anchors.fill: clock
            source: clock
            visible: false
            radius: 7
            verticalOffset: 0.8
            samples: 15
            spread: 0.2
            color: Qt.rgba(0, 0, 0, 0.7)
        }

        Clock {
            id: clock
            property Item shadow: clockShadow
            visible: false
            anchors.horizontalCenter: parent.horizontalCenter
            y: Kirigami.Units.gridUnit * 2
        }

        ListModel {
            id: users

            Component.onCompleted: {
                users.append({
                    name: kscreenlocker_userName,
                    realName: kscreenlocker_userName,
                    icon: kscreenlocker_userImage !== ""
                          ? "file://" + kscreenlocker_userImage.split("/").map(encodeURIComponent).join("/")
                          : "",
                })
            }
        }

        // Side monitors: short redirect
        PlasmaComponents3.Label {
            anchors.centerIn: parent
            visible: !lockScreenUi.isPinScreen
            horizontalAlignment: Text.AlignHCenter
            text: uiSettings.otherScreenHint
            textFormat: Text.PlainText
            font.pointSize: Kirigami.Theme.defaultFont.pointSize + 2
            opacity: 0.9
            width: parent.width * 0.8
            wrapMode: Text.WordWrap
        }

        StackView {
            id: mainStack
            anchors.fill: parent
            focus: true
            visible: opacity > 0 && lockScreenUi.isPinScreen

            initialItem: PinLockPanel {
                id: mainBlock
                lockScreenUiVisible: lockScreenRoot.uiVisible && lockScreenUi.isPinScreen
                lockedOut: graceLockTimer.running
                pinLength: uiSettings.pinLength
                anchors.fill: parent

                StackView.onStatusChanged: {
                    if (StackView.status === StackView.Activating) {
                        mainPasswordBox.clear();
                        mainPasswordBox.focus = true;
                        root.notification = "";
                    }
                }

                notificationMessage: {
                    const parts = [];
                    if (capsLockState.locked) {
                        parts.push(i18ndc("plasma_shell_org.kde.plasma.desktop", "@info:status", "Caps Lock is on"));
                    }
                    if (root.notification) {
                        parts.push(root.notification);
                    }
                    return parts.join(" • ");
                }

                onPasswordResult: password => {
                    authenticator.respond(password)
                }

                actionItems: [
                    ActionButton {
                        text: i18ndc("plasma_shell_org.kde.plasma.desktop", "@action:button", "Slee&p")
                        icon.name: "system-suspend"
                        onClicked: sessionManagement.suspend()
                        visible: sessionManagement.canSuspend
                    },
                    ActionButton {
                        text: i18ndc("plasma_shell_org.kde.plasma.desktop", "@action:button", "&Hibernate")
                        icon.name: "system-suspend-hibernate"
                        onClicked: sessionManagement.hibernate()
                        visible: sessionManagement.canHibernate
                    },
                    ActionButton {
                        text: i18ndc("plasma_shell_org.kde.plasma.desktop", "@action:button", "Switch &User")
                        icon.name: "system-switch-user"
                        onClicked: sessionManagement.switchUser()
                        visible: sessionManagement.canSwitchUser
                    }
                ]
            }
        }

        VirtualKeyboardLoader {
            id: inputPanel
            z: 2
            screenRoot: lockScreenRoot
            mainStack: mainStack
            mainBlock: mainBlock
            passwordField: mainBlock.mainPasswordBox
        }

        Loader {
            z: 2
            active: root.viewVisible
            source: "LockOsd.qml"
            anchors {
                horizontalCenter: parent.horizontalCenter
                bottom: parent.bottom
                bottomMargin: Kirigami.Units.gridUnit
            }
        }

        RowLayout {
            id: footer
            anchors {
                bottom: parent.bottom
                left: parent.left
                right: parent.right
                margins: Kirigami.Units.smallSpacing
            }
            spacing: Kirigami.Units.smallSpacing

            PlasmaComponents3.ToolButton {
                id: virtualKeyboardButton
                focusPolicy: Qt.TabFocus
                text: i18ndc("plasma_shell_org.kde.plasma.desktop", "Button to show/hide virtual keyboard", "Virtual Keyboard")
                icon.name: inputPanel.keyboardActive ? "input-keyboard-virtual-on" : "input-keyboard-virtual-off"
                onClicked: {
                    mainBlock.mainPasswordBox.forceActiveFocus();
                    inputPanel.showHide();
                }
                visible: inputPanel.status === Loader.Ready
                Layout.fillHeight: true
                containmentMask: Item {
                    parent: virtualKeyboardButton
                    anchors.fill: parent
                    anchors.leftMargin: -footer.anchors.margins
                    anchors.bottomMargin: -footer.anchors.margins
                }
            }

            PlasmaComponents3.ToolButton {
                id: keyboardButton
                focusPolicy: Qt.TabFocus
                Accessible.description: i18ndc("plasma_shell_org.kde.plasma.desktop", "Button to change keyboard layout", "Switch layout")
                icon.name: "input-keyboard"

                PW.KeyboardLayoutSwitcher {
                    id: keyboardLayoutSwitcher
                    anchors.fill: parent
                    acceptedButtons: Qt.NoButton
                }

                text: keyboardLayoutSwitcher.layoutNames.longName
                onClicked: keyboardLayoutSwitcher.keyboardLayout.switchToNextLayout()
                visible: keyboardLayoutSwitcher.hasMultipleKeyboardLayouts
                Layout.fillHeight: true
                containmentMask: Item {
                    parent: keyboardButton
                    anchors.fill: parent
                    anchors.leftMargin: virtualKeyboardButton.visible ? 0 : -footer.anchors.margins
                    anchors.bottomMargin: -footer.anchors.margins
                }
            }

            Item { Layout.fillWidth: true }

            Battery {}
        }
    }
}
