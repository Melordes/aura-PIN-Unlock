/*
    pinauth lock-screen UI settings.
    Values may be rewritten by `pinauth plasma install --pin-length N --pin-screen middle`.
*/
import QtQuick

QtObject {
    id: settings

    // How many PIN dots / auto-submit length
    property int pinLength: 6

    // Which screen shows the PIN pad:
    //   "middle"  — geometric center of the virtual desktop (default, portable)
    //   "primary" — screen at virtual (0,0)
    //   "all"     — every monitor
    //   "name:DP-2" — exact connector name
    property string pinScreen: "middle"

    // Side-monitor hint text
    property string otherScreenHint: "Enter PIN on the main monitor"
}
