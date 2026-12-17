import QtQuick
import QtQuick.Layouts
import QtQuick.Shapes
import Quickshell
import Quickshell.Io
import qs.Commons
import qs.Commons as Commons
import qs.Ui
import "EveryBar.js" as EveryBar

// omdrop -- receive files from nearby Apple devices.
//
// This panel owns no settings. `/usr/bin/omdrop` is the single source of truth: it
// asks systemd whether the receiver is up and asks the radio side whether
// anyone can actually see us, and answers in one JSON line. We poll it while
// the panel is open and while the bar icon is lit, so the widget stays right
// when a window expires or something else turns receiving off.
//
// The three answers that matter are deliberately distinguishable:
//   receiving + visible      someone's sheet can show us
//   receiving + not visible  the server is up but nothing is advertising
//   visible == null          the radio half is absent; we genuinely cannot
//                            tell, and must not draw that as either answer
Panel {
  id: root
  moduleName: "netmojo.omdrop"
  ipcTarget: "netmojo.omdrop"
  manageIpc: false

  // The bar sizes each slot from its item's implicitWidth. Ui/Panel does not
  // provide one, so without this the slot is zero-wide: the widget loads, runs
  // and reports healthy, and paints nothing. Every built-in bar widget sets it.
  implicitWidth: button.implicitWidth
  implicitHeight: button.implicitHeight

  component RadarMark: Item {
    id: mark
    property color color: root.foreground
    property bool turning: false
    property real bearing: 48
    readonly property real unit: width / 28
    readonly property real reach: 13 * unit

    implicitWidth: Style.font.display
    implicitHeight: implicitWidth

    NumberAnimation on bearing {
      running: mark.turning && !Style.reduceMotion
      from: 48
      to: 408
      duration: 1400
      loops: Animation.Infinite
      onRunningChanged: if (!running) mark.bearing = 48
    }

    Rectangle {
      anchors.centerIn: parent
      width: mark.reach * 2
      height: width
      radius: width / 2
      color: "transparent"
      border.width: 2 * mark.unit
      border.color: mark.color
      antialiasing: true
    }

    Item {
      anchors.fill: parent
      rotation: mark.bearing

      Shape {
        anchors.fill: parent
        preferredRendererType: Shape.CurveRenderer
        ShapePath {
          strokeWidth: 0
          strokeColor: "transparent"
          fillGradient: ConicalGradient {
            centerX: mark.width / 2
            centerY: mark.height / 2
            angle: 90
            GradientStop { position: 0; color: Qt.rgba(mark.color.r, mark.color.g, mark.color.b, 0.85) }
            GradientStop { position: 130 / 360; color: Qt.rgba(mark.color.r, mark.color.g, mark.color.b, 0) }
            GradientStop { position: 1; color: Qt.rgba(mark.color.r, mark.color.g, mark.color.b, 0) }
          }
          startX: mark.width / 2
          startY: mark.height / 2 - mark.reach
          PathArc { x: mark.width / 2; y: mark.height / 2 + mark.reach; radiusX: mark.reach; radiusY: mark.reach }
          PathArc { x: mark.width / 2; y: mark.height / 2 - mark.reach; radiusX: mark.reach; radiusY: mark.reach }
        }
      }
    }

    Rectangle {
      width: 2 * mark.unit
      height: mark.reach - mark.unit
      color: mark.color
      x: mark.width / 2 - width / 2
      y: mark.height / 2 - height
      transformOrigin: Item.Bottom
      rotation: mark.bearing
      antialiasing: true
    }
  }

  readonly property real rowInset: Style.space(10)
  readonly property real textColumn: rowInset + Style.font.display + Style.space(14)
  // How far a row's sub-list sits in from the row that opens it.
  readonly property real subIndent: Style.space(14)
  readonly property real settingInset: textColumn + Style.space(64)
  readonly property color note: Qt.darker(foreground, 1.22)
  property bool windowOpen: false
  property bool settingsOpen: false
  property bool openLinksOpen: false
  property string cursorTarget: ""
  property var received: []
  property real seenUntil: -1
  property real shownSince: -1
  property bool receivedOpen: false
  property bool receivedAgain: false
  property real clockNow: Date.now()
  property string revealedArrival: ""
  readonly property real latestArrival: received.reduce(function(latest, a) { return Math.max(latest, a.time) }, 0)
  readonly property bool unseen: seenUntil >= 0 && latestArrival > seenUntil
  readonly property int newCount: shownSince < 0 ? 0 : received.filter(function(a) { return a.time > shownSince }).length

  function refreshReceived() {
    if (!installed) return
    if (receivedProc.running) receivedAgain = true
    else receivedProc.running = true
  }

  function fileUrl(path) {
    return "file://" + path.split("/").map(encodeURIComponent).join("/")
  }

  function thumbnailOf(arrival) {
    return arrival.preview ? fileUrl(arrival.preview) : ""
  }

  function arrivalStart(arrival) {
    return arrival.started || arrival.time
  }

  function arrivalWhen(ms) {
    var then = new Date(ms)
    var now = new Date(clockNow)
    // Local midnights, rounded: a DST day is 23 or 25 hours, and 23:59 is "yesterday" at 00:01.
    var days = Math.round((new Date(now.getFullYear(), now.getMonth(), now.getDate())
        - new Date(then.getFullYear(), then.getMonth(), then.getDate())) / 86400000)
    if (days < 1) return Qt.formatTime(then, "HH:mm")
    return days === 1 ? "yesterday" : days + " days ago"
  }

  function arrivalStamp(arrival) {
    return (arrival.started ? "Started " : "Received ")
        + Qt.formatDateTime(new Date(arrivalStart(arrival)), "ddd yyyy-MM-dd HH:mm:ss")
  }

  function openReceived(path) {
    if (openReceivedProc.running) return
    openReceivedProc.command = [root.cli, "act", "open", path]
    openReceivedProc.running = true
  }

  Process {
    id: receivedProc
    command: [root.cli, "received", "--json"]
    onExited: if (root.receivedAgain) {
      root.receivedAgain = false
      running = true
    }
    stdout: StdioCollector {
      waitForEnd: true
      onStreamFinished: {
        var list = []
        try { list = JSON.parse(text) } catch (e) {}
        root.received = Array.isArray(list) ? list : []
        if (root.opened || root.seenUntil < 0) EveryBar.markSeenUntil(root.latestArrival)
      }
    }
  }

  Process { id: openReceivedProc }

  Timer {
    interval: 60000
    repeat: true
    running: root.opened && root.receivedOpen
    triggeredOnStart: true
    onTriggered: root.clockNow = Date.now()
  }

  Component.onCompleted: {
    seenUntil = EveryBar.join(root)
    refreshReceived()
  }
  Component.onDestruction: EveryBar.leave(root)

  readonly property var cursorTargets: {
    if (!usable) return []
    var targets = ["header", "send"]
    if (radarOpen)
      for (var i = 0; i < peerRows.count; i++) targets.push("peer:" + peerRows.get(i).mac)
    if (received.length > 0) targets.push("received")
    if (receivedOpen)
      for (var r = 0; r < received.length; r++) targets.push("received:" + received[r].path)
    targets.push("window")
    if (windowOpen) targets.push("slider")
    targets.push("audience")
    if (sendersOpen) {
      targets.push("everyone", "contacts")
      if (audience === "contacts") {
        for (var j = 0; j < senderList.length; j++) targets.push("sender:" + senderList[j])
        targets.push("senderField")
      }
    }
    targets.push("settings")
    if (settingsOpen) {
      targets.push("name", "folder")
      if (receiveMode !== "") targets.push("askFirst")
      if (openLinks !== "") {
        targets.push("openLinks")
        if (openLinksOpen)
          for (var o = 0; o < openLinksChoices.length; o++) targets.push("openLinks:" + openLinksChoices[o].arg)
      }
    }
    return targets
  }

  function rowHolding(key) {
    if (key.indexOf("peer:") === 0) return "send"
    if (key === "slider") return "window"
    if (key.indexOf("sender:") === 0 || key === "senderField" || key === "everyone" || key === "contacts") return "audience"
    if (key.indexOf("openLinks:") === 0) return "openLinks"
    if (key === "name" || key === "folder" || key === "askFirst" || key === "openLinks") return "settings"
    if (key.indexOf("received:") === 0) return "received"
    if (key === "received") return "window"
    return ""
  }

  onCursorTargetsChanged: {
    var target = cursorTarget
    while (target !== "" && cursorTargets.indexOf(target) < 0) target = rowHolding(target)
    cursorTarget = target
  }

  onCursorTargetChanged: if (cursorTarget !== revealedArrival) revealedArrival = ""

  function hoverCursor(key, inside) {
    if (keyCatcher.blocked) return
    if (inside && cursorTargets.indexOf(key) >= 0) cursorTarget = key
    else if (!inside && cursorTarget === key) cursorTarget = ""
  }

  function moveCursor(dy) {
    var targets = cursorTargets
    if (targets.length === 0) return
    var index = targets.indexOf(cursorTarget)
    var next = index < 0 ? (dy > 0 ? 0 : targets.length - 1) : Math.max(0, Math.min(targets.length - 1, index + dy))
    cursorTarget = targets[next]
  }

  function stepWindow(dx) {
    if (windowSlider.dragging) return
    windowPicking = true
    windowIndex = Math.max(0, Math.min(windowStops.length - 1, windowIndex + dx))
    windowStepSettle.restart()
  }

  function activateCursor() {
    var target = cursorTarget
    if (target === "" || target === "header") toggleOmdrop()
    else if (target === "send") openRadar()
    else if (target === "received") receivedOpen = !receivedOpen
    else if (target.indexOf("received:") === 0) openReceived(target.substring(9))
    else if (target === "window") windowOpen = !windowOpen
    else if (target === "audience") toggleSenders()
    else if (target === "everyone" || target === "contacts") setAudience(target)
    else if (target === "settings") settingsOpen = !settingsOpen
    else if (target === "name") nameField.forceActiveFocus()
    else if (target === "senderField") senderField.forceActiveFocus()
    else if (target === "folder") pickDownloadDir()
    else if (target === "askFirst") setReceiveMode(receiveMode === "ask" ? "auto" : "ask")
    else if (target === "openLinks") openLinksOpen = !openLinksOpen
    else if (target.indexOf("openLinks:") === 0) setOpenLinks(target.substring(10))
    else if (target.indexOf("peer:") === 0) sendTo(target.substring(5))
  }

  function deleteCursor() {
    if (cursorTarget.indexOf("sender:") === 0) removeSender(cursorTarget.substring(7))
  }

  Timer {
    id: windowStepSettle
    interval: 600
    onTriggered: {
      root.windowPicking = false
      root.rescheduleWindow()
    }
  }

  component DisclosureRow: CursorSurface {
    id: row
    property string key
    property string glyph
    property string label
    property string value
    property color valueColor: root.note
    property bool open: false
    property color labelColor: root.foreground
    signal clicked()

    hasCursor: root.cursorTarget === key
    foreground: root.foreground
    width: parent ? parent.width : 0
    implicitHeight: Math.max(Style.space(32), rowLabel.implicitHeight + Style.spacing.rowPaddingX)

    Text {
      x: root.rowInset - Style.space(1.6)
      width: Style.font.display
      anchors.verticalCenter: parent.verticalCenter
      horizontalAlignment: Text.AlignHCenter
      text: row.glyph
      color: root.foreground
      font.family: root.fontFamily
      font.pixelSize: Style.font.icon
    }

    Text {
      id: rowLabel
      anchors.left: parent.left
      anchors.leftMargin: root.textColumn
      anchors.right: rowValue.left
      anchors.rightMargin: Style.space(8)
      anchors.verticalCenter: parent.verticalCenter
      text: row.label
      textFormat: Text.PlainText
      elide: Text.ElideRight
      color: row.labelColor
      font.family: root.fontFamily
      font.pixelSize: Style.font.body
    }

    Text {
      id: rowValue
      anchors.right: rowChevron.left
      anchors.rightMargin: Style.space(8)
      anchors.verticalCenter: parent.verticalCenter
      text: row.value
      textFormat: Text.PlainText
      color: row.valueColor
      font.family: root.fontFamily
      font.pixelSize: Style.font.body
      Behavior on color { ColorAnimation { duration: Style.duration(200) } }
    }

    Text {
      id: rowChevron
      anchors.right: parent.right
      anchors.rightMargin: root.rowInset - Style.space(2)
      anchors.verticalCenter: parent.verticalCenter
      text: "\uDB80\uDD42"
      rotation: row.open ? 90 : 0
      color: row.open || row.hasCursor ? root.foreground : root.dim
      font.family: root.fontFamily
      font.pixelSize: Style.font.body
      Behavior on rotation { NumberAnimation { duration: Style.duration(180); easing.type: Easing.OutCubic } }
    }

    MouseArea {
      id: rowMouse
      anchors.fill: parent
      hoverEnabled: true
      cursorShape: Qt.PointingHandCursor
      onContainsMouseChanged: root.hoverCursor(row.key, containsMouse)
      onClicked: row.clicked()
    }
  }

  component ChoiceRow: CursorSurface {
    id: choice
    property string key
    property string label
    property bool chosen: false
    property real indent: 0
    signal picked()

    hasCursor: root.cursorTarget === key
    foreground: root.foreground
    width: parent ? parent.width : 0
    implicitHeight: Style.space(30)

    Text {
      anchors.left: parent.left
      anchors.leftMargin: root.textColumn + choice.indent
      anchors.right: choiceMark.left
      anchors.verticalCenter: parent.verticalCenter
      text: choice.label
      color: root.foreground
      font.family: root.fontFamily
      font.pixelSize: Style.font.body
    }

    Text {
      id: choiceMark
      anchors.right: parent.right
      anchors.rightMargin: root.rowInset
      anchors.verticalCenter: parent.verticalCenter
      text: choice.chosen ? "\uDB81\uDC3E" : "\uDB81\uDC3D"
      color: choice.chosen ? Commons.Color.accent : root.note
      font.family: root.fontFamily
      font.pixelSize: Style.font.iconLarge
    }

    MouseArea {
      anchors.fill: parent
      hoverEnabled: true
      cursorShape: choice.chosen ? Qt.ArrowCursor : Qt.PointingHandCursor
      onContainsMouseChanged: root.hoverCursor(choice.key, containsMouse)
      onClicked: choice.picked()
    }
  }

  component Drawer: Item {
    id: drawer
    property bool open: false
    property alias spacing: drawerColumn.spacing
    property alias topPadding: drawerColumn.topPadding
    property alias bottomPadding: drawerColumn.bottomPadding
    default property alias content: drawerColumn.data

    width: parent ? parent.width : 0
    height: open ? drawerColumn.implicitHeight : 0
    visible: height > 0
    clip: true
    Behavior on height { NumberAnimation { duration: Style.duration(260); easing.type: Easing.OutCubic } }

    Column {
      id: drawerColumn
      width: parent.width
    }
  }

  readonly property string cli: "/usr/bin/omdrop"
  readonly property string installer: decodeURIComponent(Qt.resolvedUrl("bin/install-omdrop").toString().replace(/^file:\/\//, ""))
  property bool canInstall: false

  Process {
    command: ["/usr/bin/test", "-r", root.installer]
    running: true
    onExited: function(code) { root.canInstall = code === 0 }
  }

  Process {
    id: installProc
    // The terminal launcher takes one shell command, not an argument vector.
    command: ["omarchy-launch-floating-terminal-with-presentation",
              "/bin/sh '" + root.installer.replace(/'/g, "'\\''") + "'"]
    onExited: root.refreshStatus()
  }

  readonly property color foreground: bar ? bar.foreground : Commons.Color.foreground
  readonly property color urgent: bar ? bar.urgent : Commons.Color.urgent
  readonly property color dim: Qt.darker(foreground, 1.55)
  readonly property string fontFamily: bar ? bar.fontFamily : Style.font.family

  property bool installed: false
  property bool checked: false
  onInstalledChanged: if (installed) refreshReceived()
  property bool receiving: false
  property int visibility: -1         // -1 unknown, 0 no, 1 yes
  property int remaining: -1
  property string deviceName: ""
  property string downloadDir: ""
  property string blockedReason: ""
  property string receiveMode: ""
  // Which received web links open at once: the saved `omdrop open-links`.
  property string openLinks: ""
  readonly property var openLinksChoices: [
    { arg: "always", label: "Always" },
    { arg: "never", label: "Never" },
    { arg: "contacts", label: "Contacts" }
  ]

  // Who may send: "everyone" or "contacts" (the saved `omdrop visibility`),
  // and how many people the Contacts Only allow-list holds.
  property string audience: "everyone"
  property int senders: 0

  property string lastError: ""

  readonly property string homePath: Quickshell.env("HOME") || ""

  // ~/Downloads reads better than /home/someone/Downloads.
  function tildify(p) {
    if (homePath !== "" && p.indexOf(homePath) === 0) return "~" + p.substring(homePath.length)
    return p
  }

  // What the radio side says is wrong, in words rather than a token.
  readonly property string reasonText: {
    switch (blockedReason) {
    // Only a fault in a live window: Wi-Fi off/on or resume removes awdl0, and a start rebuilds it.
    case "no_awdl0":   return receiving && !busy && !settling
                              ? "AirDrop's radio interface has gone. Turn Omdrop off and on to rebuild it." : ""
    // The retry advice this used to carry was disproved by five identical
    // failures: parked-with-a-template-loaded cannot be cleared from userspace,
    // so a retry cannot succeed. The CLI's own message names the way out, and
    // lastError shows it verbatim rather than paraphrasing it into advice.
    case "parked":     return ""
    case "ok":
    case "expired":
    case "stopped":
    case "":           return ""
    // Anything unrecognised is worth showing rather than swallowing, but only
    // when something is actually wrong: while we are visible there is no
    // problem to report, whatever token the radio side is using for "fine".
    default:           return visibility === 1 ? "" : "The radio side reports: " + blockedReason
    }
  }
  property bool busy: false
  // Which way the press was going, captured when it was pressed. Deriving it
  // from `receiving` reads the state we are moving away from, and `omdrop on`
  // starts the receiver before the radio -- so a poll lands mid-flight, sees
  // receiving=true, and the headline of a turn-ON says "Turning off".
  property bool turningOn: false
  property int busyElapsed: 0
  // The radio gate takes about 10 s, and `omdrop on` returns before the radio
  // has settled, so silence here is indistinguishable from a hang. Count up
  // once it is long enough to be worth saying.
  property string busyDots: "."

  Timer {
    interval: 450
    repeat: true
    running: root.busy || root.settling
    onTriggered: root.busyDots = root.busyDots.length >= 3 ? "." : root.busyDots + "."
    onRunningChanged: if (!running) root.busyDots = "."
  }

  // The radar's status line counts through ".", "..", "..." and then none,
  // so the pause reads as a breath rather than a stall.
  property string radarDots: "."
  Timer {
    interval: 450
    repeat: true
    running: root.radarWorking
    onTriggered: root.radarDots = root.radarDots === "..." ? "" : root.radarDots + "."
    onRunningChanged: if (!running) root.radarDots = "."
  }

  Timer {
    interval: 1000
    repeat: true
    running: root.busy
    onTriggered: root.busyElapsed++
    onRunningChanged: if (!running) root.busyElapsed = 0
  }

  // The CLI answering is not the same as this machine being able to receive.
  // `visible: null` means the radio half is missing, which is the state the
  // struck-through icon and the "Not available" copy are for.
  readonly property bool usable: installed && visibility !== -1

  // The receiver comes up in a moment and the radio gate takes about 10 s
  // after that, so there is a short stretch where the window is genuinely
  // open and nobody can see us yet -- which is normal, and must not be
  // reported in the same words as a radio that failed.
  // Counted, not computed from a clock: a binding on Date.now() never
  // re-evaluates, so it would latch at whatever it read first.
  property int settleElapsed: 0
  readonly property bool settling: receiving && visibility !== 1 && settleElapsed < 200

  Timer {
    interval: 1000
    repeat: true
    running: root.receiving && root.visibility !== 1
    onTriggered: root.settleElapsed++
    onRunningChanged: if (!running) root.settleElapsed = 0
  }

  // Discrete stops rather than a free 0-120 scale: the useful values are few,
  // and the two ends are modes, not durations. `settings.windowMinutes` (the
  // widget's own config) seeds the starting position; moving the slider
  // overrides it for this session.
  readonly property var windowStops: [
    { arg: "once",    label: "One file, then off" },
    { arg: "1m",      label: "1 minute" },
    { arg: "5m",      label: "5 minutes" },
    { arg: "10m",     label: "10 minutes" },
    { arg: "15m",     label: "15 minutes" },
    { arg: "30m",     label: "30 minutes" },
    { arg: "60m",     label: "1 hour" },
    { arg: "forever", label: "Until I turn it off" }
  ]
  property int windowIndex: defaultWindowIndex()
  readonly property string windowArg: windowStops[windowIndex].arg

  function defaultWindowIndex() {
    var want = settings.windowMinutes || 10
    for (var i = 0; i < windowStops.length; i++)
      if (windowStops[i].arg === want + "m") return i
    return 3
  }

  // The slider is a control AND a report: while a window is running it has to
  // show the window that is running, not the setting the widget was configured
  // with. Turning on with "Until I turn it off" and reopening the panel showed
  // 10 minutes -- the toggle told the truth and the row beneath it did not.
  //
  // Only on a change of mode, so a running window never fights a user who is
  // dragging the slider to pick the next one. Going off leaves the last
  // position alone: it is what they chose, and most likely what they want next.
  //
  // A mode the user just asked for is not news: rescheduleWindow() records it
  // here so the poll that follows a reschedule does not read its own result as
  // a change and move the slider under the hand that just set it.
  property string windowMode: ""
  function syncWindowToRunning(mode) {
    // A hand on the slider, or a choice waiting for the start, outranks a poll.
    if (windowPicking || windowAfterStart) return
    if (mode === windowMode) return
    windowMode = mode
    var i
    if (mode === "once")    { windowIndex = 0; return }
    if (mode === "forever") { windowIndex = windowStops.length - 1; return }
    if (mode === "timed" && remaining > 0) {
      // Only what is LEFT is knowable, so land on the shortest stop that could
      // still be running: a 10-minute window with 4 minutes left reads as 5.
      var mins = remaining / 60
      for (i = 1; i < windowStops.length - 1; i++)
        if (parseInt(windowStops[i].arg) >= mins) { windowIndex = i; return }
    }
  }
  readonly property color barIconColor: receiving ? barForeground : Qt.darker(barForeground, 1.55)


  // The headline names the state of the thing the switch controls: Omdrop is
  // on or it is off. "Not receiving" described a symptom, and read as a
  // complaint about a machine that was working exactly as asked.
  //
  // The shades of "on" -- advertising but unanswered, receiver up with nothing
  // on the radio -- live in detailText, which is where an explanation belongs.
  // The one exception stays a headline: a window that is open while nothing
  // can see us is a fault, not a nuance, and must not read as "on".
  readonly property string stateText: {
    if (!usable) return "Not available"
    if (busy) return (turningOn ? "Turning on" : "Turning off") + busyDots
    if (settling) return "Waking the radio" + busyDots
    if (!receiving) return "Omdrop off"
    if (visibility === 0) return "Nobody can see you yet"
    return "Omdrop on"
  }


  // One sentence, naming what they will see and roughly when. In Contacts Only
  // it names who, because "nearby Apple devices" would overstate it.
  readonly property string visibleText: {
    var who = deviceName !== "" ? "\"" + deviceName + "\"" : "this computer"
    if (audience === "contacts") {
      if (senders === 0) return "Your known-senders list is empty, so everyone is refused. "
                              + "Add people with: omdrop senders add EMAIL"
      return "Only your " + senders + (senders === 1 ? " known sender" : " known senders")
             + " should see " + who + " in AirDrop, after 10 seconds."
    }
    return "Nearby Apple devices should see " + who + " in AirDrop, after 10 seconds."
  }
  // An empty allow-list is a window nobody can use, so it reads as a fault, as
  // does a firewall that drops every sender.
  readonly property bool detailUrgent: (detailText === visibleText && audience === "contacts" && senders === 0)
                                       || (firewallText !== "" && detailText === firewallText)

  readonly property string detailText: {
    if (!checked) return "Checking Omdrop…"
    if (!installed) return canInstall ? "Install the Omdrop package in a terminal to get started."
                                     : "The Omdrop command is unavailable. Reinstall the omdrop package."
    if (!usable) return doctorText !== "" ? doctorText
                                          : "Needs the AWDL radio support this plugin's README describes."
    if (settling) return "The radio takes a few seconds to come up."
    if (lastError !== "") return lastError
    if (reasonText !== "") return reasonText
    if (!receiving) return "Nearby Apple devices cannot see this computer."
    if (firewallText !== "") return firewallText
    if (visibility === 0) return "The receiver is up, but nothing is advertising on the radio."
    if (visibility === -1) return "Cannot tell whether anyone can see us."
    return visibleText
  }

  // The row that set the window becomes the row that reports it: while a timed
  // window runs, the chosen duration is replaced by what is left of it. Only
  // for timed windows -- "one file" and "until I turn it off" have nothing to
  // count down, so they keep their label.
  //
  // While a hand is on the slider the label comes back, whatever is running:
  // a countdown answers a question nobody is asking mid-drag, and without the
  // label there is no way to see which stop you have landed on.
  property bool windowPicking: false
  readonly property bool countingDown: receiving && remaining > 0 && !windowPicking
  readonly property string windowValueText: {
    if (!countingDown) return windowStops[windowIndex].label
    var m = Math.floor(remaining / 60), sec = remaining % 60
    return m + ":" + (sec < 10 ? "0" : "") + sec + " left"
  }

  readonly property string heroStatus: {
    if (!usable) return "Not available"
    if (busy) {
      if (busyElapsed < 4) return (turningOn ? "Turning on" : "Turning off") + busyDots
      var m = Math.floor(busyElapsed / 60), s2 = busyElapsed % 60
      return (turningOn ? "Waking the radio" : "Stopping") + " · " + m + ":" + (s2 < 10 ? "0" : "") + s2
    }
    if (settling) return "Waking the radio" + busyDots
    if (!receiving) return "Off"
    if (visibility === 0) return "Not visible"
    if (detailUrgent) return "Nobody can send"
    return audience === "contacts" ? "Visible to contacts" : "Visible in AirDrop"
  }

  readonly property string heroNote: {
    if (!usable) return detailText
    if (lastError !== "") return lastError
    if (reasonText !== "") return reasonText
    if (busy || settling || !receiving) return ""
    return visibility === 0 || detailUrgent ? detailText : ""
  }

  function toggleOmdrop() {
    if (busy || !usable) return
    if (windowStepSettle.running) {
      windowStepSettle.stop()
      windowPicking = false
    }
    turningOn = !receiving
    windowAfterStart = false
    busy = true
    lastError = ""
    toggleProc.running = true
  }

  // Moving the slider during a live window resets that window to the new
  // selection, counting from now: choosing 10 minutes leaves ten minutes,
  // whatever was left before. Without this the row only described the NEXT
  // press, so a user extending a window that was about to close had no way to
  // do it but turn Omdrop off and on again.
  //
  // On release rather than on every drag position: each call re-arms the
  // window timer and rewrites the radio's deadline, and a drag across the
  // slider would otherwise fire one of those per stop it passes over.
  //
  // While turning on, the toggle already started with the earlier choice, so
  // this one is applied once it has.
  property bool windowAfterStart: false
  function rescheduleWindow() {
    if (!usable) return
    if (busy) {
      windowAfterStart = turningOn
      return
    }
    if (receiving) applyWindow()
  }

  function applyWindow() {
    windowMode = windowArg === "once" || windowArg === "forever" ? windowArg : "timed"
    lastError = ""
    rescheduleProc.command = [root.cli, "on", root.windowArg]
    rescheduleProc.running = true
  }

  // Deliberately not `busy`: the switch is not moving and the radio is already
  // up, so this is a quiet adjustment rather than a transition to narrate. A
  // refusal still has to surface, and the poll afterwards is what redraws the
  // countdown against the new deadline.
  Process {
    id: rescheduleProc
    stderr: StdioCollector {
      waitForEnd: true
      onStreamFinished: root.lastError = text.trim()
    }
    onExited: function(code) {
      if (code === 0) root.lastError = ""
      root.refreshStatus()
    }
  }

  Process {
    id: toggleProc
    command: [root.cli, "toggle", root.windowArg]
    // A refusal is the interesting case: the CLI declines rather than
    // pretending, and without this the panel would just sit there.
    stderr: StdioCollector {
      waitForEnd: true
      onStreamFinished: root.lastError = text.trim()
    }
    onExited: function(code) {
      if (code !== 0) root.windowAfterStart = false
      root.busy = false
      if (code === 0) root.lastError = ""
      root.refreshStatus()
    }
  }

  // The name is validated by the CLI and the receiver, not here: the CLI
  // refuses a bad value and puts the old one back if the receiver will not
  // start with the new one. Either way its message is shown, and the field
  // returns to the name in effect on the next poll.
  //
  // An edit is kept when the field loses focus, not only on Enter: closing
  // the panel or clicking elsewhere after typing a name is the ordinary way to
  // finish, and discarding the name then looked like a rename that failed.
  // pendingName is the name on its way to the CLI; one asked for while an
  // earlier one is still being applied goes next.
  property string pendingName: ""
  property string sentName: ""
  Process {
    id: setNameProc
    stderr: StdioCollector {
      waitForEnd: true
      onStreamFinished: if (text.trim() !== "") root.lastError = text.trim()
    }
    onExited: function(code) {
      if (code === 0) root.lastError = ""
      if (root.pendingName !== root.sentName) {
        root.startSetName()
        return
      }
      root.pendingName = ""
      root.refreshStatus()
    }
  }

  function startSetName() {
    sentName = pendingName
    setNameProc.command = [root.cli, "name", sentName]
    setNameProc.running = true
  }

  function setDeviceName(v) {
    if (v.trim() === "" || v === shownName) return
    pendingName = v
    if (!setNameProc.running) startSetName()
  }

  // What the field shows when nobody is typing in it.
  readonly property string shownName: pendingName !== "" ? pendingName : deviceName

  // The download folder is chosen in Nautilus, not typed: a path typed into a
  // field is a path somebody has to get exactly right, and the chooser can
  // only answer with one that exists. The CLI owns the whole exchange --
  // opening the chooser where the folder is now, and applying the answer --
  // so a cancel is just an exit with nothing to say.
  property bool pickingDir: false
  Process {
    id: pickDirProc
    command: [root.cli, "dir", "--pick"]
    stderr: StdioCollector {
      waitForEnd: true
      onStreamFinished: if (text.trim() !== "") root.lastError = text.trim()
    }
    onExited: { root.pickingDir = false; root.open(); root.refreshStatus() }
  }

  function pickDownloadDir() {
    if (pickingDir) return
    pickingDir = true
    lastError = ""
    pickDirProc.running = true
    // The panel is a layer above every window, so a chooser cannot come up
    // over it: it steps aside while the chooser is open and comes back with
    // the answer.
    root.close()
  }

  // ---------------------------------------------------------------- radar
  //
  // Two listings run while the radar is open. The bare one is passive and
  // quick, so it is polled for the dots and their signal. The named one
  // connects to every peer and takes half a minute, holding a wake up the
  // whole time, and the names it finds are kept for the rest of the session,
  // since a device answers only while its AirDrop is listening and would
  // otherwise lose its label between lookups.
  //
  // So lookups run back to back only while there is something to find: an
  // empty listing, or a device with no name that has stayed silent through
  // fewer than `namesTries` full lookups. With omdrop-awdl, a lookup over an
  // empty listing holds the wake that brings phones in; omdrop-owl's exits at
  // once, so there it waits out the guard below. A new device starts a lookup
  // within a poll. A device's tries count for as long as the radar is open,
  // even if it leaves and returns, and after `namesTries` full lookups in a
  // row that learn no new name, new devices wait too: AWDL addresses rotate,
  // and around other Apple devices fresh anonymous ones keep arriving (#89).
  // Once nothing is left to find, or nothing is being found, a lookup runs
  // once a minute, which keeps waking phones that arrive later and re-asks
  // the silent ones. Each lookup spawns a sender per peer per attempt and a
  // root helper every 2 s, so running them back to back for as long as the
  // radar was open kept a full core busy (#70).
  property bool radarOpen: false
  property bool soundOn: true
  property var peers: []            // [{mac, rssi, name}] -- the last listing, names merged in
  property var peerNames: ({})      // mac -> name, everything learnt this session
  property bool namesResolved: false  // a name lookup has answered at least once
  property var unanswered: ({})     // mac -> full lookups it stayed silent through, this radar
  property int fruitless: 0         // full lookups in a row that learnt no new name
  readonly property int namesTries: 2
  readonly property int namesRetryMs: 250      // something is still to be found
  readonly property int namesGuardMs: 10000    // the last lookup failed at once
  readonly property int namesRecheckMs: 60000  // everyone has a name or stayed silent
  readonly property bool namesWanted: peers.length === 0 || (fruitless < namesTries && peers.some(function(p) {
    return p.name === "" && (unanswered[p.mac] || 0) < namesTries
  }))
  property var flashedMacs: ({})    // rows that have had their arrival flash
  readonly property bool scanning: radarOpen && root.opened && receiving && visibility === 1
  // The line under the heading. Empty once there is a list to look at.
  readonly property string radarStatus: {
    if (!receiving) return "Turning Omdrop on"
    if (!scanning) return "Waiting for the radio"
    if (peers.length === 0) return "Searching for peers"
    if (!namesResolved) return "Resolving peer names"
    return ""
  }
  readonly property bool radarWorking: radarOpen && radarStatus !== ""
  // The device a send is going to stays listed until that send is over, even
  // if a poll stops hearing it mid-transfer, and even if it never gave a name:
  // its row is where the progress is. The address is the send's identity; a
  // name that arrives meanwhile only relabels the row.
  readonly property var namedPeers: {
    var list = peers.filter(function(p) { return p.name !== "" })
    if (sendingTo !== "" && !list.some(function(p) { return p.mac === sendingTo }))
      list.push({ mac: sendingTo, rssi: null, name: peerNames[sendingTo] || sendingName })
    return list
  }

  // The rows under the heading, kept in place across polls. `peers` is a new
  // array on every listing (every 2 s) and every name lookup, and a Repeater
  // over an array rebuilds all its rows on each one: a click whose press and
  // release straddled a rebuild went to a row that no longer existed, so it
  // did nothing but take the tooltip with it. Keyed by address, as the radar's
  // dots are, a row is only created when its device arrives and only removed
  // when it leaves; a name that changes relabels it, and rows keep the order
  // they arrived in rather than shuffling under the pointer.
  ListModel { id: peerRows }
  onNamedPeersChanged: {
    var want = {}
    for (var i = 0; i < namedPeers.length; i++)
      want[namedPeers[i].mac] = namedPeers[i].name || ""
    for (var j = peerRows.count - 1; j >= 0; j--) {
      var mac = peerRows.get(j).mac
      if (!(mac in want)) {
        peerRows.remove(j)
      } else {
        if (peerRows.get(j).name !== want[mac]) peerRows.setProperty(j, "name", want[mac])
        delete want[mac]
      }
    }
    for (var k = 0; k < namedPeers.length; k++) {
      var p = namedPeers[k]
      if (p.mac in want) peerRows.append({ mac: p.mac, name: want[p.mac] })
    }
  }

  function mergePeers(list) {
    var out = []
    for (var i = 0; i < list.length; i++) {
      var p = list[i]
      out.push({ mac: p.mac, rssi: p.rssi, name: p.name || peerNames[p.mac] || "" })
    }
    peers = out
  }

  // One peer's answer, as the lookup reports it. The lookup streams a line
  // per peer the moment it answers, so a name appears seconds after it
  // arrives rather than when the slowest peer gives up half a minute later,
  // and closing the panel mid-lookup keeps every name already reported.
  // A name is whatever a nearby device calls itself: one is kept only for an
  // address the current listing holds, so a lookup cannot fill peerNames
  // with addresses nobody is listing, and only its first 255 characters.
  function learnName(p) {
    if (!p || !p.mac || typeof p.name !== "string" || p.name === "") return
    if (!peers.some(function(q) { return q.mac === p.mac })) return
    var name = p.name.slice(0, 255)
    // A cut inside a surrogate pair would leave half a character.
    if (/[\uD800-\uDBFF]$/.test(name)) name = name.slice(0, -1)
    if (peerNames[p.mac] !== name) {
      var known = Object.assign({}, peerNames)
      known[p.mac] = name
      peerNames = known
      namesProc.learnt = true
      mergePeers(peers)
    }
    namesResolved = true
  }

  // A row flashes once, the first time its device appears in the list. A
  // device that leaves and comes back gets a new row, so "first time" has to
  // be remembered here rather than inferred from the row being created.
  function claimFlash(mac) {
    if (flashedMacs[mac]) return false
    var f = Object.assign({}, flashedMacs)
    f[mac] = true
    flashedMacs = f
    return true
  }

  function openRadar() {
    radarOpen = !radarOpen
    // Scanning is what a window does, so opening the radar on a machine that
    // is off opens one, for as long as the slider says.
    if (radarOpen && usable && !receiving && !busy) toggleOmdrop()
  }

  Process {
    id: peersProc
    command: [root.cli, "peers", "--json"]
    stdout: StdioCollector {
      waitForEnd: true
      onStreamFinished: {
        try { root.mergePeers(JSON.parse(text)) } catch (e) {}
      }
    }
  }

  // ------------------------------------------------------------ known senders
  //
  // The Contacts Only allow-list, edited through `omdrop senders`. The
  // receiver rereads the file on every request, so a change applies to the
  // next transfer with no restart.
  property bool sendersOpen: false
  property var senderList: []      // identifiers exactly as stored
  property string senderError: ""

  Process {
    id: sendersListProc
    command: [root.cli, "senders", "list", "--json"]
    stdout: StdioCollector {
      waitForEnd: true
      onStreamFinished: {
        try { root.senderList = JSON.parse(text) } catch (e) {}
      }
    }
  }
  function refreshSenders() {
    if (!sendersListProc.running) sendersListProc.running = true
  }
  function toggleSenders() {
    sendersOpen = !sendersOpen
    senderError = ""
    if (sendersOpen) refreshSenders()
  }

  // The CLI validates, so the panel shows its sentence rather than keeping a
  // second copy of the rules.
  Process {
    id: sendersEditProc
    property bool clearField: false
    stderr: StdioCollector {
      waitForEnd: true
      onStreamFinished: root.senderError = text.trim().replace(/^omdrop: /, "")
    }
    onExited: function(code) {
      if (code === 0) {
        root.senderError = ""
        if (clearField) senderField.text = ""
      }
      root.refreshSenders()
      root.refreshStatus()
    }
  }
  function addSender(id) {
    id = id.trim()
    if (id === "" || sendersEditProc.running) return
    sendersEditProc.clearField = true
    sendersEditProc.command = [root.cli, "senders", "add", id]
    sendersEditProc.running = true
  }
  property string removingSender: ""
  function removeSender(id) {
    removingSender = id
  }
  function confirmRemoveSender() {
    var id = removingSender
    removingSender = ""
    if (id === "" || sendersEditProc.running) return
    sendersEditProc.clearField = false
    sendersEditProc.command = [root.cli, "senders", "remove", id]
    sendersEditProc.running = true
  }

  Timer {
    interval: 2000
    repeat: true
    running: root.scanning
    triggeredOnStart: true
    onTriggered: if (!peersProc.running) peersProc.running = true
  }

  Process {
    id: namesProc
    command: [root.cli, "peers", "--json", "-n", "--stream"]
    property double startedAt: 0
    property bool learnt: false    // this lookup found a name we did not have
    // The names known when this lookup started. The CLI passes rows on as
    // devices answer only from a sender that keeps each name on one line, and
    // otherwise holds them until the whole lookup has passed its check. As a
    // second guard, should a row forged inside another device's name still
    // reach learnName before the CLI sees the address twice and exits 65, the
    // names this lookup taught are put back to these.
    property var namesBefore: ({})
    onStarted: { startedAt = Date.now(); learnt = false; namesBefore = root.peerNames }
    stdout: SplitParser {
      onRead: function(line) {
        try { root.learnName(JSON.parse(line)) } catch (e) {}
      }
    }
    property bool stopped: false   // we ended it, so it says nothing about the peers
    onExited: function(code) {
      if (code === 65) {
        root.peerNames = namesBefore
        root.peers = root.peers.map(function(p) {
          return { mac: p.mac, rssi: p.rssi, name: namesBefore[p.mac] || "" }
        })
        learnt = false
      }
      if (stopped) {
        stopped = false
        if (root.scanning) root.lookUpNames(root.namesRetryMs)
        return
      }
      if (!root.scanning) return
      // A lookup that ran to its end has answered, names or not, so the
      // "resolving" line goes, and every device still without a name has
      // stayed silent through one more.
      var full = Date.now() - startedAt >= 5000
      if (full) {
        root.namesResolved = true
        var u = Object.assign({}, root.unanswered)
        root.peers.forEach(function(p) { if (p.name === "") u[p.mac] = (u[p.mac] || 0) + 1 })
        root.unanswered = u
        root.fruitless = learnt ? 0 : root.fruitless + 1
      }
      // A lookup that fails at once (no sender, the radio just went) would
      // otherwise restart in a tight loop, so a quick exit waits before the
      // next. A quick exit with nothing left to find is everyone answering.
      if (root.namesWanted) root.lookUpNames(full ? root.namesRetryMs : root.namesGuardMs)
      else root.lookUpNames(root.namesRecheckMs)
    }
  }

  Timer {
    id: namesAgain
    onTriggered: if (root.scanning && !namesProc.running) namesProc.running = true
  }
  function lookUpNames(ms) {
    namesAgain.interval = ms
    namesAgain.restart()
  }

  // A device with a name still to find starts a lookup now, unless the last
  // one failed at once and is waiting out its guard.
  onNamesWantedChanged: {
    if (!namesWanted || !scanning || namesProc.running) return
    if (namesAgain.running && namesAgain.interval === namesGuardMs) return
    lookUpNames(namesRetryMs)
  }

  // A radar that has been closed should not keep broadcasting. One that opens
  // again gives every silent device its tries again.
  onScanningChanged: {
    if (scanning) {
      unanswered = ({})
      fruitless = 0
      lookUpNames(0)
    } else {
      namesAgain.stop()
      if (namesProc.running) {
        namesProc.stopped = true
        namesProc.signal(15)
      }
    }
  }

  Process { id: soundProc; onExited: root.refreshStatus() }
  function toggleSound() {
    soundOn = !soundOn
    soundProc.command = [root.cli, "sound", soundOn ? "on" : "off"]
    soundProc.running = true
  }

  // Saved, not per-window: the receiver reads it on every request, and the CLI
  // restarts a running receiver so the change takes effect now. The tab flips
  // straight away; the poll after the CLI exits is what confirms it.
  Process { id: audienceProc; onExited: root.refreshStatus() }
  function setAudience(mode) {
    if (mode === audience || audienceProc.running) return
    audience = mode
    audienceProc.command = [root.cli, "visibility", mode]
    audienceProc.running = true
  }

  // ---------------------------------------------------------------- sending
  //
  // One send at a time, owned by the panel so it survives the popup closing
  // while the chooser has focus. The CLI opens the chooser where the last
  // file came from, remembers the folder, and narrates the transfer one line
  // at a time; the newest line is the row's status.
  //
  // The chooser takes the keyboard, and the panel closes when it loses it. So
  // the panel reopens as soon as the chooser answers -- with a file, to show
  // the transfer, or with a cancel, to put the person back where they were --
  // and closes on its own only after a file has arrived. A failure stays on
  // the row until the next attempt, so it can be read and retried.
  property string sendingTo: ""
  property string sendingName: ""
  property string sendStatus: ""
  property bool sendChosen: false    // the chooser answered with files
  property bool sendFailed: false
  property bool sendDone: false
  property bool sendCancelled: false
  property string sendingFile: ""    // "photo.jpg" or "3 files", from "Preparing …"

  // The CLI stops the sender's whole process group on TERM, so nothing goes
  // on knocking on the device's door after this.
  function cancelSend() {
    if (!sendProc.running) return
    sendCancelled = true
    sendStatus = "Cancelling…"
    sendProc.signal(15)
  }

  // A failure stays on the row until it has been read; this puts the row back.
  function dismissSend() {
    if (sendProc.running) return
    sendFailed = false
    sendingTo = ""
    sendStatus = ""
  }
  readonly property bool sendActive: sendProc.running && sendChosen

  function sendTo(mac) {
    if (sendProc.running) return
    var named = peers.filter(function(p) { return p.mac === mac })
    sendingTo = mac
    sendingName = named.length ? named[0].name : ""
    sendStatus = "Choose files…"
    sendChosen = false
    sendFailed = false
    sendDone = false
    sendingFile = ""
    sendClose.stop()
    sendProc.command = [root.cli, "send", "--pick", "--to", mac]
    sendProc.running = true
    root.close()   // out of the chooser's way; back when it answers
  }

  Process {
    id: sendProc
    stdout: SplitParser {
      onRead: function(line) {
        line = line.trim()
        if (line === "") return
        if (!root.sendChosen) { root.sendChosen = true; root.open() }
        var chosen = /^Preparing (.*)\.\.\.$/.exec(line)
        if (chosen) root.sendingFile = chosen[1]
        root.sendStatus = line
      }
    }
    // Line by line, like stdout: the sender says it is waiting while the
    // device's receiver wakes, which is progress worth seeing, and its last
    // line is the reason a failure failed. Keeping only the first line showed
    // the wait as if it were the outcome.
    stderr: SplitParser {
      onRead: function(line) {
        line = line.trim()
        if (line === "") return
        // The sender speaks of ports and paths ("waiting up to 30s for <mac>
        // to start listening on 8770", then "sending /full/path to <mac> at
        // [fe80::…]:8770"); from here both are simply the file on its way.
        var sending = /^sending (.*) to \S+ at /.exec(line)
        if (sending || /^waiting up to \d+s for .* to start listening/.test(line)) {
          var file = root.sendingFile || (sending ? sending[1].replace(/^.*\//, "") : "the file")
          line = "Sending " + file + " to "
              + (root.peerNames[root.sendingTo] || root.sendingName || root.sendingTo) + "..."
        }
        root.sendStatus = line
      }
    }
    onExited: function(code) {
      root.open()
      // A cancelled chooser is exit 1 with nothing said: no send, no message.
      // A send the person cancelled is not a failure either; the row just
      // goes back to being a row.
      if (root.sendCancelled
          || (code !== 0 && !root.sendChosen && root.sendStatus === "Choose files…")) {
        root.sendCancelled = false
        root.sendingTo = ""
        root.sendStatus = ""
        return
      }
      root.sendFailed = code !== 0
      root.sendDone = code === 0
      if (root.sendDone) sendClose.restart()
    }
  }

  // Long enough to read "Sent photo.jpg", then out of the way.
  Timer {
    id: sendClose
    interval: 1800
    onTriggered: {
      root.sendingTo = ""
      root.sendStatus = ""
      root.sendDone = false
      root.close()
    }
  }

  // Every change asks for a fresh status, and a request that arrives while a
  // poll is already running is queued, not dropped. Setting `running` on a
  // Process that is already running does nothing, so a poll that began before
  // the change finished after it and painted the old download folder back,
  // until the next timed poll up to ten seconds later. The in-flight answer
  // predates the change, so it is discarded rather than shown.
  property bool statusStale: false
  function refreshStatus() {
    if (statusProc.running) statusStale = true
    else statusProc.running = true
  }

  Process {
    id: statusProc
    // env reports a missing CLI as an exit code, including on a fresh Marketplace install.
    command: ["/usr/bin/env", root.cli, "status", "--json"]
    stderr: StdioCollector {}
    stdout: StdioCollector {
      waitForEnd: true
      onStreamFinished: if (!root.statusStale) root.applyStatus(text)
    }
    onExited: function(code) {
      if (root.statusStale) {
        root.statusStale = false
        statusProc.running = true
        return
      }
      if (code !== 0) root.installed = false
      root.checked = true
    }
  }

  // "Not available" is the entire first-run experience for anyone who installs
  // the plugin before the driver package, and it explains nothing. The CLI
  // already knows exactly which piece is absent, in a sentence written for
  // someone holding a laptop; ask it, and say that instead.
  //
  // Only when we cannot work: a healthy panel never spawns this.
  property string doctorText: ""
  property bool driverInstallable: false
  // UFW dropping every sender is the one blocker a working panel can't see:
  // the radio is up and advertising. doctor is asked again each time Omdrop
  // turns on, and its firewall item shown while receiving.
  property string firewallText: ""
  Process {
    id: doctorProc
    command: [root.cli, "doctor", "--json"]
    stdout: StdioCollector {
      waitForEnd: true
      onStreamFinished: {
        try {
          var d = JSON.parse(text)
          var missing = d.missing || []
          root.doctorText = missing.length ? missing[0].say : ""
          root.driverInstallable = missing.some(function(m) { return m.id === "driver" })
          var firewall = missing.filter(function(m) { return m.id === "firewall" })
          root.firewallText = firewall.length ? firewall[0].say : ""
        } catch (e) {
          root.doctorText = ""
          root.driverInstallable = false
          root.firewallText = ""
        }
      }
    }
  }

  // Fire and forget: the terminal it opens is the user interface from here on,
  // and re-asking doctor when it exits catches the case where they installed.
  Process {
    id: installDriverProc
    command: [root.cli, "install-driver"]
    onExited: {
      root.doctorText = ""
      // The terminal has closed; a rule added there clears the item.
      if (root.firewallText !== "" && !doctorProc.running) doctorProc.running = true
      root.refreshStatus()
    }
  }

  Process {
    id: receiveModeProc
    stderr: StdioCollector { id: receiveModeError }
    onExited: function(code) {
      if (code !== 0) root.lastError = receiveModeError.text.trim() || "Could not save receive mode"
      root.refreshStatus()
    }
  }
  // Flips at once, like the audience; the poll after the CLI exits confirms it.
  function setReceiveMode(mode) {
    if (mode === receiveMode || receiveModeProc.running) return
    receiveMode = mode
    receiveModeProc.command = [root.cli, "receive-mode", mode]
    receiveModeProc.running = true
  }

  Process {
    id: openLinksProc
    stderr: StdioCollector { id: openLinksError }
    onExited: function(code) {
      if (code !== 0) root.lastError = openLinksError.text.trim() || "Could not save Open links"
      root.refreshStatus()
    }
  }
  function setOpenLinks(mode) {
    if (mode === openLinks || openLinksProc.running) return
    openLinks = mode
    openLinksProc.command = [root.cli, "open-links", mode]
    openLinksProc.running = true
  }

  function applyStatus(text) {
    try {
      var s = JSON.parse(text)
      // Pre-1.0 packages put the legacy dispatcher at the same path.
      if (!s.version) { installed = false; return }
      if (!receiveModeProc.running) receiveMode = s.receive_mode || ""
      if (!openLinksProc.running) openLinks = s.open_links || ""
      installed = true
      var wasReceiving = receiving
      receiving = !!s.receiving
      visibility = (s.visible === null || s.visible === undefined) ? -1 : (s.visible ? 1 : 0)
      remaining = (s.remaining === null || s.remaining === undefined) ? -1 : s.remaining
      deviceName = s.name || ""
      downloadDir = s.dir || ""
      blockedReason = s.reason || ""
      // A choice made while turning on waits for the first status after the start: a start cancelled by `omdrop off` also exits 0.
      var windowPending = windowAfterStart && !busy
      if (windowPending) windowAfterStart = false
      if (windowPending && receiving) applyWindow()
      else syncWindowToRunning(s.mode || "off")
      if (!soundProc.running) soundOn = s.sound !== false
      if (!audienceProc.running) audience = s.visibility === "contacts" ? "contacts" : "everyone"
      senders = s.senders || 0
      if (!nameField.activeFocus) nameField.text = shownName
      // Asked once per transition into unusable, not on every poll.
      if (!usable && doctorText === "" && !doctorProc.running) doctorProc.running = true
      if (usable && receiving && !wasReceiving && !doctorProc.running) doctorProc.running = true
      if (usable) { doctorText = ""; driverInstallable = false }
    } catch (e) {
      installed = false
    }
  }

  // Once a second while the panel is open so the countdown ticks; every ten
  // seconds otherwise, which is enough for the bar icon to notice a window
  // that closed on its own.
  // The countdown ticks locally. Asking the CLI once a second would spawn a
  // dozen processes a second for a number we can count ourselves.
  Timer {
    interval: 1000
    repeat: true
    running: root.countingDown
    onTriggered: {
      root.remaining--
      // Reaching zero is the moment the window ends, so stop showing it as
      // running: the timer unit is firing `omdrop off` right now, and waiting
      // for the next poll to notice leaves the switch sitting in the wrong
      // position -- which is exactly what it did.
      if (root.remaining <= 0) {
        root.remaining = -1
        root.receiving = false
        root.visibility = 0
        root.refreshStatus()
      }
    }
  }

  // The resync. Slower than the tick, and what notices a window that ended
  // somewhere else -- an expiry we did not predict, or an `omdrop` command run
  // in a terminal that did not reach the refresh call below. Every 3 s only
  // while the open panel waits for the radio to come up, so it shows us
  // visible soon after; otherwise every 10 s, since each poll is a few dozen
  // processes and the panel's own commands ask for a fresh status when they
  // finish.
  Timer {
    interval: root.opened && root.receiving && root.visibility !== 1 ? 3000 : 10000
    repeat: true
    running: true
    triggeredOnStart: true
    // A timed poll changes nothing, so one already in flight answers it.
    onTriggered: if (!statusProc.running) statusProc.running = true
  }

  // Opening the panel should show the truth immediately, not up to ten
  // seconds of whatever was true when it was last closed.
  //
  // Send to peers opens only when asked, so it collapses whenever the panel
  // closes -- except when the panel has only stepped aside for a chooser,
  // which it does mid-send and comes back from with the send's row showing.
  onOpenedChanged: {
    if (opened && !busy) root.refreshStatus()
    if (!opened && !sendProc.running && !pickingDir) radarOpen = false
    if (opened) {
      shownSince = seenUntil
      refreshReceived()
    }
    if (!opened && !pickingDir) {
      receivedOpen = false
      shownSince = -1
      windowOpen = false
      settingsOpen = false
      openLinksOpen = false
      cursorTarget = ""
      removingSender = ""
    }
  }

  // `refresh` is how `omdrop on`, `off` and the settings commands, run from a
  // terminal, show at once rather than at the next poll. One request already in
  // flight is followed by another.
  IpcHandler {
    target: root.ipcTarget
    function toggle(): string { root.toggleOmdrop(); return "ok" }
    function status(): string { return root.stateText }
    function refresh(): string { root.refreshStatus(); EveryBar.refreshReceived(); return "ok" }
  }

  BarIconButton {
    id: button
    anchors.fill: parent
    bar: root.bar
    iconComponent: Component {
      Item {
        OmdropIcon {
          anchors.centerIn: parent
          iconSize: Style.space(12)
          color: root.barIconColor
          crossed: !root.usable
          drifting: root.busy || root.settling
        }
      }
    }
    onPressed: function(buttonCode) {
      if (buttonCode === Qt.RightButton) root.toggleOmdrop()
      else root.toggle()
    }
  }

  Rectangle {
    visible: root.unseen
    width: Math.max(4, Style.space(5))
    height: width
    radius: width / 2
    color: Commons.Color.accent
    anchors.centerIn: button
    anchors.horizontalCenterOffset: Style.bar.iconSize * 0.62
    anchors.verticalCenterOffset: -Style.bar.iconSize * 0.52
  }

  KeyboardPanel {
    id: panel
    anchorItem: button
    owner: root
    bar: root.bar
    open: root.opened
    focusTarget: keyCatcher
    contentWidth: panel.fittedContentWidth(Style.space(300))
    contentHeight: panel.fittedContentHeight(column.implicitHeight)

    PanelKeyCatcher {
      id: keyCatcher
      anchors.fill: parent
      // The catcher sees keys before its descendants, so while a text field
      // is being typed into it must stand aside: otherwise Enter and Space
      // toggle Omdrop, d and n act, and h/j/k/l/x never reach the field.
      blocked: nameField.activeFocus || senderField.activeFocus || removeConfirm.opened
      Keys.onPressed: function(event) {
        if (removeConfirm.handleKey(event)) event.accepted = true
      }
      onCloseRequested: root.controller.hide()
      onActivateRequested: root.activateCursor()
      onDeleteRequested: root.deleteCursor()
      onMoveRequested: function(dx, dy) {
        if (dy !== 0) root.moveCursor(dy)
        else if (root.cursorTarget === "slider") root.stepWindow(dx)
        else if (root.cursorTarget.indexOf("received:") === 0) root.revealedArrival = dx > 0 ? root.cursorTarget : ""
      }
      onTextKey: function(t) {
        if (t === "d" || t === "D") root.toggleOmdrop()
        else if (t === "n" || t === "N") root.openRadar()
      }

      ConfirmDialog {
        id: removeConfirm
        anchors.fill: parent
        z: 10
        opened: root.removingSender !== ""
        message: "Remove " + root.removingSender + "?"
        confirmText: "Remove"
        foreground: root.foreground
        fontFamily: root.fontFamily
        onCanceled: root.removingSender = ""
        onConfirmed: root.confirmRemoveSender()
      }

      Column {
        id: column
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: parent.top
        spacing: Style.space(12)

        Column {
          width: parent.width
          spacing: Style.space(8)

          PanelHero {
            id: hero
            x: root.rowInset
            width: parent.width - 2 * x + Style.space(6)
            title: root.shownName || "Omdrop"
            meta: root.heroStatus
            foreground: root.foreground
            fontFamily: root.fontFamily
            iconComponent: Component {
              RadarMark {
                turning: root.busy || root.settling
                color: root.heroNote !== "" ? root.urgent : root.busy || root.receiving ? root.foreground : root.dim
              }
            }
            trailingControl: Component {
              ToggleSwitch {
                visible: root.usable
                checked: root.receiving
                busy: root.busy
                hasCursor: root.cursorTarget === "header"
                foreground: root.foreground
                onToggled: root.toggleOmdrop()
                onHovered: function(isHovered) { root.hoverCursor("header", isHovered) }
              }
            }
          }

          Text {
            x: root.textColumn
            width: parent.width - x
            visible: text !== ""
            text: root.heroNote
            color: root.detailUrgent ? root.urgent : Qt.darker(root.foreground, 1.22)
            font.family: root.fontFamily
            font.pixelSize: Style.font.bodySmall
            wrapMode: Text.WordWrap
          }

          Button {
            x: root.textColumn
            visible: root.checked && !root.installed && root.canInstall
            text: "Install Omdrop"
            bordered: true
            foreground: root.foreground
            onClicked: installProc.running = true
          }

          Button {
            readonly property bool firewall: !root.driverInstallable && root.usable
                                             && root.receiving && root.firewallText !== ""
            x: root.textColumn
            visible: root.installed && (root.driverInstallable || firewall)
            text: firewall ? "Add the firewall rule" : "Install the Wi-Fi driver"
            bordered: true
            foreground: root.foreground
            onClicked: installDriverProc.running = true
          }
        }

        PanelSeparator { visible: root.usable; foreground: root.foreground }

        Column {
          visible: root.usable
          width: parent.width
          spacing: Style.space(2)

          DisclosureRow {
            key: "send"
            glyph: "\uDB81\uDC8A"
            label: "Send a file"
            value: !root.radarOpen && root.namedPeers.length > 0
                   ? root.namedPeers.length + (root.namedPeers.length === 1 ? " device" : " devices") : ""
            open: root.radarOpen
            onClicked: root.openRadar()
          }

          Item {
            id: radarDrawer
            visible: root.usable && height > 0
            width: parent.width
            height: root.radarOpen ? radarColumn.implicitHeight : 0
            clip: true
            Behavior on height { NumberAnimation { duration: Style.duration(260); easing.type: Easing.OutCubic } }

            Column {
              id: radarColumn
              width: parent.width
              spacing: Style.space(10)

              // What the radar is doing, until there is nothing left to say:
              // searching until a device is heard, resolving until the first
              // name lookup has answered, then gone.
              //
              // The words stay still and only the dots move: the sentence is
              // centred as if it always carried three dots, and the dots grow to
              // its right in their own Text. Centring the whole string instead
              // shifted every word left and right as the dots changed.
              Item {
                width: parent.width
                visible: root.radarWorking
                implicitHeight: statusWords.implicitHeight

                TextMetrics {
                  id: threeDots
                  font: statusWords.font
                  text: "..."
                }

                Text {
                  id: statusWords
                  x: Math.max(0, Math.round((parent.width - implicitWidth - threeDots.advanceWidth) / 2))
                  textFormat: Text.PlainText
                  text: root.radarStatus
                  color: root.dim
                  font.family: root.fontFamily
                  font.pixelSize: Style.font.bodySmall
                }

                Text {
                  anchors.left: statusWords.right
                  anchors.baseline: statusWords.baseline
                  textFormat: Text.PlainText
                  text: root.radarDots
                  color: root.dim
                  font: statusWords.font
                }
              }

              // The devices that can be sent to, first under the heading, where a
              // new one is seen the moment it arrives.
              Repeater {
                model: peerRows
                delegate: PeerRow {
                  required property string mac
                  required property string name
                  width: radarColumn.width
                  peer: ({ mac: mac, name: name })
                }
              }

              PanelSeparator {
                visible: root.namedPeers.length > 0
                width: parent.width
                foreground: root.foreground
              }

              Radar {
                anchors.horizontalCenter: parent.horizontalCenter
                width: Math.min(parent.width, Style.space(220))
                peers: root.peers
                scanning: root.scanning
                muted: !root.soundOn
                foreground: root.foreground
                fontFamily: root.fontFamily
                soundDir: Qt.resolvedUrl("share/sounds").toString().replace("file://", "")
                onMuteToggled: root.toggleSound()
                onPeerClicked: function(mac) { root.sendTo(mac) }
              }
            }
          }

          DisclosureRow {
            key: "received"
            visible: root.received.length > 0
            glyph: "\uDB80\uDDDA"
            label: "Received"
            value: root.newCount > 0 ? root.newCount + " new" : ""
            valueColor: Commons.Color.accent
            open: root.receivedOpen
            onClicked: root.receivedOpen = !root.receivedOpen
          }

          Drawer {
            open: root.receivedOpen && root.received.length > 0
            bottomPadding: Style.space(4)

            Repeater {
              model: root.received
              delegate: CursorSurface {
                id: arrivalRow
                required property var modelData
                readonly property string key: "received:" + modelData.path
                hasCursor: root.cursorTarget === key
                foreground: root.foreground
                width: parent.width
                implicitHeight: Style.space(34)

                Item {
                  id: arrivalThumbBox
                  x: root.rowInset - Style.space(1.6) + root.subIndent
                  width: Style.font.display
                  height: width
                  anchors.verticalCenter: parent.verticalCenter

                  Image {
                    id: arrivalThumb
                    anchors.centerIn: parent
                    width: Style.space(22)
                    height: width
                    source: root.receivedOpen ? root.thumbnailOf(arrivalRow.modelData) : ""
                    sourceSize.width: width * 2
                    sourceSize.height: height * 2
                    fillMode: Image.PreserveAspectCrop
                    asynchronous: true
                    cache: false
                    visible: status === Image.Ready
                  }

                  Text {
                    anchors.centerIn: parent
                    visible: arrivalThumb.status !== Image.Ready
                    text: "\uDB80\uDE14"
                    color: root.dim
                    font.family: root.fontFamily
                    font.pixelSize: Style.font.icon
                  }
                }

                Text {
                  anchors.left: parent.left
                  anchors.leftMargin: root.textColumn + root.subIndent
                  anchors.right: arrivalTime.left
                  anchors.rightMargin: Style.space(8)
                  anchors.verticalCenter: parent.verticalCenter
                  text: arrivalRow.modelData.path.split("/").pop()
                  textFormat: Text.PlainText
                  elide: Text.ElideMiddle
                  color: root.foreground
                  font.family: root.fontFamily
                  font.pixelSize: Style.font.body
                }

                Text {
                  id: arrivalTime
                  anchors.right: parent.right
                  anchors.rightMargin: root.rowInset
                  anchors.verticalCenter: parent.verticalCenter
                  text: root.arrivalWhen(root.arrivalStart(arrivalRow.modelData))
                  color: root.note
                  font.family: root.fontFamily
                  font.pixelSize: Style.font.body

                  PanelToolTip {
                    readonly property bool revealed: arrivalRow.hasCursor && root.revealedArrival === arrivalRow.key
                    visible: revealed || (arrivalMouse.containsMouse && arrivalMouse.mouseX >= arrivalTime.x)
                    delay: revealed ? 0 : 400
                    text: root.arrivalStamp(arrivalRow.modelData)
                    fontFamily: root.fontFamily
                  }
                }

                MouseArea {
                  id: arrivalMouse
                  anchors.fill: parent
                  hoverEnabled: true
                  cursorShape: Qt.PointingHandCursor
                  onContainsMouseChanged: root.hoverCursor(arrivalRow.key, containsMouse)
                  onClicked: root.openReceived(arrivalRow.modelData.path)
                }
              }
            }
          }

          DisclosureRow {
            key: "window"
            glyph: "\uDB82\uDD54"
            label: "Visible for"
            value: root.windowOpen && !root.windowPicking ? root.windowStops[root.windowIndex].label : root.windowValueText
            valueColor: root.countingDown && !root.windowOpen && root.remaining <= 60 ? root.urgent : root.note
            open: root.windowOpen
            onClicked: root.windowOpen = !root.windowOpen
          }

          Drawer {
            open: root.windowOpen
            topPadding: Style.space(2)
            bottomPadding: Style.space(2)

            CursorSurface {
              hasCursor: root.cursorTarget === "slider"
              foreground: root.foreground
              width: parent.width
              implicitHeight: windowSlider.implicitHeight + Style.space(2)

              HoverHandler { onHoveredChanged: root.hoverCursor("slider", hovered) }

              PanelSlider {
                id: windowSlider
                anchors.left: parent.left
                anchors.leftMargin: root.textColumn - knobSize / 2
                anchors.right: parent.right
                anchors.rightMargin: root.rowInset - knobSize / 2
                bar: root.bar
                minimum: 0
                maximum: root.windowStops.length - 1
                step: 1
                integer: true
                tickCount: root.windowStops.length
                value: root.windowIndex
                onMoved: function(v) {
                  windowStepSettle.stop()
                  root.windowPicking = true
                  root.windowIndex = Math.round(v)
                }
                onReleased: function(v) {
                  root.windowIndex = Math.round(v)
                  root.windowPicking = false
                  root.rescheduleWindow()
                }
              }
            }
          }

          DisclosureRow {
            key: "audience"
            glyph: "\uDB80\uDC0E"
            label: "Receive from"
            value: root.sendersOpen ? "" : root.audience === "contacts" ? "Contacts only" : "Everyone"
            open: root.sendersOpen
            onClicked: root.toggleSenders()
          }

          Drawer {
            open: root.sendersOpen
            spacing: Style.space(2)
            bottomPadding: Style.space(8)

            ChoiceRow {
              key: "everyone"
              label: "Everyone"
              chosen: root.audience === "everyone"
              onPicked: root.setAudience("everyone")
            }

            ChoiceRow {
              key: "contacts"
              label: "Contacts only"
              chosen: root.audience === "contacts"
              onPicked: root.setAudience("contacts")
            }

            Repeater {
              model: root.audience === "contacts" ? root.senderList : []
              delegate: CursorSurface {
                id: senderRow
                required property string modelData
                hasCursor: root.cursorTarget === "sender:" + modelData
                foreground: root.foreground
                width: parent.width
                implicitHeight: Style.space(28)

                Text {
                  anchors.left: parent.left
                  anchors.leftMargin: root.textColumn
                  anchors.right: removeGlyph.left
                  anchors.rightMargin: Style.space(8)
                  anchors.verticalCenter: parent.verticalCenter
                  text: senderRow.modelData
                  textFormat: Text.PlainText
                  elide: Text.ElideRight
                  color: root.note
                  font.family: root.fontFamily
                  font.pixelSize: Style.font.body
                }
                Text {
                  id: removeGlyph
                  anchors.right: parent.right
                  anchors.rightMargin: root.rowInset + Style.space(3.6)
                  anchors.verticalCenter: parent.verticalCenter
                  text: "\uDB80\uDD56"
                  color: senderRow.hasCursor ? root.foreground : root.dim
                  font.family: root.fontFamily
                  font.pixelSize: Style.font.icon
                }
                MouseArea {
                  id: senderMouse
                  anchors.fill: removeGlyph
                  anchors.margins: -Style.space(6)
                  hoverEnabled: true
                  cursorShape: Qt.PointingHandCursor
                  onContainsMouseChanged: root.hoverCursor("sender:" + senderRow.modelData, containsMouse)
                  onClicked: root.removeSender(senderRow.modelData)
                }
                PanelToolTip {
                  visible: senderMouse.containsMouse
                  text: "Remove " + senderRow.modelData
                  fontFamily: root.fontFamily
                }
              }
            }

            Item {
              visible: root.audience === "contacts"
              width: parent.width
              implicitHeight: senderField.implicitHeight + Style.space(6)

              TextField {
                id: senderField
                onVisibleChanged: if (!visible && activeFocus) keyCatcher.forceActiveFocus()
                hasCursor: root.cursorTarget === "senderField"
                onHoveredChanged: root.hoverCursor("senderField", hovered)
                onActiveFocusChanged: if (activeFocus && root.cursorTargets.indexOf("senderField") >= 0) root.cursorTarget = "senderField"
                anchors.left: parent.left
                anchors.leftMargin: root.textColumn
                anchors.right: parent.right
                anchors.rightMargin: root.rowInset
                anchors.bottom: parent.bottom
                foreground: root.foreground
                placeholderText: "Apple ID email or phone number"
                onTextEdited: root.senderError = ""
                onAccepted: root.addSender(text)
                Keys.onEscapePressed: keyCatcher.forceActiveFocus()
              }
            }

            Text {
              x: root.textColumn
              width: parent.width - x - root.rowInset
              visible: root.audience === "contacts" && root.senderError !== ""
              text: root.senderError
              color: root.urgent
              font.family: root.fontFamily
              font.pixelSize: Style.font.caption
              wrapMode: Text.WordWrap
              topPadding: Style.space(4)
            }

            Text {
              x: root.textColumn
              width: parent.width - x - root.rowInset
              visible: root.audience === "contacts" && root.senderList.length === 0 && root.senderError === ""
              text: "Only these people can send to you. Use the email or phone number of their Apple ID."
              color: Qt.darker(root.foreground, 1.5)
              font.family: root.fontFamily
              font.pixelSize: Style.font.caption
              wrapMode: Text.WordWrap
              topPadding: Style.space(4)
            }
          }

          DisclosureRow {
            key: "settings"
            glyph: "\uDB81\uDC93"
            label: "Settings"
            open: root.settingsOpen
            onClicked: root.settingsOpen = !root.settingsOpen
          }

          Drawer {
            open: root.settingsOpen
            spacing: Style.space(8)
            topPadding: Style.space(4)
            bottomPadding: Style.space(4)

            Item {
              width: parent.width
              implicitHeight: nameField.implicitHeight

              Text {
                x: root.textColumn
                anchors.verticalCenter: parent.verticalCenter
                text: "Name"
                color: root.note
                font.family: root.fontFamily
                font.pixelSize: Style.font.body
              }

              TextField {
                id: nameField
                onVisibleChanged: if (!visible && activeFocus) keyCatcher.forceActiveFocus()
                hasCursor: root.cursorTarget === "name"
                onHoveredChanged: root.hoverCursor("name", hovered)
                anchors.left: parent.left
                anchors.leftMargin: root.settingInset
                anchors.right: parent.right
                anchors.rightMargin: root.rowInset
                foreground: root.foreground
                text: root.shownName
                // Don't fight the user's typing: the polled name is only taken
                // back while this field is not being edited. Leaving the field
                // keeps what was typed, the same as Enter.
                onActiveFocusChanged: if (activeFocus) {
                  if (root.cursorTargets.indexOf("name") >= 0) root.cursorTarget = "name"
                } else {
                  root.setDeviceName(text)
                  text = root.shownName
                }
                onAccepted: root.setDeviceName(text)
                // Escape abandons the edit and hands the keys back to the panel.
                Keys.onEscapePressed: {
                  text = root.shownName
                  keyCatcher.forceActiveFocus()
                }
              }
            }

            Item {
              width: parent.width
              implicitHeight: folderButton.implicitHeight

              Text {
                x: root.textColumn
                anchors.verticalCenter: parent.verticalCenter
                text: "Save to"
                color: root.note
                font.family: root.fontFamily
                font.pixelSize: Style.font.body
              }

              // The folder, shown as a button that opens it in the chooser.
              Button {
                id: folderButton
                hasCursor: root.cursorTarget === "folder"
                onHovered: function(isHovered) { root.hoverCursor("folder", isHovered) }
                anchors.left: parent.left
                anchors.leftMargin: root.settingInset
                anchors.right: parent.right
                anchors.rightMargin: root.rowInset
                leftAlign: true
                bordered: true
                foreground: root.foreground
                fontFamily: root.fontFamily
                fontSize: Style.font.body
                iconText: "\uf07c"
                text: root.pickingDir ? "Choosing in Files…" : root.tildify(root.downloadDir)
                tooltipText: "Choose another folder"
                onClicked: root.pickDownloadDir()
              }
            }

            Item {
              visible: root.receiveMode !== ""
              width: parent.width
              implicitHeight: Math.max(folderButton.implicitHeight, askSwitch.implicitHeight)

              Text {
                x: root.textColumn
                anchors.verticalCenter: parent.verticalCenter
                text: "Ask to receive"
                color: root.note
                font.family: root.fontFamily
                font.pixelSize: Style.font.body
              }

              ToggleSwitch {
                id: askSwitch
                anchors.right: parent.right
                anchors.rightMargin: root.rowInset
                anchors.verticalCenter: parent.verticalCenter
                checked: root.receiveMode === "ask"
                busy: receiveModeProc.running
                hasCursor: root.cursorTarget === "askFirst"
                foreground: root.foreground
                onToggled: root.setReceiveMode(checked ? "auto" : "ask")
                onHovered: function(isHovered) { root.hoverCursor("askFirst", isHovered) }

                PanelToolTip {
                  visible: askSwitch.containsMouse
                  text: "Show Accept and Decline before anything is saved"
                  fontFamily: root.fontFamily
                }
              }
            }

            DisclosureRow {
              visible: root.openLinks !== ""
              key: "openLinks"
              label: "Open links"
              labelColor: root.note
              value: (root.openLinksChoices.find(function(c) { return c.arg === root.openLinks }) || { label: "" }).label
              open: root.openLinksOpen
              onClicked: root.openLinksOpen = !root.openLinksOpen
            }

            Drawer {
              open: root.openLinksOpen && root.openLinks !== ""
              spacing: Style.space(2)
              bottomPadding: Style.space(4)

              Repeater {
                model: root.openLinksChoices
                delegate: ChoiceRow {
                  required property var modelData
                  key: "openLinks:" + modelData.arg
                  label: modelData.label
                  indent: root.subIndent
                  chosen: root.openLinks === modelData.arg
                  onPicked: root.setOpenLinks(modelData.arg)
                }
              }

              Text {
                visible: root.openLinks === "always"
                x: root.textColumn + root.subIndent
                width: parent.width - x - root.rowInset
                wrapMode: Text.WordWrap
                text: "While you're visible to Everyone, anyone nearby can open a web page here."
                color: root.note
                font.family: root.fontFamily
                font.pixelSize: Style.font.caption
              }
            }
          }
        }
      }
    }
  }

  // A device that can be sent to: its name, its address, and the progress of
  // a send while one is going to it. Clicking it opens the chooser.
  component PeerRow: CursorSurface {
    id: row
    required property var peer
    readonly property bool target: root.sendingTo === peer.mac

    hasCursor: root.cursorTarget === "peer:" + peer.mac
    foreground: root.foreground
    implicitHeight: rowText.implicitHeight + Style.spacing.rowPaddingX

    // A flash that fades, the first time this device's name appears, so a
    // new arrival is noticed without looking for it.
    Rectangle {
      id: flash
      anchors.fill: parent
      radius: Style.space(4)
      color: root.foreground
      opacity: 0

      SequentialAnimation {
        id: flashAnim
        NumberAnimation { target: flash; property: "opacity"; to: 0.45; duration: Style.duration(120); easing.type: Easing.OutQuad }
        NumberAnimation { target: flash; property: "opacity"; to: 0; duration: Style.duration(1400); easing.type: Easing.InQuad }
      }
    }
    Component.onCompleted: if (root.claimFlash(peer.mac)) flashAnim.start()

    Column {
      id: rowText
      z: 1   // above the row's MouseArea, so the cancel button gets its clicks
      anchors.left: parent.left
      anchors.right: parent.right
      anchors.leftMargin: root.textColumn
      anchors.rightMargin: root.rowInset
      anchors.verticalCenter: parent.verticalCenter
      spacing: Style.space(2)

      Item {
        width: parent.width
        implicitHeight: nameText.implicitHeight

        Text {
          id: nameText
          anchors.left: parent.left
          anchors.right: macText.left
          anchors.rightMargin: Style.space(8)
          textFormat: Text.PlainText
          // A device with no name yet is called by its address.
          text: row.peer.name || row.peer.mac
          color: root.foreground
          font.family: root.fontFamily
          font.pixelSize: Style.font.body
          font.bold: row.target
          elide: Text.ElideRight
        }

        Text {
          id: macText
          anchors.right: parent.right
          anchors.verticalCenter: parent.verticalCenter
          visible: row.peer.name !== ""
          text: row.peer.mac
          color: root.dim
          font.family: root.fontFamily
          font.pixelSize: Style.font.caption
        }
      }

      // The status, with a way out: while a send is under way, an × to its
      // right cancels it -- the wait for a sleeping device can run 30 s.
      Item {
        width: parent.width
        visible: row.target && root.sendStatus !== ""
        implicitHeight: Math.max(statusText.implicitHeight, cancelButton.visible ? cancelButton.height : 0)

        Text {
          id: statusText
          anchors.left: parent.left
          anchors.right: cancelButton.visible ? cancelButton.left : parent.right
          anchors.rightMargin: cancelButton.visible ? Style.space(6) : 0
          textFormat: Text.PlainText
          text: root.sendStatus
          color: root.sendFailed ? root.urgent : Qt.darker(root.foreground, 1.3)
          font.family: root.fontFamily
          font.pixelSize: Style.font.caption
          wrapMode: Text.WordWrap
        }

        Rectangle {
          id: cancelButton
          // Cancels a send under way; dismisses a failure once it is read.
          visible: root.sendActive || (root.sendFailed && !sendProc.running)
          anchors.right: parent.right
          anchors.top: parent.top
          width: Style.space(20); height: width
          radius: width / 2
          color: cancelMouse.containsMouse ? Style.hoverFillFor(root.foreground, Commons.Color.accent) : "transparent"

          Text {
            anchors.centerIn: parent
            text: "×"
            color: cancelMouse.containsMouse ? root.foreground : root.dim
            font.family: root.fontFamily
            font.pixelSize: Style.font.body
          }

          MouseArea {
            id: cancelMouse
            anchors.fill: parent
            hoverEnabled: true
            cursorShape: Qt.PointingHandCursor
            onClicked: root.sendFailed ? root.dismissSend() : root.cancelSend()
          }

          PanelToolTip {
            visible: cancelMouse.containsMouse
            text: root.sendFailed ? "Dismiss" : "Cancel the send"
            fontFamily: root.fontFamily
          }
        }
      }

      // Progress, honestly: the sender reports stages (asked, accepted, sent)
      // and no byte counts, so while a transfer runs the bar says "working"
      // with a sliding segment rather than inventing a percentage. It fills
      // when the file has arrived.
      Rectangle {
        id: track
        visible: row.target && (root.sendActive || root.sendDone)
        width: parent.width
        height: Style.space(3)
        radius: height / 2
        color: Qt.rgba(root.foreground.r, root.foreground.g, root.foreground.b, 0.15)
        clip: true

        Rectangle {
          id: segment
          visible: root.sendActive
          height: parent.height
          radius: parent.radius
          color: root.foreground
          width: track.width * 0.3

          NumberAnimation on x {
            running: segment.visible && track.visible && !Style.reduceMotion
            loops: Animation.Infinite
            from: -segment.width; to: track.width
            duration: 1100; easing.type: Easing.InOutQuad
          }
        }

        Rectangle {
          visible: root.sendDone
          anchors.fill: parent
          radius: parent.radius
          color: root.foreground
        }
      }
    }

    MouseArea {
      id: rowMouse
      anchors.fill: parent
      hoverEnabled: true
      cursorShape: sendProc.running ? Qt.BusyCursor : Qt.PointingHandCursor
      onContainsMouseChanged: root.hoverCursor("peer:" + row.peer.mac, containsMouse)
      onClicked: root.sendTo(row.peer.mac)
    }

    PanelToolTip {
      visible: rowMouse.containsMouse && !sendProc.running
      text: "Send a file to " + (row.peer.name || row.peer.mac)
      fontFamily: root.fontFamily
    }
  }
}
