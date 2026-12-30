// The window. It shows app/index.html and passes requests to the bundled Python engine, one process per request.
import AppKit
import ServiceManagement
import WebKit

let name = Bundle.main.object(forInfoDictionaryKey: "CFBundleName") as? String ?? "Security sweep"
let commands: Set<String> = ["status", "sweep", "network", "malware", "act", "undo", "watch", "report", "packages", "guard_off", "check", "protect", "allow", "page", "restart"]
let stoppable: Set<String> = ["status", "sweep", "network", "malware", "packages", "check", "glance"]

final class App: NSObject, NSApplicationDelegate, WKScriptMessageHandler, WKNavigationDelegate, NSPopoverDelegate {
    var window: NSWindow!
    var web: WKWebView!
    var jobs: [Int: (cmd: String, process: Process)] = [:]
    var stopped: Set<Int> = []
    var quitting = false
    var item: NSStatusItem!
    let popover = NSPopover()
    var panel: WKWebView!
    let stats = Stats()
    var ticker: Timer?
    var lastGlance = "null"
    var nextGlance = -1
    var loaded = false, wanted: String?

    func applicationDidFinishLaunching(_ note: Notification) {
        makeMenu()
        guard hasPython() else { return }
        web = page("app/index.html", "engine")
        window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 1080, height: 740),
                          styleMask: [.titled, .closable, .miniaturizable, .resizable, .fullSizeContentView], backing: .buffered, defer: false)
        window.title = name
        window.titlebarAppearsTransparent = true
        window.titleVisibility = .hidden
        window.backgroundColor = NSColor(red: 0.03, green: 0.19, blue: 0.17, alpha: 1)
        window.minSize = NSSize(width: 940, height: 600)
        window.contentView = web
        window.center()
        window.isReleasedWhenClosed = false
        NotificationCenter.default.addObserver(self, selector: #selector(windowClosed), name: NSWindow.willCloseNotification, object: window)
        makeStatusItem()
        // Opened by macOS at login: stay in the menu bar.
        let event = NSAppleEventManager.shared().currentAppleEvent
        if event?.paramDescriptor(forKeyword: keyAEPropData)?.enumCodeValue == keyAELaunchedAsLogInItem { NSApp.setActivationPolicy(.accessory) } else { showWindow() }
    }

    func page(_ file: String, _ handler: String) -> WKWebView {
        let config = WKWebViewConfiguration()
        config.websiteDataStore = .nonPersistent()
        config.userContentController.add(self, name: handler)
        let view = WKWebView(frame: .zero, configuration: config), url = Bundle.main.resourceURL!.appendingPathComponent(file)
        view.navigationDelegate = self
        view.loadFileURL(url, allowingReadAccessTo: url.deletingLastPathComponent())
        return view
    }

    func showWindow() {
        NSApp.setActivationPolicy(.regular)
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    // Closing the window keeps the menu bar icon; Quit really quits.
    @objc func windowClosed() { NSApp.setActivationPolicy(.accessory) }

    func applicationShouldHandleReopen(_ app: NSApplication, hasVisibleWindows: Bool) -> Bool {
        if window != nil { showWindow() }
        return true
    }

    // cloakwatch://shield opens the window at that page. A link can only show a page, never press a button.
    func application(_ app: NSApplication, open urls: [URL]) {
        let pages = ["shield": "protect", "overview": "overview", "agents": "agents"]
        guard let page = urls.first?.host.flatMap({ pages[$0] }) else { return }
        wanted = page
        if window != nil { showWindow() }
        showWanted()
    }

    func showWanted() {
        guard loaded, let page = wanted else { return }
        wanted = nil
        web.evaluateJavaScript("if (!busy) go('\(page)')", completionHandler: nil)
    }

    // Menu bar
    func makeStatusItem() {
        item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        item.button?.target = self
        item.button?.action = #selector(togglePanel)
        item.button?.imagePosition = .imageLeading
        showStatus(0)
        panel = page("app/panel.html", "panel")
        let holder = NSViewController()
        holder.view = panel
        popover.contentViewController = holder
        popover.contentSize = NSSize(width: 360, height: 496)
        popover.behavior = .transient
        popover.appearance = NSAppearance(named: .darkAqua)
        popover.delegate = self
        glance()
        Timer.scheduledTimer(withTimeInterval: 1800, repeats: true) { [weak self] _ in self?.glance() }
    }

    func showStatus(_ fix: Int) {
        let image = NSImage(systemSymbolName: fix > 0 ? "exclamationmark.shield" : "checkmark.shield", accessibilityDescription: name)
        image?.isTemplate = true
        item.button?.image = image
        item.button?.title = fix > 0 ? " \(fix)" : ""
        item.button?.toolTip = name
    }

    func glance() {
        guard !quitting else { return }
        nextGlance -= 1  // panel requests use negative numbers, the window counts up
        start(nextGlance, "glance", [:])
    }

    @objc func togglePanel() {
        if popover.isShown { popover.performClose(nil); return }
        guard let button = item.button else { return }
        popover.show(relativeTo: button.bounds, of: button, preferredEdge: .minY)
        popover.contentViewController?.view.window?.makeKey()
        glance()
        stats.reset()
        tick()
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.6) { [weak self] in self?.tick() }
        ticker = Timer.scheduledTimer(withTimeInterval: 2, repeats: true) { [weak self] _ in self?.tick() }
    }

    func popoverDidClose(_ note: Notification) { ticker?.invalidate(); ticker = nil }

    func tick() {
        guard popover.isShown, let data = try? JSONSerialization.data(withJSONObject: stats.read()) else { return }
        panel.evaluateJavaScript("stats(\(String(decoding: data, as: UTF8.self)))", completionHandler: nil)
    }

    func panelAsked(_ body: [String: Any]) {
        let view = body["view"] as? String ?? ""
        switch body["do"] as? String {
        case "open", "scan":
            popover.performClose(nil)
            showWindow()
            if body["do"] as? String == "scan" { web.evaluateJavaScript("if (!busy) sweep('full')", completionHandler: nil) }
            else if ["overview", "agents"].contains(view) { web.evaluateJavaScript("if (!busy) go('\(view)')", completionHandler: nil) }
        case "settings":
            let menu = NSMenu()
            if #available(macOS 13.0, *) {
                let login = menu.addItem(withTitle: "Open at login", action: #selector(toggleLogin), keyEquivalent: "")
                login.target = self
                login.state = SMAppService.mainApp.status == .enabled ? .on : .off
            }
            menu.addItem(withTitle: "Quit \(name)", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "")
            menu.popUp(positioning: nil, at: NSEvent.mouseLocation, in: nil)
        default: break
        }
    }

    @objc func toggleLogin() {
        guard #available(macOS 13.0, *) else { return }
        do {
            if SMAppService.mainApp.status == .enabled { try SMAppService.mainApp.unregister() } else { try SMAppService.mainApp.register() }
        } catch {
            let alert = NSAlert()
            alert.messageText = "macOS did not change this"
            alert.informativeText = "You can set it in System Settings > General > Login Items."
            alert.runModal()
        }
    }

    // Only a folder the person picks here is ever looked at.
    func chooseFolder(_ id: Int) {
        let open = NSOpenPanel()
        open.canChooseDirectories = true
        open.canChooseFiles = false
        open.prompt = "Check"
        open.message = "Choose a skill, plugin or add-on folder. Nothing in it will be run."
        open.beginSheetModal(for: window) { answer in
            if answer == .OK, let url = open.url { self.start(id, "check", ["path": url.path]) }
            else { self.web.evaluateJavaScript("receive(\(id), {event: 'result', data: null})", completionHandler: nil) }
        }
    }

    func hasPython() -> Bool {
        let check = Process()
        check.executableURL = URL(fileURLWithPath: "/usr/bin/xcode-select")
        check.arguments = ["-p"]
        check.standardOutput = FileHandle.nullDevice
        check.standardError = FileHandle.nullDevice
        if (try? check.run()) != nil {
            check.waitUntilExit()
            if check.terminationStatus == 0 { return true }
        }
        let alert = NSAlert()
        alert.messageText = "One free Apple tool is missing"
        alert.informativeText = "\(name) needs Apple's command line tools. Install them, then open \(name) again."
        alert.addButton(withTitle: "Install")
        alert.addButton(withTitle: "Quit")
        if alert.runModal() == .alertFirstButtonReturn {
            _ = try? Process.run(URL(fileURLWithPath: "/usr/bin/xcode-select"), arguments: ["--install"])
        }
        NSApp.terminate(nil)
        return false
    }

    func userContentController(_ controller: WKUserContentController, didReceive message: WKScriptMessage) {
        guard message.frameInfo.isMainFrame, let body = message.body as? [String: Any] else { return }
        if message.name == "panel" { return panelAsked(body) }
        guard let id = body["id"] as? Int, let cmd = body["cmd"] as? String else { return }
        if cmd == "stop" {
            if let job = jobs[id], stoppable.contains(job.cmd) {
                stopped.insert(id)
                job.process.terminate()
            }
        } else if cmd == "check", !quitting {
            chooseFolder(id)
        } else if commands.contains(cmd), !quitting {
            start(id, cmd, body["args"] as? [String: Any] ?? [:])
        }
    }

    func start(_ id: Int, _ cmd: String, _ args: [String: Any]) {
        let process = Process(), input = Pipe(), output = Pipe()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
        process.arguments = ["-m", "cloakwatch", "api"]
        process.currentDirectoryURL = Bundle.main.resourceURL
        var env = ["HOME": NSHomeDirectory(), "USER": NSUserName(), "PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LANG": "en_US.UTF-8",
                   "PYTHONDONTWRITEBYTECODE": "1", "CLOAKWATCH_NAME": name]  // no bytecode: writing in here would break the signature
        env["CLOAKWATCH_HOME"] = ProcessInfo.processInfo.environment["CLOAKWATCH_HOME"]
        env["TMPDIR"] = NSTemporaryDirectory()
        process.environment = env
        process.standardInput = input
        process.standardOutput = output
        process.standardError = FileHandle.nullDevice
        var buffer = Data(), answered = false
        let finish = DispatchGroup()
        finish.enter()
        output.fileHandleForReading.readabilityHandler = { handle in
            let data = handle.availableData
            if data.isEmpty {
                handle.readabilityHandler = nil
                finish.leave()
                return
            }
            DispatchQueue.main.async {
                buffer.append(data)
                while let end = buffer.firstIndex(of: 10) {
                    let line = String(decoding: buffer[buffer.startIndex..<end], as: UTF8.self)
                    buffer.removeSubrange(buffer.startIndex...end)
                    if line.contains("\"event\": \"result\"") || line.contains("\"event\": \"error\"") { answered = true }
                    if cmd == "glance" { self.showGlance(line) } else { self.web.evaluateJavaScript("receive(\(id), \(line))", completionHandler: nil) }
                }
            }
        }
        finish.enter()
        process.terminationHandler = { _ in finish.leave() }
        finish.notify(queue: .main) {
            self.jobs[id] = nil
            if cmd != "glance" && cmd != "status" { self.glance() }
            if !answered && cmd != "glance" {
                let text = self.stopped.remove(id) != nil ? "Stopped. Your last results are unchanged." : "The check stopped unexpectedly. Try again."
                self.web.evaluateJavaScript("receive(\(id), {event: 'error', text: '\(text)'})", completionHandler: nil)
            }
            if self.quitting && self.jobs.isEmpty { NSApp.reply(toApplicationShouldTerminate: true) }
        }
        do {
            let request = try JSONSerialization.data(withJSONObject: ["cmd": cmd, "args": args])
            try process.run()
            jobs[id] = (cmd, process)
            input.fileHandleForWriting.write(request)
            input.fileHandleForWriting.closeFile()
        } catch {
            output.fileHandleForReading.readabilityHandler = nil
            web.evaluateJavaScript("receive(\(id), {event: 'error', text: 'The scanner could not start.'})", completionHandler: nil)
        }
    }

    func showGlance(_ line: String) {
        guard let reply = try? JSONSerialization.jsonObject(with: Data(line.utf8)) as? [String: Any], let data = reply["data"] as? [String: Any],
              let json = try? JSONSerialization.data(withJSONObject: data) else { return }
        lastGlance = String(decoding: json, as: UTF8.self)
        showStatus(data["fix"] as? Int ?? 0)
        panel.evaluateJavaScript("glance(\(lastGlance))", completionHandler: nil)
    }

    // A page that finishes loading after the first answer still gets it.
    func webView(_ view: WKWebView, didFinish navigation: WKNavigation!) {
        if view == web { loaded = true; showWanted() }
        if view == panel && lastGlance != "null" { panel.evaluateJavaScript("glance(\(lastGlance))", completionHandler: nil) }
    }

    // Both pages only ever show their own files.
    func webView(_ view: WKWebView, decidePolicyFor action: WKNavigationAction, decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
        decisionHandler(action.request.url?.isFileURL == true ? .allow : .cancel)
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ app: NSApplication) -> Bool { false }

    // Stop scans at once, but let a change to this Mac finish so it is never left halfway.
    func applicationShouldTerminate(_ app: NSApplication) -> NSApplication.TerminateReply {
        for job in jobs.values where stoppable.contains(job.cmd) { job.process.terminate() }
        if jobs.isEmpty { return .terminateNow }
        quitting = true
        return .terminateLater
    }

    func makeMenu() {
        let bar = NSMenu()
        func add(_ title: String, _ items: [(String, Selector, String)]) {
            let menu = NSMenu(title: title), holder = NSMenuItem()
            for (label, action, key) in items { menu.addItem(withTitle: label, action: action, keyEquivalent: key) }
            holder.submenu = menu
            bar.addItem(holder)
        }
        add(name, [("About \(name)", #selector(NSApplication.orderFrontStandardAboutPanel(_:)), ""),
                   ("Hide \(name)", #selector(NSApplication.hide(_:)), "h"), ("Quit \(name)", #selector(NSApplication.terminate(_:)), "q")])
        add("Edit", [("Copy", #selector(NSText.copy(_:)), "c"), ("Select All", #selector(NSText.selectAll(_:)), "a")])
        add("Window", [("Minimize", #selector(NSWindow.performMiniaturize(_:)), "m"), ("Close", #selector(NSWindow.performClose(_:)), "w")])
        NSApp.mainMenu = bar
    }
}

let app = NSApplication.shared
let delegate = App()
app.delegate = delegate
app.setActivationPolicy(.regular)
app.run()
