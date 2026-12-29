// The window. It shows app/index.html and passes requests to the bundled Python engine, one process per request.
import AppKit
import WebKit

let name = Bundle.main.object(forInfoDictionaryKey: "CFBundleName") as? String ?? "Security sweep"
let commands: Set<String> = ["status", "sweep", "network", "malware", "act", "undo", "watch", "report"]
let stoppable: Set<String> = ["status", "sweep", "network", "malware"]

final class App: NSObject, NSApplicationDelegate, WKScriptMessageHandler, WKNavigationDelegate {
    var window: NSWindow!
    var web: WKWebView!
    var jobs: [Int: (cmd: String, process: Process)] = [:]
    var stopped: Set<Int> = []
    var quitting = false

    func applicationDidFinishLaunching(_ note: Notification) {
        makeMenu()
        guard hasPython() else { return }
        let config = WKWebViewConfiguration()
        config.websiteDataStore = .nonPersistent()
        config.userContentController.add(self, name: "engine")
        web = WKWebView(frame: .zero, configuration: config)
        web.navigationDelegate = self
        window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 1080, height: 740),
                          styleMask: [.titled, .closable, .miniaturizable, .resizable, .fullSizeContentView], backing: .buffered, defer: false)
        window.title = name
        window.titlebarAppearsTransparent = true
        window.titleVisibility = .hidden
        window.backgroundColor = NSColor(red: 0.03, green: 0.19, blue: 0.17, alpha: 1)
        window.minSize = NSSize(width: 940, height: 600)
        window.contentView = web
        window.center()
        let page = Bundle.main.resourceURL!.appendingPathComponent("app/index.html")
        web.loadFileURL(page, allowingReadAccessTo: page.deletingLastPathComponent())
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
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
        guard message.frameInfo.isMainFrame, let body = message.body as? [String: Any],
              let id = body["id"] as? Int, let cmd = body["cmd"] as? String else { return }
        if cmd == "stop" {
            if let job = jobs[id], stoppable.contains(job.cmd) {
                stopped.insert(id)
                job.process.terminate()
            }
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
                    self.web.evaluateJavaScript("receive(\(id), \(line))", completionHandler: nil)
                }
            }
        }
        finish.enter()
        process.terminationHandler = { _ in finish.leave() }
        finish.notify(queue: .main) {
            self.jobs[id] = nil
            if !answered {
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

    // The window only ever shows its own page.
    func webView(_ view: WKWebView, decidePolicyFor action: WKNavigationAction, decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
        decisionHandler(action.request.url?.isFileURL == true ? .allow : .cancel)
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ app: NSApplication) -> Bool { true }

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
