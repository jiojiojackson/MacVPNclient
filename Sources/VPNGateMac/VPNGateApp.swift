import SwiftUI
import AppKit
import Combine

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate, NSWindowDelegate, NSMenuDelegate {
    let manager = VPNManager()
    private var mainWindow: NSWindow?
    private var statusItem: NSStatusItem?
    private var statusMenu: NSMenu?
    private var cancellables = Set<AnyCancellable>()
    private var quickConnectServers: [VPNServer] = []

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.regular)
        NSWindow.allowsAutomaticWindowTabbing = false

        setupApplicationMainMenu()
        setupMainWindow()
        setupStatusItem()
        observeStateChanges()
        showMainWindow()
    }

    private func setupApplicationMainMenu() {
        let mainMenu = NSMenu()

        // App Menu
        let appMenuItem = NSMenuItem()
        let appMenu = NSMenu()
        appMenu.addItem(withTitle: "显示主窗口", action: #selector(showMainWindow), keyEquivalent: "o").target = self
        appMenu.addItem(.separator())
        appMenu.addItem(withTitle: "隐藏 VPNGate Mac", action: #selector(NSApplication.hide(_:)), keyEquivalent: "h")
        appMenu.addItem(.separator())
        let quit = NSMenuItem(title: "退出 VPNGate Mac", action: #selector(handleMenuQuit), keyEquivalent: "q")
        quit.target = self
        appMenu.addItem(quit)
        appMenuItem.submenu = appMenu
        mainMenu.addItem(appMenuItem)

        // Edit Menu (enables Cmd+X / Cmd+C / Cmd+V / Cmd+A in TextFields!)
        let editMenuItem = NSMenuItem()
        let editMenu = NSMenu(title: "编辑")
        editMenu.addItem(withTitle: "剪切", action: #selector(NSText.cut(_:)), keyEquivalent: "x")
        editMenu.addItem(withTitle: "拷贝", action: #selector(NSText.copy(_:)), keyEquivalent: "c")
        editMenu.addItem(withTitle: "粘贴", action: #selector(NSText.paste(_:)), keyEquivalent: "v")
        editMenu.addItem(withTitle: "全选", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")
        editMenuItem.submenu = editMenu
        mainMenu.addItem(editMenuItem)

        // Window Menu
        let winMenuItem = NSMenuItem()
        let winMenu = NSMenu(title: "窗口")
        winMenu.addItem(withTitle: "最小化", action: #selector(NSWindow.performMiniaturize(_:)), keyEquivalent: "m")
        winMenu.addItem(withTitle: "关闭窗口", action: #selector(NSWindow.performClose(_:)), keyEquivalent: "w")
        winMenuItem.submenu = winMenu
        mainMenu.addItem(winMenuItem)

        NSApp.mainMenu = mainMenu
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        showMainWindow()
        return true
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        return false
    }

    func applicationWillTerminate(_ notification: Notification) {
        manager.disconnectOnQuit()
    }

    // MARK: - Main Window (Supports appearing over Fullscreen Apps!)

    private func setupMainWindow() {
        let hostingController = NSHostingController(rootView: ContentView(manager: manager))
        let window = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 1020, height: 680),
            styleMask: [.titled, .closable, .miniaturizable, .resizable],
            backing: .buffered,
            defer: false
        )
        window.title = "VPNGate SSL-VPN 客户端 (macOS)"
        window.contentViewController = hostingController
        window.minSize = NSSize(width: 940, height: 620)
        // Allow moving into the currently active Space AND appearing directly over Fullscreen apps!
        window.collectionBehavior = [.moveToActiveSpace, .fullScreenAuxiliary]
        window.isReleasedWhenClosed = false
        window.delegate = self
        window.center()
        self.mainWindow = window
    }

    func windowShouldClose(_ sender: NSWindow) -> Bool {
        // Hide instead of destroying so clicking menu bar -> "显示主窗口" always works even in Fullscreen
        sender.orderOut(nil)
        return false
    }

    @objc func showMainWindow() {
        if mainWindow == nil {
            setupMainWindow()
        }
        guard let window = mainWindow else { return }
        if window.isMiniaturized {
            window.deminiaturize(nil)
        }
        window.collectionBehavior = [.moveToActiveSpace, .fullScreenAuxiliary]
        NSRunningApplication.current.activate(options: [.activateAllWindows, .activateIgnoringOtherApps])
        NSApp.activate(ignoringOtherApps: true)
        window.makeKeyAndOrderFront(nil)
        window.orderFrontRegardless()
    }

    // MARK: - Native AppKit NSStatusItem + NSMenu (100% Reliable Over Fullscreen Spaces!)

    private func setupStatusItem() {
        let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        let menu = NSMenu(title: "VPNGate Mac")
        menu.autoenablesItems = false
        menu.delegate = self
        item.menu = menu
        self.statusItem = item
        self.statusMenu = menu
        updateStatusBarButtonAppearance()
    }

    private func observeStateChanges() {
        manager.$connectionState
            .receive(on: RunLoop.main)
            .sink { [weak self] _ in
                self?.updateStatusBarButtonAppearance()
            }
            .store(in: &cancellables)
    }

    private func updateStatusBarButtonAppearance() {
        guard let button = statusItem?.button else { return }
        let symbolName: String
        switch manager.connectionState {
        case .connected:
            symbolName = "checkmark.shield.fill"
        case .connecting, .disconnecting, .initializing:
            symbolName = "ellipsis.circle"
        case .error:
            symbolName = "exclamationmark.shield.fill"
        case .disconnected:
            symbolName = "shield.lefthalf.filled"
        }
        if let img = NSImage(systemSymbolName: symbolName, accessibilityDescription: "VPNGate SSL-VPN") {
            img.isTemplate = true
            button.image = img
        }
        button.toolTip = manager.connectionState == .connected ? "VPNGate: 已连接 SSL-VPN" : "VPNGate: 未连接"
    }

    // Rebuilds native NSMenu right when the user clicks the top-right icon (works over any Fullscreen app!)
    func menuNeedsUpdate(_ menu: NSMenu) {
        menu.removeAllItems()

        switch manager.connectionState {
        case .connected:
            if let srv = manager.connectedServer {
                let flag = CountryMapper.flag(forCountryName: srv.country ?? "")
                let titleItem = NSMenuItem(title: "✅ 已连接: \(flag) \(srv.country ?? "") (\(srv.ip ?? ""):\(srv.port ?? 443))", action: nil, keyEquivalent: "")
                titleItem.isEnabled = false
                menu.addItem(titleItem)
            }
            if !manager.exitIP.isEmpty {
                let loc = [manager.exitCountry, manager.exitCity].filter { !$0.isEmpty }.joined(separator: " · ")
                let exitItem = NSMenuItem(title: "公网出口: \(manager.exitIP)\(loc.isEmpty ? "" : " (\(loc))")", action: nil, keyEquivalent: "")
                exitItem.isEnabled = false
                menu.addItem(exitItem)
            }
            let trafficItem = NSMenuItem(
                title: "流量: ↑ \(ByteFormat.string(manager.txBytes))   ↓ \(ByteFormat.string(manager.rxBytes))",
                action: nil,
                keyEquivalent: ""
            )
            trafficItem.isEnabled = false
            menu.addItem(trafficItem)

            menu.addItem(.separator())
            let discItem = NSMenuItem(title: "断开 SSL-VPN 连接", action: #selector(handleMenuDisconnect), keyEquivalent: "d")
            discItem.target = self
            menu.addItem(discItem)

        case .connecting, .disconnecting, .initializing:
            let phaseItem = NSMenuItem(title: "⏳ \(manager.phaseText)", action: nil, keyEquivalent: "")
            phaseItem.isEnabled = false
            menu.addItem(phaseItem)
            menu.addItem(.separator())
            let cancelItem = NSMenuItem(title: "取消操作", action: #selector(handleMenuDisconnect), keyEquivalent: "")
            cancelItem.target = self
            menu.addItem(cancelItem)

        case .disconnected, .error:
            let stItem = NSMenuItem(title: "⚪ 未连接 SSL-VPN", action: nil, keyEquivalent: "")
            stItem.isEnabled = false
            menu.addItem(stItem)
            if let top = manager.filteredServers.first {
                let quickItem = NSMenuItem(
                    title: "⚡️ 快速连接: \(top.flagEmoji) \(top.countryLong) (\(top.ip):\(top.sslPort))",
                    action: #selector(handleMenuQuickConnectTop),
                    keyEquivalent: ""
                )
                quickItem.target = self
                menu.addItem(quickItem)
            }
        }

        // Submenu to switch/connect top nodes directly from Fullscreen without even opening main window!
        let topList = Array(manager.filteredServers.prefix(12))
        self.quickConnectServers = topList
        if !topList.isEmpty {
            let subMenu = NSMenu(title: "切换节点")
            subMenu.autoenablesItems = false
            for (idx, srv) in topList.enumerated() {
                let isCurr = (manager.activeServerID == srv.id && manager.connectionState == .connected)
                let latStr: String
                if let lms = srv.localLatencyMs, lms >= 0 {
                    latStr = "\(lms)ms"
                } else if srv.pingMs > 0 {
                    latStr = "\(srv.pingMs)ms"
                } else {
                    latStr = "-"
                }
                let label = "\(srv.flagEmoji) \(srv.countryLong) · \(srv.ip):\(srv.sslPort) (\(srv.formattedSpeed), \(latStr))"
                let nodeItem = NSMenuItem(title: label, action: #selector(handleMenuConnectNode(_:)), keyEquivalent: "")
                nodeItem.target = self
                nodeItem.tag = idx
                nodeItem.state = isCurr ? .on : .off
                subMenu.addItem(nodeItem)
            }
            let subHolder = NSMenuItem(title: "快速选择节点", action: nil, keyEquivalent: "")
            subHolder.submenu = subMenu
            menu.addItem(subHolder)
        }

        menu.addItem(.separator())

        let showItem = NSMenuItem(title: "显示主窗口 (支持全屏悬浮)", action: #selector(showMainWindow), keyEquivalent: "o")
        showItem.target = self
        menu.addItem(showItem)

        let refreshItem = NSMenuItem(title: "刷新节点列表", action: #selector(handleMenuRefresh), keyEquivalent: "r")
        refreshItem.target = self
        menu.addItem(refreshItem)

        menu.addItem(.separator())

        let quitItem = NSMenuItem(title: "退出 VPNGate Mac", action: #selector(handleMenuQuit), keyEquivalent: "q")
        quitItem.target = self
        menu.addItem(quitItem)
    }

    @objc private func handleMenuDisconnect() {
        Task { await manager.disconnect() }
    }

    @objc private func handleMenuQuickConnectTop() {
        if let top = manager.filteredServers.first {
            Task { await manager.connect(to: top) }
        }
    }

    @objc private func handleMenuConnectNode(_ sender: NSMenuItem) {
        let idx = sender.tag
        guard idx >= 0 && idx < quickConnectServers.count else { return }
        let srv = quickConnectServers[idx]
        Task { await manager.connect(to: srv) }
    }

    @objc private func handleMenuRefresh() {
        Task { await manager.refreshServers() }
    }

    @objc private func handleMenuQuit() {
        manager.disconnectOnQuit()
        NSApp.terminate(nil)
    }
}

@main
struct VPNGateMain {
    @MainActor private static var retainedDelegate: AppDelegate?

    static func main() {
        MainActor.assumeIsolated {
            let app = NSApplication.shared
            let delegate = AppDelegate()
            retainedDelegate = delegate
            app.delegate = delegate
            app.run()
        }
    }
}
