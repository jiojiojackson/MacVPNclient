import Foundation
import AppKit
import LocalAuthentication
import Darwin

@MainActor
final class VPNManager: ObservableObject {
    nonisolated static let daemonSocketPath = "/tmp/vpngate_macos_ctl.sock"
    nonisolated static let expectedDaemonVersion = "1.3.0"

    // MARK: - Published UI State
    @Published var servers: [VPNServer] = []
    @Published var customServers: [VPNServer] = []
    @Published var isFetchingServers: Bool = false
    @Published var isTestingLatency: Bool = false
    @Published var fetchError: String? = nil
    @Published var lastUpdated: Date? = nil

    @Published var searchText: String = ""
    @Published var selectedCountry: String = "全部国家"
    @Published var sortField: ServerSortField = .score
    @Published var mirrorBaseURL: String = UserDefaults.standard.string(forKey: "vpngate_mirror_url") ?? ServerFetcher.defaultBaseURL {
        didSet {
            UserDefaults.standard.set(mirrorBaseURL, forKey: "vpngate_mirror_url")
        }
    }

    @Published var connectionState: VPNConnectionState = .disconnected
    @Published var phaseText: String = "未连接"
    @Published var lastError: String = ""
    @Published var connectedServer: ConnectedServerSummary? = nil
    @Published var activeServerID: String? = nil
    @Published var utunInterface: String = ""
    @Published var assignedIP: String = ""
    @Published var gatewayIP: String = ""
    @Published var cipherName: String = ""
    @Published var udpAcceleration: Bool = false
    @Published var txBytes: Int64 = 0
    @Published var rxBytes: Int64 = 0
    @Published var connectedSince: Date? = nil
    @Published var exitIP: String = ""
    @Published var exitCountry: String = ""
    @Published var exitCity: String = ""
    @Published var logs: [String] = []

    private var pollTask: Task<Void, Never>? = nil
    private var commandInFlight: Int = 0
    private var isSessionAuthenticated: Bool = false

    init() {
        self.customServers = ServerFetcher.loadCustomServers()
        let cached = ServerFetcher.loadCachedServers()
        if !cached.isEmpty {
            self.servers = cached
        }
        startStatusPolling()
        Task {
            await refreshServers()
        }
    }

    // MARK: - Computed Lists

    var allCombinedServers: [VPNServer] {
        customServers + servers
    }

    var availableCountries: [String] {
        let set = Set(allCombinedServers.map { $0.countryLong }.filter { !$0.isEmpty })
        return ["全部国家"] + set.sorted()
    }

    var filteredServers: [VPNServer] {
        let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let filtered = allCombinedServers.filter { srv in
            if selectedCountry != "全部国家" && srv.countryLong != selectedCountry {
                return false
            }
            if !q.isEmpty {
                let hay = "\(srv.countryLong) \(srv.countryShort) \(srv.hostName) \(srv.ip) \(srv.sslPort) \(srv.operatorName)".lowercased()
                if !hay.contains(q) {
                    return false
                }
            }
            return true
        }

        return filtered.sorted { a, b in
            if a.isCustom != b.isCustom {
                return a.isCustom && !b.isCustom
            }
            switch sortField {
            case .score:
                return a.score > b.score
            case .speed:
                return a.speedMbps > b.speedMbps
            case .ping:
                let pa = a.pingMs > 0 ? a.pingMs : Int.max
                let pb = b.pingMs > 0 ? b.pingMs : Int.max
                return pa < pb
            case .localPing:
                let la = (a.localLatencyMs != nil && a.localLatencyMs! >= 0) ? a.localLatencyMs! : Int.max
                let lb = (b.localLatencyMs != nil && b.localLatencyMs! >= 0) ? b.localLatencyMs! : Int.max
                if la != lb { return la < lb }
                return a.score > b.score
            case .sessions:
                return a.sessions < b.sessions
            }
        }
    }

    // MARK: - Server Fetching & Latency Probing

    func refreshServers() async {
        guard !isFetchingServers else { return }
        isFetchingServers = true
        fetchError = nil
        let base = mirrorBaseURL
        do {
            let fetched = try await ServerFetcher.fetchServers(baseURLString: base)
            // Preserve any existing local latency measurements by IP:Port
            let oldLatency = Dictionary(uniqueKeysWithValues: servers.compactMap { s in
                s.localLatencyMs.map { (s.id, $0) }
            })
            self.servers = fetched.map { s in
                var copy = s
                copy.localLatencyMs = oldLatency[s.id]
                return copy
            }
            self.lastUpdated = Date()
        } catch {
            self.fetchError = error.localizedDescription
        }
        isFetchingServers = false
    }

    func testLatencyForServers() async {
        guard !isTestingLatency else { return }
        isTestingLatency = true
        let targets = filteredServers
        await withTaskGroup(of: (String, Int).self) { group in
            var iterator = targets.makeIterator()
            let maxConcurrent = 24

            for _ in 0..<maxConcurrent {
                if let srv = iterator.next() {
                    let id = srv.id
                    let ip = srv.ip
                    let port = srv.sslPort
                    group.addTask {
                        let ms = await Task.detached(priority: .utility) {
                            ServerFetcher.measureTCPLatency(ip: ip, port: port, timeoutMs: 2000)
                        }.value
                        return (id, ms)
                    }
                }
            }

            while let (id, ms) = await group.next() {
                applyLatencyResult(id: id, ms: ms)
                if let srv = iterator.next() {
                    let nextID = srv.id
                    let ip = srv.ip
                    let port = srv.sslPort
                    group.addTask {
                        let nextMs = await Task.detached(priority: .utility) {
                            ServerFetcher.measureTCPLatency(ip: ip, port: port, timeoutMs: 2000)
                        }.value
                        return (nextID, nextMs)
                    }
                }
            }
        }
        sortField = .localPing
        isTestingLatency = false
    }

    private func applyLatencyResult(id: String, ms: Int) {
        if let idx = servers.firstIndex(where: { $0.id == id }) {
            servers[idx].localLatencyMs = ms
        }
        if let cidx = customServers.firstIndex(where: { $0.id == id }) {
            customServers[cidx].localLatencyMs = ms
        }
    }

    func addCustomServer(_ server: VPNServer) {
        var custom = server
        custom.isCustom = true
        customServers.removeAll { $0.id == custom.id }
        customServers.insert(custom, at: 0)
        ServerFetcher.saveCustomServers(customServers)
    }

    func deleteCustomServer(_ server: VPNServer) {
        customServers.removeAll { $0.id == server.id }
        ServerFetcher.saveCustomServers(customServers)
    }

    // MARK: - SSL-VPN Connect & Disconnect

    func connect(to server: VPNServer) async {
        commandInFlight += 1
        defer { commandInFlight = max(0, commandInFlight - 1) }

        lastError = ""
        exitIP = ""
        exitCountry = ""
        exitCity = ""
        activeServerID = server.id
        connectionState = .connecting
        phaseText = "正在准备特权网络服务..."

        let ready = await ensureDaemonRunning()
        guard ready else {
            connectionState = .error
            phaseText = "守护服务未能就绪"
            if lastError.isEmpty {
                lastError = "需要 macOS 管理员权限以创建 utun 虚拟网卡与配置系统路由。"
            }
            return
        }

        let payload: [String: Any] = [
            "cmd": "connect",
            "host": server.displayHost,
            "ip": server.ip,
            "port": server.sslPort,
            "country": server.countryLong,
            "hub": server.hubName,
            "username": server.username,
            "password": server.password,
            "auth_type": server.authType,
        ]

        let resp = await sendDaemonRequest(payload)
        if resp?.ok != true {
            connectionState = .error
            lastError = resp?.error ?? "无法向本地 SSL-VPN 守护进程发送连接指令。"
        } else {
            await pollDaemonOnce(force: true)
        }
    }

    func disconnect() async {
        commandInFlight += 1
        defer { commandInFlight = max(0, commandInFlight - 1) }

        guard FileManager.default.fileExists(atPath: Self.daemonSocketPath) else {
            connectionState = .disconnected
            phaseText = "未连接"
            activeServerID = nil
            exitIP = ""
            exitCountry = ""
            exitCity = ""
            return
        }
        connectionState = .disconnecting
        phaseText = "正在断开连接并恢复本地网络..."
        _ = await sendDaemonRequest(["cmd": "disconnect"])
        await pollDaemonOnce(force: true)
        activeServerID = nil
    }

    func recheckExitIP() async {
        _ = await sendDaemonRequest(["cmd": "check_ip"])
    }

    func disconnectOnQuit() {
        guard FileManager.default.fileExists(atPath: Self.daemonSocketPath) else { return }
        if connectionState == .connected || connectionState == .connecting {
            _ = Self.sendUnixSocketSync(["cmd": "disconnect"])
        }
    }

    // MARK: - Touch ID / Password Authentication & Privileged Daemon Management

    private func authenticateWithTouchIDOrPassword() async -> Bool {
        if isSessionAuthenticated {
            return true
        }
        phaseText = "请使用 Touch ID 或密码验证身份..."
        let context = LAContext()
        context.localizedFallbackTitle = "输入密码"
        context.localizedCancelTitle = "取消"
        let reason = "验证 Touch ID 或输入密码以启用 SSL-VPN 网络连接"

        var error: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &error) else {
            isSessionAuthenticated = true
            return true
        }

        do {
            let ok = try await context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason)
            if ok {
                isSessionAuthenticated = true
            }
            return ok
        } catch {
            lastError = "身份验证已取消或未通过"
            return false
        }
    }

    private func ensureDaemonRunning() async -> Bool {
        if let st = await sendDaemonRequest(["cmd": "status"]),
           st.ok,
           st.version == Self.expectedDaemonVersion {
            // Daemon service is already installed and active -> verify first connect via Touch ID or Mac password!
            return await authenticateWithTouchIDOrPassword()
        }

        guard let resDir = resolveResourcesDirectory() else {
            lastError = "未找到内置 SoftEther 引擎资源目录 (Contents/Resources)。"
            return false
        }

        let daemonScript = (resDir as NSString).appendingPathComponent("vpngate-daemon.py")
        let softetherDir = (resDir as NSString).appendingPathComponent("softether")
        guard FileManager.default.fileExists(atPath: daemonScript),
              FileManager.default.fileExists(atPath: (softetherDir as NSString).appendingPathComponent("vpnclient")) else {
            lastError = "应用包内缺少 vpngate-daemon.py 或 vpnclient 核心二进制文件。"
            return false
        }

        phaseText = "首次初始化系统网络服务，请授权管理员权限..."
        let uid = getuid()
        let cmd = "/usr/bin/python3 \(shellSingleQuote(daemonScript)) --install-service --uid \(uid) --res-dir \(shellSingleQuote(softetherDir))"
        let appleScriptSource = "do shell script \(appleScriptQuote(cmd)) with administrator privileges"

        let launched = await Task.detached(priority: .userInitiated) { () -> (Bool, String) in
            var errorDict: NSDictionary? = nil
            let script = NSAppleScript(source: appleScriptSource)
            _ = script?.executeAndReturnError(&errorDict)
            if let err = errorDict {
                let msg = (err[NSAppleScript.errorMessage] as? String) ?? "管理员授权被取消"
                return (false, msg)
            }
            return (true, "")
        }.value

        if !launched.0 {
            lastError = launched.1
            return false
        }

        // Admin prompt just authenticated the user for this session
        isSessionAuthenticated = true

        phaseText = "正在启动特权 SSL-VPN 守护服务..."
        for _ in 0..<60 {
            try? await Task.sleep(nanoseconds: 250_000_000)
            if let st = await sendDaemonRequest(["cmd": "status"]),
               st.ok,
               st.version == Self.expectedDaemonVersion {
                return true
            }
        }

        if let bootLog = try? String(contentsOfFile: "/tmp/vpngate_daemon_boot.log", encoding: .utf8),
           !bootLog.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            lastError = "守护服务启动异常: \(bootLog.suffix(300))"
        } else {
            lastError = "特权守护进程未能在预期时间内就绪。"
        }
        return false
    }

    private func resolveResourcesDirectory() -> String? {
        if let bundleRes = Bundle.main.resourcePath,
           FileManager.default.fileExists(atPath: (bundleRes as NSString).appendingPathComponent("vpngate-daemon.py")) {
            return bundleRes
        }
        // Fallback when running directly from repository during development
        let execURL = URL(fileURLWithPath: CommandLine.arguments[0]).resolvingSymlinksInPath()
        let candidate = execURL
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .appendingPathComponent("Resources")
            .path
        if FileManager.default.fileExists(atPath: (candidate as NSString).appendingPathComponent("vpngate-daemon.py")) {
            return candidate
        }
        return nil
    }

    // MARK: - Polling & Unix Socket IPC

    private func startStatusPolling() {
        pollTask?.cancel()
        pollTask = Task { [weak self] in
            while !Task.isCancelled {
                guard let self = self else { break }
                await self.pollDaemonOnce()
                let fast = (self.connectionState == .connecting || self.connectionState == .disconnecting || self.connectionState == .connected)
                let delayNs: UInt64 = fast ? 1_000_000_000 : 2_500_000_000
                try? await Task.sleep(nanoseconds: delayNs)
            }
        }
    }

    func pollDaemonOnce(force: Bool = false) async {
        if !force && commandInFlight > 0 {
            return
        }
        guard FileManager.default.fileExists(atPath: Self.daemonSocketPath) else {
            if connectionState == .connected || connectionState == .disconnecting {
                connectionState = .disconnected
                phaseText = "未连接"
            }
            return
        }
        guard let st = await sendDaemonRequest(["cmd": "status"]), st.ok else {
            return
        }
        if !force && commandInFlight > 0 {
            return
        }

        if let rawState = st.state, let mapped = VPNConnectionState(rawValue: rawState) {
            self.connectionState = mapped
        }
        self.phaseText = st.phase ?? "未连接"
        if let err = st.error, !err.isEmpty {
            self.lastError = err
        }
        self.connectedServer = st.server
        if let srv = st.server, let ip = srv.ip, let port = srv.port, (connectionState == .connected || connectionState == .connecting) {
            self.activeServerID = "\(ip):\(port)"
        } else if connectionState == .disconnected {
            self.activeServerID = nil
        }
        self.utunInterface = st.utun ?? ""
        self.assignedIP = st.assigned_ip ?? ""
        self.gatewayIP = st.gateway_ip ?? ""
        self.cipherName = st.cipher ?? ""
        self.udpAcceleration = st.udp_accel ?? false
        self.txBytes = st.tx_bytes ?? 0
        self.rxBytes = st.rx_bytes ?? 0
        self.exitIP = st.exit_ip ?? ""
        self.exitCountry = st.exit_country ?? ""
        self.exitCity = st.exit_city ?? ""
        if let ts = st.connected_since, ts > 0 {
            self.connectedSince = Date(timeIntervalSince1970: ts)
        } else {
            self.connectedSince = nil
        }
        if let daemonLogs = st.logs {
            self.logs = daemonLogs
        }
    }

    private func sendDaemonRequest(_ dict: [String: Any]) async -> DaemonStatusResponse? {
        return await Task.detached(priority: .userInitiated) {
            Self.sendUnixSocketSync(dict)
        }.value
    }

    nonisolated private static func sendUnixSocketSync(_ dict: [String: Any]) -> DaemonStatusResponse? {
        guard let jsonData = try? JSONSerialization.data(withJSONObject: dict, options: []) else {
            return nil
        }
        var payload = jsonData
        payload.append(0x0A) // newline delimiter

        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { return nil }
        defer { close(fd) }

        var tv = timeval(tv_sec: 4, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        var addr = sockaddr_un()
        addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        addr.sun_family = sa_family_t(AF_UNIX)
        let pathBytes = daemonSocketPath.utf8CString
        guard pathBytes.count <= MemoryLayout.size(ofValue: addr.sun_path) else { return nil }
        withUnsafeMutablePointer(to: &addr.sun_path) { sunPathPtr in
            let rawPtr = UnsafeMutableRawPointer(sunPathPtr).assumingMemoryBound(to: CChar.self)
            for (idx, ch) in pathBytes.enumerated() {
                rawPtr[idx] = ch
            }
        }

        let addrLen = socklen_t(MemoryLayout<sockaddr_un>.size)
        let connected = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(fd, $0, addrLen)
            }
        }
        guard connected == 0 else { return nil }

        let sent = payload.withUnsafeBytes { rawBuf -> Int in
            guard let base = rawBuf.baseAddress else { return -1 }
            return Darwin.send(fd, base, payload.count, 0)
        }
        guard sent == payload.count else { return nil }

        var respData = Data()
        var buf = [UInt8](repeating: 0, count: 8192)
        while true {
            let n = Darwin.recv(fd, &buf, buf.count, 0)
            if n <= 0 { break }
            respData.append(buf, count: n)
            if buf[0..<n].contains(0x0A) { break }
        }
        guard !respData.isEmpty else { return nil }
        return try? JSONDecoder().decode(DaemonStatusResponse.self, from: respData)
    }

    private func shellSingleQuote(_ s: String) -> String {
        return "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    private func appleScriptQuote(_ s: String) -> String {
        let escaped = s
            .replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
        return "\"\(escaped)\""
    }
}
