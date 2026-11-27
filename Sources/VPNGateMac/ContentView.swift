import SwiftUI

final class MainUIState: ObservableObject {
    @Published var selectedServerID: String? = nil
    @Published var showLogs: Bool = false
    @Published var showAddCustomSheet: Bool = false
    @Published var showMirrorSheet: Bool = false
}

struct ContentView: View {
    @ObservedObject var manager: VPNManager
    @StateObject private var ui = MainUIState()

    var body: some View {
        VStack(spacing: 0) {
            statusHeaderCard
                .padding(.horizontal, 16)
                .padding(.top, 14)
                .padding(.bottom, 10)

            if !manager.lastError.isEmpty && manager.connectionState == .error {
                errorBanner
                    .padding(.horizontal, 16)
                    .padding(.bottom, 8)
            }

            if let fetchErr = manager.fetchError {
                fetchErrorBanner(fetchErr)
                    .padding(.horizontal, 16)
                    .padding(.bottom, 8)
            }

            toolbarBar
                .padding(.horizontal, 16)
                .padding(.bottom, 8)

            Divider()

            tableColumnHeader
                .padding(.horizontal, 20)
                .padding(.vertical, 7)
                .background(Color(NSColor.controlBackgroundColor))

            Divider()

            serverListSection

            if ui.showLogs {
                Divider()
                logDrawer
                    .frame(height: 150)
            }

            Divider()
            bottomFooterBar
        }
        .frame(minWidth: 940, minHeight: 620)
        .sheet(isPresented: $ui.showAddCustomSheet) {
            AddCustomServerSheet(manager: manager)
        }
        .sheet(isPresented: $ui.showMirrorSheet) {
            MirrorSettingsSheet(manager: manager)
        }
    }

    // MARK: - Top Status Header Card

    private var statusHeaderCard: some View {
        HStack(spacing: 16) {
            ZStack {
                Circle()
                    .fill(statusAccentColor.opacity(0.16))
                    .frame(width: 52, height: 52)
                if manager.connectionState == .connecting || manager.connectionState == .disconnecting || manager.connectionState == .initializing {
                    ProgressView()
                        .controlSize(.regular)
                } else {
                    Image(systemName: statusIconName)
                        .font(.system(size: 24, weight: .semibold))
                        .foregroundStyle(statusAccentColor)
                }
            }

            VStack(alignment: .leading, spacing: 5) {
                HStack(spacing: 8) {
                    Circle()
                        .fill(statusAccentColor)
                        .frame(width: 9, height: 9)
                    Text(statusHeadline)
                        .font(.system(size: 16, weight: .bold))

                    if manager.connectionState == .connected {
                        if !manager.utunInterface.isEmpty {
                            badgePill(manager.utunInterface, color: .green)
                        }
                        if !manager.cipherName.isEmpty {
                            badgePill(manager.cipherName, color: .blue)
                        }
                        if manager.udpAcceleration {
                            badgePill("UDP 加速已启用", color: .purple)
                        }
                        badgePill("IPv6 防泄漏已开启", color: .teal)
                    }
                }

                if manager.connectionState == .connected, let srv = manager.connectedServer {
                    VStack(alignment: .leading, spacing: 3) {
                        HStack(spacing: 14) {
                            Text("\(CountryMapper.flag(forCountryName: srv.country ?? "")) \(srv.country ?? "") · \(srv.ip ?? ""):\(srv.port ?? 443)")
                                .font(.system(size: 13, weight: .medium))
                                .foregroundStyle(.primary)
                            if !manager.assignedIP.isEmpty {
                                Text("内网 IP: \(manager.assignedIP)")
                                    .font(.system(size: 12))
                                    .foregroundStyle(.secondary)
                            }
                            Text("↑ \(ByteFormat.string(manager.txBytes))   ↓ \(ByteFormat.string(manager.rxBytes))")
                                .font(.system(size: 12, design: .monospaced))
                                .foregroundStyle(.secondary)
                            if let since = manager.connectedSince {
                                TimelineView(.periodic(from: .now, by: 1.0)) { context in
                                    Text("时长 \(formatDuration(from: since, to: context.date))")
                                        .font(.system(size: 12, design: .monospaced))
                                        .foregroundStyle(.secondary)
                                }
                            }
                        }
                        HStack(spacing: 8) {
                            if !manager.exitIP.isEmpty {
                                let loc = [manager.exitCountry, manager.exitCity].filter { !$0.isEmpty }.joined(separator: " · ")
                                Text("公网实测出口: \(manager.exitIP)\(loc.isEmpty ? "" : " (\(loc))")")
                                    .font(.system(size: 12, weight: .medium, design: .monospaced))
                                    .foregroundStyle(.green)
                            } else {
                                Text("正在验证当前公网出口 IP...")
                                    .font(.system(size: 12))
                                    .foregroundStyle(.secondary)
                            }
                            Button {
                                Task { await manager.recheckExitIP() }
                            } label: {
                                Image(systemName: "arrow.clockwise")
                                    .font(.system(size: 11))
                            }
                            .buttonStyle(.borderless)
                            .help("重新验证公网出口 IP")
                        }
                    }
                } else {
                    Text(statusSubtitle)
                        .font(.system(size: 12.5))
                        .foregroundStyle(.secondary)
                }
            }

            Spacer()

            HStack(spacing: 10) {
                switch manager.connectionState {
                case .connected:
                    Button {
                        Task { await manager.disconnect() }
                    } label: {
                        Label("断开连接", systemImage: "xmark.circle.fill")
                            .font(.system(size: 13.5, weight: .semibold))
                            .padding(.horizontal, 14)
                            .padding(.vertical, 7)
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(.red)

                case .connecting, .disconnecting, .initializing:
                    Button {
                        Task { await manager.disconnect() }
                    } label: {
                        Label("取消", systemImage: "stop.circle")
                            .font(.system(size: 13, weight: .medium))
                            .padding(.horizontal, 12)
                            .padding(.vertical, 6)
                    }
                    .buttonStyle(.bordered)

                case .disconnected, .error:
                    Button {
                        if let best = pickQuickConnectServer() {
                            ui.selectedServerID = best.id
                            Task { await manager.connect(to: best) }
                        }
                    } label: {
                        Label("快速连接最优节点", systemImage: "bolt.shield.fill")
                            .font(.system(size: 13.5, weight: .semibold))
                            .padding(.horizontal, 14)
                            .padding(.vertical, 7)
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(.accentColor)
                    .disabled(manager.filteredServers.isEmpty)
                }
            }
        }
        .padding(14)
        .background(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .fill(Color(NSColor.controlBackgroundColor))
                .overlay(
                    RoundedRectangle(cornerRadius: 12, style: .continuous)
                        .strokeBorder(statusAccentColor.opacity(0.28), lineWidth: 1)
                )
        )
    }

    // MARK: - Banners

    private var errorBanner: some View {
        HStack(spacing: 8) {
            Image(systemName: "exclamationmark.triangle.fill")
                .foregroundStyle(.orange)
            Text(manager.lastError)
                .font(.system(size: 12.5))
                .lineLimit(2)
            Spacer()
            Button("关闭") {
                manager.lastError = ""
            }
            .buttonStyle(.borderless)
            .font(.system(size: 12))
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
        .background(
            RoundedRectangle(cornerRadius: 8)
                .fill(Color.orange.opacity(0.12))
        )
    }

    private func fetchErrorBanner(_ message: String) -> some View {
        HStack(spacing: 8) {
            Image(systemName: "wifi.exclamationmark")
                .foregroundStyle(.red)
            Text(message)
                .font(.system(size: 12.5))
                .lineLimit(2)
            Spacer()
            Button("镜像设置") {
                ui.showMirrorSheet = true
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
        .background(
            RoundedRectangle(cornerRadius: 8)
                .fill(Color.red.opacity(0.10))
        )
    }

    // MARK: - Filter & Action Toolbar

    private var toolbarBar: some View {
        HStack(spacing: 10) {
            HStack(spacing: 6) {
                Image(systemName: "magnifyingglass")
                    .foregroundStyle(.secondary)
                TextField("搜索国家、IP、域名、端口...", text: $manager.searchText)
                    .textFieldStyle(.plain)
                    .font(.system(size: 13))
                if !manager.searchText.isEmpty {
                    Button {
                        manager.searchText = ""
                    } label: {
                        Image(systemName: "xmark.circle.fill")
                            .foregroundStyle(.secondary)
                    }
                    .buttonStyle(.plain)
                }
            }
            .padding(.horizontal, 9)
            .padding(.vertical, 5)
            .frame(width: 220)
            .background(
                RoundedRectangle(cornerRadius: 7)
                    .fill(Color(NSColor.textBackgroundColor))
                    .overlay(RoundedRectangle(cornerRadius: 7).strokeBorder(Color.secondary.opacity(0.22), lineWidth: 1))
            )

            Picker("国家", selection: $manager.selectedCountry) {
                ForEach(manager.availableCountries, id: \.self) { country in
                    Text(country).tag(country)
                }
            }
            .frame(width: 175)

            Picker("排序", selection: $manager.sortField) {
                ForEach(ServerSortField.allCases) { field in
                    Text(field.rawValue).tag(field)
                }
            }
            .frame(width: 145)

            Spacer()

            Button {
                Task { await manager.testLatencyForServers() }
            } label: {
                if manager.isTestingLatency {
                    HStack(spacing: 5) {
                        ProgressView().controlSize(.small)
                        Text("测速中...")
                    }
                } else {
                    Label("本机实测延迟", systemImage: "speedometer")
                }
            }
            .disabled(manager.isTestingLatency || manager.filteredServers.isEmpty)

            Button {
                Task { await manager.refreshServers() }
            } label: {
                if manager.isFetchingServers {
                    HStack(spacing: 5) {
                        ProgressView().controlSize(.small)
                        Text("拉取中...")
                    }
                } else {
                    Label("刷新节点", systemImage: "arrow.clockwise")
                }
            }
            .disabled(manager.isFetchingServers)

            Button {
                ui.showAddCustomSheet = true
            } label: {
                Label("手动添加", systemImage: "plus")
            }

            Button {
                ui.showMirrorSheet = true
            } label: {
                Image(systemName: "gearshape")
            }
            .help("镜像源设置")
        }
    }

    // MARK: - Server Table Header & Rows

    private var tableColumnHeader: some View {
        HStack(spacing: 10) {
            Text("国家 / 地区")
                .frame(width: 145, alignment: .leading)
            Text("服务器地址 (DDNS / IP)")
                .frame(minWidth: 210, maxWidth: .infinity, alignment: .leading)
            Text("SSL-VPN 协议端口")
                .frame(width: 135, alignment: .leading)
            Text("线路带宽")
                .frame(width: 95, alignment: .trailing)
            Text("延迟 / 本机实测")
                .frame(width: 115, alignment: .trailing)
            Text("会话 / 在线")
                .frame(width: 95, alignment: .trailing)
            Text("操作")
                .frame(width: 86, alignment: .center)
        }
        .font(.system(size: 11.5, weight: .semibold))
        .foregroundStyle(.secondary)
    }

    private var serverListSection: some View {
        Group {
            if manager.filteredServers.isEmpty {
                VStack(spacing: 12) {
                    Spacer()
                    if manager.isFetchingServers {
                        ProgressView()
                            .controlSize(.large)
                        Text("正在从 VPN Gate 自动拉取最新 SSL-VPN 节点列表...")
                            .font(.system(size: 13.5))
                            .foregroundStyle(.secondary)
                    } else {
                        Image(systemName: "network.slash")
                            .font(.system(size: 34))
                            .foregroundStyle(.secondary)
                        Text("暂无匹配的 SSL-VPN 节点")
                            .font(.system(size: 14, weight: .medium))
                        Text("请点击右上角「刷新节点」，或在「镜像设置」中配置可访问的 VPN Gate 镜像站。")
                            .font(.system(size: 12.5))
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                ScrollView {
                    LazyVStack(spacing: 0) {
                        ForEach(manager.filteredServers) { srv in
                            ServerRowView(
                                server: srv,
                                isSelected: ui.selectedServerID == srv.id,
                                isActiveServer: manager.activeServerID == srv.id,
                                connectionState: manager.connectionState,
                                onSelect: {
                                    ui.selectedServerID = srv.id
                                },
                                onConnect: {
                                    ui.selectedServerID = srv.id
                                    Task { await manager.connect(to: srv) }
                                },
                                onDisconnect: {
                                    Task { await manager.disconnect() }
                                },
                                onDeleteCustom: srv.isCustom ? {
                                    manager.deleteCustomServer(srv)
                                } : nil
                            )
                            Divider()
                                .padding(.leading, 16)
                        }
                    }
                }
            }
        }
    }

    // MARK: - Log Drawer & Footer

    private var logDrawer: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack {
                Label("SSL-VPN 引擎实时日志 (SoftEther arm64 + macOS utun)", systemImage: "terminal")
                    .font(.system(size: 11.5, weight: .semibold))
                    .foregroundStyle(.secondary)
                Spacer()
                Button("复制日志") {
                    let text = manager.logs.joined(separator: "\n")
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(text, forType: .string)
                }
                .buttonStyle(.borderless)
                .font(.system(size: 11.5))
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 6)
            .background(Color(NSColor.controlBackgroundColor))

            Divider()

            ScrollViewReader { proxy in
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 3) {
                        if manager.logs.isEmpty {
                            Text("点击任意节点的「连接」按钮后，此处将显示 SSL-VPN 握手、DHCP 租约及系统路由日志。")
                                .font(.system(size: 11.5, design: .monospaced))
                                .foregroundStyle(.secondary)
                        } else {
                            ForEach(Array(manager.logs.enumerated()), id: \.offset) { idx, line in
                                Text(line)
                                    .font(.system(size: 11.5, design: .monospaced))
                                    .foregroundStyle(.primary)
                                    .textSelection(.enabled)
                                    .id(idx)
                            }
                        }
                    }
                    .padding(10)
                }
                .background(Color(NSColor.textBackgroundColor))
                .onChange(of: manager.logs.count) { _ in
                    if !manager.logs.isEmpty {
                        proxy.scrollTo(manager.logs.count - 1, anchor: .bottom)
                    }
                }
            }
        }
    }

    private var bottomFooterBar: some View {
        HStack(spacing: 12) {
            Text("共 \(manager.filteredServers.count) / \(manager.allCombinedServers.count) 个 SSL-VPN 节点")
                .font(.system(size: 12))
                .foregroundStyle(.secondary)

            if let updated = manager.lastUpdated {
                Text("更新于 \(updated.formatted(date: .omitted, time: .standard))")
                    .font(.system(size: 12))
                    .foregroundStyle(.secondary)
            }

            Text("· 双击任意节点即可立即通过原生 SoftEther SSL-VPN 协议连接")
                .font(.system(size: 12))
                .foregroundStyle(.secondary)

            Spacer()

            Button {
                withAnimation(.easeInOut(duration: 0.15)) {
                    ui.showLogs.toggle()
                }
            } label: {
                Label(ui.showLogs ? "隐藏日志" : "查看连接日志", systemImage: "doc.text.magnifyingglass")
                    .font(.system(size: 12))
            }
            .buttonStyle(.borderless)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 7)
        .background(Color(NSColor.windowBackgroundColor))
    }

    // MARK: - Helpers

    private func pickQuickConnectServer() -> VPNServer? {
        let list = manager.filteredServers
        if let reachable = list
            .filter({ ($0.localLatencyMs ?? -1) >= 0 })
            .min(by: { ($0.localLatencyMs ?? 9999) < ($1.localLatencyMs ?? 9999) }) {
            return reachable
        }
        return list.first
    }

    private var statusAccentColor: Color {
        switch manager.connectionState {
        case .connected: return .green
        case .connecting, .disconnecting, .initializing: return .blue
        case .error: return .orange
        case .disconnected: return .secondary
        }
    }

    private var statusIconName: String {
        switch manager.connectionState {
        case .connected: return "checkmark.shield.fill"
        case .connecting, .disconnecting, .initializing: return "network"
        case .error: return "exclamationmark.shield.fill"
        case .disconnected: return "shield.lefthalf.filled"
        }
    }

    private var statusHeadline: String {
        switch manager.connectionState {
        case .connected: return "SSL-VPN 已连接"
        case .connecting: return "正在连接 SSL-VPN..."
        case .disconnecting: return "正在断开连接..."
        case .initializing: return "正在初始化 SSL-VPN 引擎..."
        case .error: return "连接未完成"
        case .disconnected: return "未连接 VPN"
        }
    }

    private var statusSubtitle: String {
        switch manager.connectionState {
        case .connecting, .disconnecting, .initializing:
            return manager.phaseText
        case .error:
            return manager.phaseText
        case .disconnected:
            return "内置原生 Apple Silicon SoftEther SSL-VPN 引擎 (无需 OpenVPN 或第三方驱动)，点击下方任意节点即可一键连接"
        case .connected:
            return manager.phaseText
        }
    }

    private func badgePill(_ text: String, color: Color) -> some View {
        Text(text)
            .font(.system(size: 11, weight: .medium))
            .foregroundStyle(color)
            .padding(.horizontal, 7)
            .padding(.vertical, 2)
            .background(Capsule().fill(color.opacity(0.14)))
    }

    private func formatDuration(from start: Date, to end: Date) -> String {
        let total = max(0, Int(end.timeIntervalSince(start)))
        let h = total / 3600
        let m = (total % 3600) / 60
        let s = total % 60
        return String(format: "%02d:%02d:%02d", h, m, s)
    }
}

// MARK: - Individual Server Row

struct ServerRowView: View {
    let server: VPNServer
    let isSelected: Bool
    let isActiveServer: Bool
    let connectionState: VPNConnectionState
    let onSelect: () -> Void
    let onConnect: () -> Void
    let onDisconnect: () -> Void
    let onDeleteCustom: (() -> Void)?

    var body: some View {
        HStack(spacing: 10) {
            // Country
            HStack(spacing: 7) {
                Text(server.flagEmoji)
                    .font(.system(size: 18))
                VStack(alignment: .leading, spacing: 1) {
                    Text(server.countryLong.isEmpty ? "Custom" : server.countryLong)
                        .font(.system(size: 12.5, weight: .medium))
                        .lineLimit(1)
                    if server.isCustom {
                        Text("自定义节点")
                            .font(.system(size: 10, weight: .semibold))
                            .foregroundStyle(.blue)
                    } else {
                        Text("Score \(server.formattedScore)")
                            .font(.system(size: 10.5))
                            .foregroundStyle(.secondary)
                    }
                }
            }
            .frame(width: 145, alignment: .leading)

            // Hostname & IP
            VStack(alignment: .leading, spacing: 2) {
                Text(server.displayHost)
                    .font(.system(size: 12.5, weight: .medium, design: .monospaced))
                    .lineLimit(1)
                HStack(spacing: 6) {
                    Text(server.ip)
                        .font(.system(size: 11.5, design: .monospaced))
                        .foregroundStyle(.secondary)
                    if !server.operatorName.isEmpty {
                        Text("· \(server.operatorName)")
                            .font(.system(size: 11))
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                }
            }
            .frame(minWidth: 210, maxWidth: .infinity, alignment: .leading)

            // SSL-VPN Port & UDP Badge
            HStack(spacing: 5) {
                Text("TCP:\(server.sslPort)")
                    .font(.system(size: 11.5, weight: .semibold, design: .monospaced))
                    .foregroundStyle(server.sslPort == 443 ? .green : .blue)
                    .padding(.horizontal, 6)
                    .padding(.vertical, 2)
                    .background(
                        RoundedRectangle(cornerRadius: 4)
                            .fill((server.sslPort == 443 ? Color.green : Color.blue).opacity(0.13))
                    )
                if server.udpSupported {
                    Text("UDP")
                        .font(.system(size: 10.5, weight: .medium))
                        .foregroundStyle(.purple)
                        .padding(.horizontal, 5)
                        .padding(.vertical, 2)
                        .background(RoundedRectangle(cornerRadius: 4).fill(Color.purple.opacity(0.12)))
                }
            }
            .frame(width: 135, alignment: .leading)

            // Speed
            Text(server.formattedSpeed)
                .font(.system(size: 12.5, weight: .medium, design: .monospaced))
                .foregroundStyle(server.speedMbps >= 100 ? .primary : .secondary)
                .frame(width: 95, alignment: .trailing)

            // Ping / Local Tested Ping
            VStack(alignment: .trailing, spacing: 2) {
                if let localMs = server.localLatencyMs {
                    if localMs >= 0 {
                        Text("实测 \(localMs) ms")
                            .font(.system(size: 12, weight: .semibold, design: .monospaced))
                            .foregroundStyle(localMs < 80 ? .green : (localMs < 180 ? .orange : .red))
                    } else {
                        Text("实测 超时")
                            .font(.system(size: 11.5, weight: .medium))
                            .foregroundStyle(.red.opacity(0.8))
                    }
                }
                Text(server.pingMs > 0 ? "官方 \(server.pingMs) ms" : "-")
                    .font(.system(size: 11, design: .monospaced))
                    .foregroundStyle(.secondary)
            }
            .frame(width: 115, alignment: .trailing)

            // Sessions & Uptime
            VStack(alignment: .trailing, spacing: 2) {
                Text(server.sessions > 0 ? "\(server.sessions) 会话" : "-")
                    .font(.system(size: 12))
                if !server.uptimeText.isEmpty {
                    Text(server.uptimeText)
                        .font(.system(size: 10.5))
                        .foregroundStyle(.secondary)
                }
            }
            .frame(width: 95, alignment: .trailing)

            // Action Button
            HStack(spacing: 4) {
                if isActiveServer && connectionState == .connected {
                    Button("断开") {
                        onDisconnect()
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(.red)
                    .controlSize(.small)
                } else if isActiveServer && connectionState == .connecting {
                    ProgressView()
                        .controlSize(.small)
                } else {
                    Button("连接") {
                        onConnect()
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                }

                if let onDeleteCustom = onDeleteCustom {
                    Button {
                        onDeleteCustom()
                    } label: {
                        Image(systemName: "trash")
                            .foregroundStyle(.secondary)
                    }
                    .buttonStyle(.borderless)
                    .help("删除自定义节点")
                }
            }
            .frame(width: 86, alignment: .center)
        }
        .padding(.horizontal, 20)
        .padding(.vertical, 8)
        .background(rowBackground)
        .contentShape(Rectangle())
        .onTapGesture(count: 2) {
            onConnect()
        }
        .onTapGesture(count: 1) {
            onSelect()
        }
    }

    private var rowBackground: Color {
        if isActiveServer && connectionState == .connected {
            return Color.green.opacity(0.11)
        } else if isSelected {
            return Color.accentColor.opacity(0.12)
        }
        return Color.clear
    }
}

// MARK: - Custom Server Sheet

final class AddCustomFormState: ObservableObject {
    @Published var hostOrIP: String = ""
    @Published var portStr: String = "443"
    @Published var hubName: String = "VPNGATE"
    @Published var username: String = "vpn"
    @Published var authType: String = "anonymous"
    @Published var password: String = ""
    @Published var country: String = "Custom"
}

struct AddCustomServerSheet: View {
    @ObservedObject var manager: VPNManager
    @Environment(\.dismiss) private var dismiss
    @StateObject private var form = AddCustomFormState()

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("手动添加 SoftEther SSL-VPN 节点")
                .font(.system(size: 16, weight: .bold))

            Form {
                TextField("服务器 IP 或域名:", text: $form.hostOrIP, prompt: Text("例如 219.100.37.99 或 public-vpn-126.opengw.net"))
                TextField("SSL-VPN TCP 端口:", text: $form.portStr, prompt: Text("443"))
                TextField("虚拟集线器 (Hub):", text: $form.hubName, prompt: Text("VPNGATE"))
                TextField("用户名:", text: $form.username, prompt: Text("vpn"))
                Picker("认证方式:", selection: $form.authType) {
                    Text("匿名认证 (VPN Gate 默认)").tag("anonymous")
                    Text("标准密码认证").tag("password")
                }
                if form.authType == "password" {
                    SecureField("密码:", text: $form.password)
                }
                TextField("备注地区:", text: $form.country)
            }

            HStack {
                Spacer()
                Button("取消") { dismiss() }
                Button("保存添加") {
                    let trimmed = form.hostOrIP.trimmingCharacters(in: .whitespacesAndNewlines)
                    let port = Int(form.portStr.trimmingCharacters(in: .whitespaces)) ?? 443
                    guard !trimmed.isEmpty else { return }
                    let srv = VPNServer(
                        hostName: trimmed,
                        ip: trimmed,
                        sslPort: port,
                        udpSupported: true,
                        countryLong: form.country,
                        countryShort: CountryMapper.isoCode(for: form.country),
                        speedMbps: 0,
                        pingMs: 0,
                        sessions: 0,
                        uptimeText: "",
                        operatorName: "手动添加",
                        score: 9_999_999,
                        hubName: form.hubName.trimmingCharacters(in: .whitespaces).isEmpty ? "VPNGATE" : form.hubName.trimmingCharacters(in: .whitespaces),
                        username: form.username.trimmingCharacters(in: .whitespaces).isEmpty ? "vpn" : form.username.trimmingCharacters(in: .whitespaces),
                        password: form.password,
                        authType: form.authType,
                        isCustom: true
                    )
                    manager.addCustomServer(srv)
                    dismiss()
                }
                .buttonStyle(.borderedProminent)
                .disabled(form.hostOrIP.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
        }
        .padding(20)
        .frame(width: 460)
    }
}

// MARK: - Mirror URL Settings Sheet

final class MirrorFormState: ObservableObject {
    @Published var urlInput: String = ""
}

struct MirrorSettingsSheet: View {
    @ObservedObject var manager: VPNManager
    @Environment(\.dismiss) private var dismiss
    @StateObject private var form = MirrorFormState()

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("VPN Gate 节点源与镜像设置")
                .font(.system(size: 16, weight: .bold))

            Text("默认从官方 https://www.vpngate.net 自动拉取全部 SSL-VPN 节点。如果当前网络无法直连官网，可填写任意可用的 VPN Gate 镜像站根地址：")
                .font(.system(size: 12.5))
                .foregroundStyle(.secondary)

            TextField("镜像站根地址", text: $form.urlInput, prompt: Text("https://www.vpngate.net"))
                .textFieldStyle(.roundedBorder)

            HStack {
                Button("恢复官方默认地址") {
                    form.urlInput = ServerFetcher.defaultBaseURL
                }
                Spacer()
                Button("取消") { dismiss() }
                Button("保存并刷新") {
                    let cleaned = form.urlInput.trimmingCharacters(in: .whitespacesAndNewlines)
                    manager.mirrorBaseURL = cleaned.isEmpty ? ServerFetcher.defaultBaseURL : cleaned
                    dismiss()
                    Task { await manager.refreshServers() }
                }
                .buttonStyle(.borderedProminent)
            }
        }
        .padding(20)
        .frame(width: 460)
        .onAppear {
            form.urlInput = manager.mirrorBaseURL
        }
    }
}
