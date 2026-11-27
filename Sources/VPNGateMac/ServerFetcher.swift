import Foundation
import Darwin

enum ServerFetcher {
    static let defaultBaseURL = "https://www.vpngate.net"

    private static var cacheFileURL: URL {
        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
        let dir = appSupport.appendingPathComponent("VPNGateMac", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir.appendingPathComponent("servers_cache.json")
    }

    private static var customServersFileURL: URL {
        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
        let dir = appSupport.appendingPathComponent("VPNGateMac", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir.appendingPathComponent("custom_servers.json")
    }

    static func loadCachedServers() -> [VPNServer] {
        guard let data = try? Data(contentsOf: cacheFileURL),
              let list = try? JSONDecoder().decode([VPNServer].self, from: data) else {
            return []
        }
        return list
    }

    static func saveCachedServers(_ servers: [VPNServer]) {
        let publicOnly = servers.filter { !$0.isCustom }
        if let data = try? JSONEncoder().encode(publicOnly) {
            try? data.write(to: cacheFileURL, options: .atomic)
        }
    }

    static func loadCustomServers() -> [VPNServer] {
        guard let data = try? Data(contentsOf: customServersFileURL),
              let list = try? JSONDecoder().decode([VPNServer].self, from: data) else {
            return []
        }
        return list
    }

    static func saveCustomServers(_ servers: [VPNServer]) {
        if let data = try? JSONEncoder().encode(servers) {
            try? data.write(to: customServersFileURL, options: .atomic)
        }
    }

    /// Fetches both the official VPN Gate SSL-VPN HTML table (/en/) and the CSV feed (/api/iphone/),
    /// merging exact SSL-VPN TCP ports, UDP acceleration flags, speeds, and country metadata.
    static func fetchServers(baseURLString: String) async throws -> [VPNServer] {
        let trimmedBase = baseURLString.trimmingCharacters(in: .whitespacesAndNewlines)
            .trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        let base = trimmedBase.isEmpty ? defaultBaseURL : trimmedBase

        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 18
        config.timeoutIntervalForResource = 25
        config.httpAdditionalHeaders = [
            "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15"
        ]
        let session = URLSession(configuration: config)

        let htmlURL = URL(string: "\(base)/en/")
        let csvURL = URL(string: "\(base)/api/iphone/")

        async let htmlTask: String? = {
            guard let url = htmlURL else { return nil }
            do {
                let (data, resp) = try await session.data(from: url)
                if let http = resp as? HTTPURLResponse, (200..<300).contains(http.statusCode) {
                    return String(data: data, encoding: .utf8) ?? String(decoding: data, as: UTF8.self)
                }
            } catch {}
            return nil
        }()

        async let csvTask: String? = {
            guard let url = csvURL else { return nil }
            do {
                let (data, resp) = try await session.data(from: url)
                if let http = resp as? HTTPURLResponse, (200..<300).contains(http.statusCode) {
                    return String(data: data, encoding: .utf8) ?? String(decoding: data, as: UTF8.self)
                }
            } catch {}
            return nil
        }()

        let (htmlText, csvText) = await (htmlTask, csvTask)

        var byIP: [String: VPNServer] = [:]

        // 1. Parse HTML table first (contains exact SSL-VPN TCP port & UDP acceleration support!)
        if let htmlText = htmlText {
            let htmlServers = parseHTMLTable(htmlText)
            for srv in htmlServers {
                byIP[srv.ip] = srv
            }
        }

        // 2. Parse CSV API and enrich existing HTML SSL-VPN entries (only add extra CSV rows if TCP verified or HTML failed)
        let htmlLoaded = !byIP.isEmpty
        if let csvText = csvText {
            let csvServers = parseCSVFeed(csvText, requireExplicitTCP: htmlLoaded)
            for csvSrv in csvServers {
                if var existing = byIP[csvSrv.ip] {
                    if existing.countryShort.isEmpty && !csvSrv.countryShort.isEmpty {
                        existing.countryShort = csvSrv.countryShort
                    }
                    if existing.hostName.isEmpty && !csvSrv.hostName.isEmpty {
                        existing.hostName = csvSrv.hostName
                    }
                    if existing.speedMbps <= 0 && csvSrv.speedMbps > 0 {
                        existing.speedMbps = csvSrv.speedMbps
                    }
                    if existing.pingMs <= 0 && csvSrv.pingMs > 0 {
                        existing.pingMs = csvSrv.pingMs
                    }
                    byIP[csvSrv.ip] = existing
                } else if csvSrv.sslPort > 0 {
                    byIP[csvSrv.ip] = csvSrv
                }
            }
        }

        let merged = Array(byIP.values).sorted { $0.score > $1.score }
        if merged.isEmpty {
            throw NSError(
                domain: "ServerFetcher",
                code: -1,
                userInfo: [NSLocalizedDescriptionKey: "无法从 \(base) 拉取到可用节点，请检查网络连接或在「镜像设置」中更换镜像地址。"]
            )
        }

        saveCachedServers(merged)
        return merged
    }

    // MARK: - HTML Parser (vpngate.net/en/)

    static func parseHTMLTable(_ html: String) -> [VPNServer] {
        var results: [VPNServer] = []
        let trPattern = try! NSRegularExpression(pattern: "<tr[^>]*>(.*?)</tr>", options: [.dotMatchesLineSeparators, .caseInsensitive])
        let tdPattern = try! NSRegularExpression(pattern: "<td[^>]*>(.*?)</td>", options: [.dotMatchesLineSeparators, .caseInsensitive])
        let tagStrip = try! NSRegularExpression(pattern: "<[^>]+>", options: [.dotMatchesLineSeparators])
        let wsStrip = try! NSRegularExpression(pattern: "\\s+", options: [])

        let nsHTML = html as NSString
        let trMatches = trPattern.matches(in: html, range: NSRange(location: 0, length: nsHTML.length))

        for tr in trMatches {
            let rowStr = nsHTML.substring(with: tr.range(at: 1))
            let nsRow = rowStr as NSString
            let tdMatches = tdPattern.matches(in: rowStr, range: NSRange(location: 0, length: nsRow.length))
            guard tdMatches.count == 10 else { continue }

            var cols: [String] = []
            cols.reserveCapacity(10)
            for td in tdMatches {
                let rawTD = nsRow.substring(with: td.range(at: 1))
                let noTags = tagStrip.stringByReplacingMatches(in: rawTD, range: NSRange(location: 0, length: (rawTD as NSString).length), withTemplate: " ")
                let decoded = decodeHTMLEntities(noTags)
                let clean = wsStrip.stringByReplacingMatches(in: decoded, range: NSRange(location: 0, length: (decoded as NSString).length), withTemplate: " ")
                    .trimmingCharacters(in: .whitespacesAndNewlines)
                cols.append(clean)
            }

            // Skip table header rows
            if cols[0].hasPrefix("Country") || cols[4].contains("Windows (comfortable)") {
                continue
            }

            // Column 4: SSL-VPN details ("SSL-VPN Connect guide TCP: 443 UDP: Supported")
            guard let sslPort = firstInt(pattern: "TCP:\\s*(\\d+)", in: cols[4]), sslPort > 0 else {
                continue
            }
            let udpSupported = cols[4].localizedCaseInsensitiveContains("UDP: Supported")

            // Column 1: DDNS hostname + IP ("public-vpn-126.opengw.net 219.100.37.99 (...)")
            guard let ip = firstMatch(pattern: "\\b(\\d{1,3}(?:\\.\\d{1,3}){3})\\b", in: cols[1]) else {
                continue
            }
            let ddns = firstMatch(pattern: "([a-zA-Z0-9_-]+\\.opengw\\.net)", in: cols[1]) ?? ""

            // Column 0: Country
            let countryLong = cols[0]
            let countryShort = CountryMapper.isoCode(for: countryLong)

            // Column 2: Sessions & Uptime ("110 sessions 32 days Total ...")
            let sessions = firstInt(pattern: "(\\d+)\\s+session", in: cols[2]) ?? 0
            let uptime = firstMatch(pattern: "sessions?\\s+([0-9]+\\s+\\w+)", in: cols[2]) ?? ""

            // Column 3: Speed & Ping ("563.36 Mbps Ping: 11 ms ...")
            var speedMbps = 0.0
            if let mbpsStr = firstMatch(pattern: "([0-9,.]+)\\s*Mbps", in: cols[3]) {
                speedMbps = Double(mbpsStr.replacingOccurrences(of: ",", with: "")) ?? 0.0
            } else if let kbpsStr = firstMatch(pattern: "([0-9,.]+)\\s*Kbps", in: cols[3]) {
                speedMbps = (Double(kbpsStr.replacingOccurrences(of: ",", with: "")) ?? 0.0) / 1000.0
            }
            let pingMs = firstInt(pattern: "Ping:\\s*(\\d+)\\s*ms", in: cols[3]) ?? 0

            // Column 8: Operator
            let operatorText = cols[8].replacingOccurrences(of: "By ", with: "")

            // Column 9: Score
            let scoreDigits = cols[9].replacingOccurrences(of: ",", with: "").trimmingCharacters(in: .whitespaces)
            let score = Int(scoreDigits) ?? 0

            let server = VPNServer(
                hostName: ddns,
                ip: ip,
                sslPort: sslPort,
                udpSupported: udpSupported,
                countryLong: countryLong,
                countryShort: countryShort,
                speedMbps: speedMbps,
                pingMs: pingMs,
                sessions: sessions,
                uptimeText: uptime,
                operatorName: operatorText,
                score: score
            )
            results.append(server)
        }

        return results
    }

    // MARK: - CSV Parser (vpngate.net/api/iphone/)

    static func parseCSVFeed(_ csvText: String, requireExplicitTCP: Bool = false) -> [VPNServer] {
        var results: [VPNServer] = []
        let lines = csvText.components(separatedBy: .newlines)
        for line in lines {
            let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.isEmpty || trimmed.hasPrefix("*") || trimmed.hasPrefix("#") {
                continue
            }
            let fields = splitCSVRow(trimmed)
            guard fields.count >= 15 else { continue }

            let hostBase = fields[0]
            let ip = fields[1]
            guard ip.range(of: "^\\d{1,3}(\\.\\d{1,3}){3}$", options: .regularExpression) != nil else {
                continue
            }
            let score = Int(fields[2]) ?? 0
            let pingMs = Int(fields[3]) ?? 0
            let speedBps = Double(fields[4]) ?? 0
            let speedMbps = speedBps > 0 ? (speedBps / 1_000_000.0) : 0
            let countryLong = fields[5]
            let countryShort = fields[6]
            let sessions = Int(fields[7]) ?? 0
            let uptimeMs = Int64(fields[8]) ?? 0
            let uptimeText = formatUptime(ms: uptimeMs)
            let operatorName = fields[12]
            let b64Config = fields[14]

            // Extract TCP port from .ovpn if proto tcp; skip UDP-only CSV rows when HTML already provided verified SSL-VPN ports
            var sslPort = 443
            var foundExplicitTCP = false
            if let ovpnData = Data(base64Encoded: b64Config, options: .ignoreUnknownCharacters),
               let ovpnStr = String(data: ovpnData, encoding: .utf8) {
                let isTCP = ovpnStr.contains("proto tcp")
                if isTCP, let p = firstInt(pattern: "\\bremote\\s+\\S+\\s+(\\d+)", in: ovpnStr) {
                    sslPort = p
                    foundExplicitTCP = true
                }
            }
            if requireExplicitTCP && !foundExplicitTCP {
                // Still return entry only for enriching existing HTML entry (caller merges by IP)
                sslPort = 0
            }

            let ddns = hostBase.isEmpty ? "" : (hostBase.hasSuffix(".opengw.net") ? hostBase : "\(hostBase).opengw.net")
            let srv = VPNServer(
                hostName: ddns,
                ip: ip,
                sslPort: sslPort,
                udpSupported: true,
                countryLong: countryLong,
                countryShort: countryShort,
                speedMbps: speedMbps,
                pingMs: pingMs,
                sessions: sessions,
                uptimeText: uptimeText,
                operatorName: operatorName,
                score: score
            )
            results.append(srv)
        }
        return results
    }

    // MARK: - Local TCP Latency Probe (Non-blocking POSIX poll)

    static func measureTCPLatency(ip: String, port: Int, timeoutMs: Int32 = 2200) -> Int {
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = in_port_t(UInt16(port).bigEndian)
        guard inet_pton(AF_INET, ip, &addr.sin_addr) == 1 else {
            return -1
        }

        let fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)
        guard fd >= 0 else { return -1 }
        defer { close(fd) }

        let flags = fcntl(fd, F_GETFL, 0)
        _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)

        let start = DispatchTime.now().uptimeNanoseconds
        let rc = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }

        if rc == 0 {
            let elapsed = Int((DispatchTime.now().uptimeNanoseconds - start) / 1_000_000)
            return max(1, elapsed)
        }
        guard errno == EINPROGRESS else {
            return -1
        }

        var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
        let prc = poll(&pfd, 1, timeoutMs)
        guard prc > 0 && (pfd.revents & Int16(POLLOUT)) != 0 else {
            return -1
        }

        var soError: Int32 = 0
        var len = socklen_t(MemoryLayout<Int32>.size)
        if getsockopt(fd, SOL_SOCKET, SO_ERROR, &soError, &len) < 0 || soError != 0 {
            return -1
        }

        let elapsed = Int((DispatchTime.now().uptimeNanoseconds - start) / 1_000_000)
        return max(1, elapsed)
    }

    // MARK: - Helpers

    private static func firstMatch(pattern: String, in text: String) -> String? {
        guard let rx = try? NSRegularExpression(pattern: pattern, options: [.caseInsensitive]) else { return nil }
        let ns = text as NSString
        guard let m = rx.firstMatch(in: text, range: NSRange(location: 0, length: ns.length)),
              m.numberOfRanges >= 2 else { return nil }
        return ns.substring(with: m.range(at: 1))
    }

    private static func firstInt(pattern: String, in text: String) -> Int? {
        guard let s = firstMatch(pattern: pattern, in: text) else { return nil }
        return Int(s)
    }

    private static func decodeHTMLEntities(_ s: String) -> String {
        return s
            .replacingOccurrences(of: "&nbsp;", with: " ")
            .replacingOccurrences(of: "&amp;", with: "&")
            .replacingOccurrences(of: "&lt;", with: "<")
            .replacingOccurrences(of: "&gt;", with: ">")
            .replacingOccurrences(of: "&quot;", with: "\"")
            .replacingOccurrences(of: "&#39;", with: "'")
    }

    private static func splitCSVRow(_ row: String) -> [String] {
        var res: [String] = []
        var cur = ""
        var inQuotes = false
        for ch in row {
            if ch == "\"" {
                inQuotes.toggle()
            } else if ch == "," && !inQuotes {
                res.append(cur)
                cur = ""
            } else {
                cur.append(ch)
            }
        }
        res.append(cur)
        return res
    }

    private static func formatUptime(ms: Int64) -> String {
        guard ms > 0 else { return "-" }
        let hours = ms / (1000 * 3600)
        if hours >= 24 {
            return "\(hours / 24) 天"
        } else if hours >= 1 {
            return "\(hours) 小时"
        } else {
            return "\(max(1, ms / 60000)) 分钟"
        }
    }
}
