import Foundation

enum VPNConnectionState: String, Codable {
    case initializing
    case disconnected
    case connecting
    case disconnecting
    case connected
    case error
}

enum ServerSortField: String, CaseIterable, Identifiable {
    case score = "综合评分"
    case speed = "带宽速度"
    case ping = "节点延迟"
    case localPing = "本机实测"
    case sessions = "在线会话"

    var id: String { rawValue }
}

struct VPNServer: Identifiable, Codable, Hashable {
    var id: String { "\(ip):\(sslPort)" }
    var hostName: String
    var ip: String
    var sslPort: Int
    var udpSupported: Bool
    var countryLong: String
    var countryShort: String
    var speedMbps: Double
    var pingMs: Int
    var sessions: Int
    var uptimeText: String
    var operatorName: String
    var score: Int
    var hubName: String = "VPNGATE"
    var username: String = "vpn"
    var password: String = ""
    var authType: String = "anonymous"
    var isCustom: Bool = false
    var localLatencyMs: Int? = nil // nil = untested, -1 = timeout, >=0 = ms

    var flagEmoji: String {
        let code = countryShort.uppercased()
        if code.count == 2 {
            let base: UInt32 = 127397
            var scalars = String.UnicodeScalarView()
            for u in code.unicodeScalars {
                if let s = UnicodeScalar(base + u.value) {
                    scalars.append(s)
                }
            }
            let emoji = String(scalars)
            if !emoji.isEmpty { return emoji }
        }
        return CountryMapper.flag(forCountryName: countryLong)
    }

    var displayHost: String {
        if !hostName.isEmpty {
            return hostName.hasSuffix(".opengw.net") ? hostName : "\(hostName).opengw.net"
        }
        return ip
    }

    var formattedSpeed: String {
        if speedMbps >= 1000 {
            return String(format: "%.2f Gbps", speedMbps / 1000.0)
        } else if speedMbps > 0 {
            return String(format: "%.1f Mbps", speedMbps)
        } else {
            return "-"
        }
    }

    var formattedScore: String {
        let formatter = NumberFormatter()
        formatter.numberStyle = .decimal
        return formatter.string(from: NSNumber(value: score)) ?? "\(score)"
    }
}

struct DaemonStatusResponse: Codable {
    var ok: Bool
    var version: String?
    var state: String?
    var phase: String?
    var error: String?
    var server: ConnectedServerSummary?
    var utun: String?
    var assigned_ip: String?
    var gateway_ip: String?
    var cipher: String?
    var udp_accel: Bool?
    var tx_bytes: Int64?
    var rx_bytes: Int64?
    var connected_since: Double?
    var public_vpn_ip: String?
    var exit_ip: String?
    var exit_country: String?
    var exit_city: String?
    var logs: [String]?
}

struct ConnectedServerSummary: Codable {
    var host: String?
    var ip: String?
    var port: Int?
    var country: String?
    var hub: String?
    var username: String?
}

enum CountryMapper {
    static let nameToISO: [String: String] = [
        "japan": "JP",
        "korea republic of": "KR",
        "south korea": "KR",
        "united states": "US",
        "taiwan": "TW",
        "taiwan province of china": "TW",
        "hong kong": "HK",
        "singapore": "SG",
        "viet nam": "VN",
        "vietnam": "VN",
        "thailand": "TH",
        "indonesia": "ID",
        "malaysia": "MY",
        "india": "IN",
        "united kingdom": "GB",
        "germany": "DE",
        "france": "FR",
        "netherlands": "NL",
        "canada": "CA",
        "australia": "AU",
        "brazil": "BR",
        "russian federation": "RU",
        "russia": "RU",
        "ukraine": "UA",
        "romania": "RO",
        "poland": "PL",
        "sweden": "SE",
        "switzerland": "CH",
        "spain": "ES",
        "italy": "IT",
        "turkey": "TR",
        "mexico": "MX",
        "argentina": "AR",
        "philippines": "PH",
        "cambodia": "KH",
        "china": "CN",
    ]

    static func isoCode(for countryName: String) -> String {
        let lower = countryName.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if let exact = nameToISO[lower] {
            return exact
        }
        for (k, v) in nameToISO where lower.contains(k) {
            return v
        }
        return ""
    }

    static func flag(forCountryName name: String) -> String {
        let iso = isoCode(for: name)
        guard iso.count == 2 else { return "🌐" }
        let base: UInt32 = 127397
        var scalars = String.UnicodeScalarView()
        for u in iso.unicodeScalars {
            if let s = UnicodeScalar(base + u.value) {
                scalars.append(s)
            }
        }
        return scalars.isEmpty ? "🌐" : String(scalars)
    }
}

enum ByteFormat {
    static func string(_ bytes: Int64) -> String {
        let units = ["B", "KB", "MB", "GB", "TB"]
        var val = Double(max(0, bytes))
        var idx = 0
        while val >= 1024.0 && idx < units.count - 1 {
            val /= 1024.0
            idx += 1
        }
        if idx == 0 {
            return "\(Int(val)) B"
        }
        return String(format: "%.2f %@", val, units[idx])
    }
}
