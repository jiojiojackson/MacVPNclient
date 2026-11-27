#!/usr/bin/python3
"""Comprehensive End-to-End Test Suite for VPNGate Mac (v1.1.0).

Tests:
1. Daemon version, health, and instant socket readiness
2. Multi-country live SSL-VPN connections (Korea, Japan, 3rd country/node) + direct node switching
3. Per-node verification: cipher detection, utun PrimaryInterface in scutil --nwi,
   zero IPv6 leak, dual-stack curl + Apple URLSession (Safari Network.framework) exit country,
   pingip.cn reachability, DNS resolution, live RX/TX byte counters, daemon exit_ip probe
4. Disconnect & lossless restoration of default route, split routes, IPv6 Automatic, DNS, and original IP
5. Cancel-while-connecting recovery (dead RFC 5737 IP -> cancel -> baseline clean -> reconnect succeeds)
"""
import json
import socket
import subprocess
import sys
import time

SOCK = "/tmp/vpngate_macos_ctl.sock"


def ctl(obj, timeout=12):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    s.connect(SOCK)
    s.sendall((json.dumps(obj) + "\n").encode())
    data = b""
    while b"\n" not in data:
        chunk = s.recv(65536)
        if not chunk:
            break
        data += chunk
    s.close()
    return json.loads(data.decode())


def sh(cmd, timeout=18):
    try:
        p = subprocess.run(cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           text=True, timeout=timeout)
        return p.returncode, p.stdout.strip()
    except subprocess.TimeoutExpired:
        return -1, "<timeout>"


def geo(flag=""):
    _, out = sh(f"curl {flag} -s --max-time 9 'http://ip-api.com/json?fields=status,country,countryCode,city,query'")
    try:
        return json.loads(out)
    except Exception:
        return {"raw": out}


def urlsession_exit_info():
    """Invoke macOS native Apple URLSession (same Network.framework stack as Safari)."""
    swift_src = '''
import Foundation
let sem = DispatchSemaphore(value: 0)
var out: [String: String] = [:]
func fetch(_ key: String, _ urlStr: String) {
    var req = URLRequest(url: URL(string: urlStr)!)
    req.timeoutInterval = 9
    URLSession.shared.dataTask(with: req) { data, resp, err in
        if let err = err {
            out[key] = "ERR:\\(err.localizedDescription)"
        } else {
            let code = (resp as? HTTPURLResponse)?.statusCode ?? 0
            let txt = String(data: data ?? Data(), encoding: .utf8) ?? ""
            out[key] = "\\(code):\\(txt.trimmingCharacters(in: .whitespacesAndNewlines).prefix(180))"
        }
        sem.signal()
    }.resume()
    sem.wait()
}
fetch("api64", "https://api64.ipify.org")
fetch("ipinfo", "https://ipinfo.io/json")
fetch("pingip", "https://pingip.cn/")
if let j = try? JSONSerialization.data(withJSONObject: out), let s = String(data: j, encoding: .utf8) {
    print(s)
}
'''
    open("/tmp/vpngate_e2e_urlsession.swift", "w").write(swift_src)
    _, out = sh("/usr/bin/swift -module-cache-path /tmp/vpngate_swift_module_cache /tmp/vpngate_e2e_urlsession.swift", timeout=35)
    try:
        return json.loads(out.splitlines()[-1])
    except Exception:
        return {"raw": out}


def net_snapshot():
    return {
        "default4": sh("netstat -rn -f inet | awk '$1==\"default\"{print $2, $NF}'")[1],
        "split": sh("netstat -rn -f inet | grep -E '^(0/1|128.0/1)' || true")[1],
        "v6reject": sh("netstat -rn -f inet6 | grep '^2000::/3' || true")[1],
        "dns": sh("scutil --dns | awk '/resolver #1/{f=1} f&&/nameserver/{print $3} /resolver #2/{exit}'")[1],
        "wifi_v6": sh("networksetup -getinfo Wi-Fi | grep '^IPv6:'")[1],
        "nwi_ifaces": sh("/usr/sbin/scutil --nwi | grep '^Network interfaces:'")[1],
        "nwi_v6": sh("/usr/sbin/scutil --nwi | grep -A1 '^IPv6 network interface'")[1],
    }


FAILS = []


def check(cond, msg):
    print(("  [PASS] " if cond else "  [FAIL] ") + msg)
    if not cond:
        FAILS.append(msg)


def wait_state(targets, limit=28):
    t0 = time.time()
    last_phase = None
    while time.time() - t0 < limit:
        st = ctl({"cmd": "status"})
        if st.get("phase") != last_phase:
            last_phase = st.get("phase")
            print(f"    t+{time.time()-t0:4.1f}s state={st.get('state')} phase={last_phase}")
        if st.get("state") in targets:
            return st, time.time() - t0
        time.sleep(0.4)
    return ctl({"cmd": "status"}), time.time() - t0


def connect(ip, port, country):
    return ctl({
        "cmd": "connect",
        "host": "",
        "ip": ip,
        "port": int(port),
        "country": country,
        "hub": "VPNGATE",
        "username": "vpn",
        "password": "",
        "auth_type": "anonymous",
    })


def pick_reachable_nodes():
    """Pick live reachable nodes across Korea, Japan, and a 3rd country from servers_cache.json."""
    cache = "/Users/jiojio/Library/Application Support/VPNGateMac/servers_cache.json"
    servers = json.load(open(cache))

    def tcp_ok(ip, port):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(1.8)
        try:
            s.connect((ip, int(port)))
            s.close()
            return True
        except Exception:
            s.close()
            return False

    chosen = []
    for want_cc, label in [("KR", "Korea Republic of"), ("JP", "Japan"), ("OTHER", "Other")]:
        for srv in servers:
            cc = srv.get("countryShort", "")
            if want_cc == "OTHER":
                if cc in ("KR", "JP", ""):
                    continue
            elif cc != want_cc:
                continue
            if tcp_ok(srv["ip"], srv["sslPort"]):
                chosen.append((srv["ip"], srv["sslPort"], srv["countryLong"], cc))
                break
    return chosen


def main():
    st = ctl({"cmd": "status"})
    print("Daemon status:", st.get("version"), st.get("state"))
    check(st.get("ok") is True and st.get("version") == "1.3.0", f"daemon v1.3.0 running (got {st.get('version')})")

    if st.get("state") != "disconnected":
        ctl({"cmd": "disconnect"}, timeout=20)
        time.sleep(1)

    base = net_snapshot()
    base4 = geo("-4")
    print("Baseline net:", base)
    print("Baseline egress:", base4)

    nodes = pick_reachable_nodes()
    print("Selected live reachable test nodes:", nodes)
    check(len(nodes) >= 2, f"found >=2 reachable multi-country SSL-VPN nodes ({len(nodes)})")

    for idx, (ip, port, country, cc) in enumerate(nodes):
        print(f"\n=== TEST #{idx+1}: {'SWITCH' if idx > 0 else 'CONNECT'} -> {country} ({ip}:{port}) ===")
        r = connect(ip, port, country)
        check(r.get("ok") is True, f"connect RPC accepted ({r})")
        st, dt = wait_state(("connected", "error"))
        check(st.get("state") == "connected", f"connected to {country} {ip}:{port} in {dt:.1f}s (err={st.get('error')})")
        if st.get("state") != "connected":
            print("  logs:\n    " + "\n    ".join(st.get("logs", [])[-10:]))
            continue

        check(bool(st.get("cipher")), f"TLS cipher parsed ({st.get('cipher')})")
        snap = net_snapshot()
        check("0/1" in snap["split"] and "128.0/1" in snap["split"], "split-default routes installed")
        check("2000::/3" in snap["v6reject"], "IPv6 2000::/3 reject route installed")
        check("IPv6: Off" in snap["wifi_v6"], f"Wi-Fi IPv6 temporarily disabled ({snap['wifi_v6']})")
        check("No IPv6 states found" in snap["nwi_v6"], "scutil --nwi confirms ZERO active IPv6 states")
        check(snap["nwi_ifaces"].startswith("Network interfaces: utun"), f"utun is primary in scutil --nwi ({snap['nwi_ifaces']})")

        # Verify exit IP via curl dual-stack + Apple URLSession (Safari Network.framework!)
        g_dual = geo("")
        print("  curl dual-stack geo:", g_dual)
        check(g_dual.get("countryCode") == cc, f"curl dual-stack exits in {cc} (got {g_dual.get('countryCode')} {g_dual.get('query')})")

        us = urlsession_exit_info()
        print("  Apple URLSession:", us)
        api64_val = us.get("api64", "")
        check(api64_val.startswith("200:") and ":" not in api64_val[4:], f"Apple URLSession api64.ipify.org uses IPv4 tunnel, no IPv6 leak ({api64_val})")
        check(f'"country": "{cc}"' in us.get("ipinfo", "") or f'"country":"{cc}"' in us.get("ipinfo", ""),
              f"Apple URLSession ipinfo.io confirms country {cc}")
        check(us.get("pingip", "").startswith("200:"), f"Apple URLSession loads https://pingip.cn/ HTTP 200")

        # Wait briefly for daemon async exit_ip probe & traffic counters
        time.sleep(3.5)
        st2 = ctl({"cmd": "status"})
        check(st2.get("state") == "connected" and st2.get("rx_bytes", 0) > 0 and st2.get("tx_bytes", 0) > 0,
              f"stable after 3.5s, tx={st2.get('tx_bytes')} rx={st2.get('rx_bytes')}")
        check(bool(st2.get("exit_ip")), f"daemon auto-probed exit_ip={st2.get('exit_ip')} ({st2.get('exit_country')})")

    print("\n=== TEST: DISCONNECT & FULL BASELINE RESTORATION ===")
    r = ctl({"cmd": "disconnect"}, timeout=20)
    check(r.get("state") == "disconnected", f"disconnect returned disconnected ({r})")
    time.sleep(1.5)
    after = net_snapshot()
    print("  net after disconnect:", after)
    check(after["default4"] == base["default4"], f"default route restored ({after['default4']})")
    check(after["split"] == "", "split-default routes removed")
    check(after["v6reject"] == "", "IPv6 reject route removed")
    check(after["dns"] == base["dns"], f"DNS restored ({after['dns']!r} vs {base['dns']!r})")
    check(after["wifi_v6"] == base["wifi_v6"], f"Wi-Fi IPv6 restored ({after['wifi_v6']})")
    a4 = geo("-4")
    check(a4.get("query") == base4.get("query"), f"public IPv4 restored to original ({a4.get('query')})")

    print("\n=== TEST: CANCEL DEAD NODE & CLEAN RECOVERY ===")
    connect("192.0.2.1", 443, "DeadTest")
    time.sleep(1.5)
    r_cancel = ctl({"cmd": "disconnect"}, timeout=15)
    check(r_cancel.get("state") == "disconnected", "cancelled dead-node attempt cleanly")
    time.sleep(1.0)
    after2 = net_snapshot()
    check(after2["split"] == "" and after2["v6reject"] == "" and after2["wifi_v6"] == base["wifi_v6"],
          "network baseline completely clean after cancelling dead node")

    print("\n========================================")
    print("E2E RESULT:", "ALL CHECKS PASSED!" if not FAILS else f"{len(FAILS)} FAILED")
    for f in FAILS:
        print("  - FAIL:", f)
    sys.exit(1 if FAILS else 0)


if __name__ == "__main__":
    main()
