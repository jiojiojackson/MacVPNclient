#!/usr/bin/python3
# -*- coding: utf-8 -*-
"""
VPNGate Mac - Privileged SSL-VPN Connection, utun Routing & DNS Daemon (v1.1.0)
Manages the native arm64 SoftEther vpnclient engine, utun L2<->L3 DHCP lease,
macOS split-default routes (0.0.0.0/1, 128.0.0.0/1), IPv6 leak blocking,
SCDynamicStore PrimaryInterface registration, and lossless DNS/IPv6 restoration.
"""

import argparse
import atexit
import csv
import glob
import hashlib
import io
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.request

DAEMON_VERSION = "1.3.0"
SOCK_PATH = "/tmp/vpngate_macos_ctl.sock"
PID_PATH = "/tmp/vpngate_macos_daemon.pid"
APP_SUPPORT_DIR = "/Library/Application Support/VPNGateMac"
RUNTIME_DIR = os.path.join(APP_SUPPORT_DIR, "runtime")
SEED_DIR = os.path.join(APP_SUPPORT_DIR, "softether_seed")
INSTALLED_DAEMON_SCRIPT = os.path.join(APP_SUPPORT_DIR, "vpngate-daemon.py")
LAUNCH_DAEMON_LABEL = "org.vpngate.macos.daemon"
LAUNCH_DAEMON_PLIST = f"/Library/LaunchDaemons/{LAUNCH_DAEMON_LABEL}.plist"
BACKUP_PATH = os.path.join(APP_SUPPORT_DIR, "network_backup.json")
LEASE_PATH = "/tmp/vpngate_macos_lease_vpn.json"
ACCOUNT_NAME = "vpngate_active"
NIC_NAME = "vpn"


def run_cmd(args, timeout=12):
    try:
        proc = subprocess.run(
            args,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            timeout=timeout,
            errors="replace",
        )
        return proc.returncode, proc.stdout
    except subprocess.TimeoutExpired:
        return -1, "Command timed out"
    except Exception as exc:
        return -1, str(exc)


def file_sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fp:
        while True:
            chunk = fp.read(131072)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


class VPNGateDaemon:
    def __init__(self, allowed_uid: int, res_softether_dir: str):
        self.allowed_uid = allowed_uid
        self.res_softether_dir = os.path.abspath(res_softether_dir)
        self.vpnclient_bin = os.path.join(RUNTIME_DIR, "vpnclient")
        self.vpncmd_bin = os.path.join(RUNTIME_DIR, "vpncmd")

        self.lock = threading.RLock()
        self.running = True
        self.generation = 0

        self.engine_ready_event = threading.Event()
        self.engine_init_error = ""

        self.state = "initializing"  # initializing | disconnected | connecting | disconnecting | connected | error
        self.phase = "正在初始化 SSL-VPN 引擎..."
        self.last_error = ""
        self.current_server = None
        self.utun_name = ""
        self.assigned_ip = ""
        self.gateway_ip = ""
        self.cipher = ""
        self.udp_accel = False
        self.tx_bytes = 0
        self.rx_bytes = 0
        self.connected_since = 0.0
        self.public_vpn_ip = ""
        self.exit_ip = ""
        self.exit_country = ""
        self.exit_city = ""
        self.logs = []

        self.has_baseline = False
        self.phys_gw = ""
        self.phys_iface = ""
        self.primary_service = ""
        self.saved_dns = None  # list[str] or ["Empty"]
        self.restore_ipv6_auto = False
        self.pinned_hosts = set()

    def log(self, msg: str):
        ts = time.strftime("%H:%M:%S")
        entry = f"[{ts}] {msg}"
        with self.lock:
            self.logs.append(entry)
            if len(self.logs) > 250:
                self.logs = self.logs[-250:]
        sys.stderr.write(entry + "\n")
        sys.stderr.flush()

    def stop_vpnclient_fast(self):
        if os.path.exists(self.vpnclient_bin):
            run_cmd([self.vpnclient_bin, "stop"], timeout=3)
        # Ensure any lingering runtime vpnclient execsvc exits promptly
        for pid_file in glob.glob(os.path.join(RUNTIME_DIR, ".pid_*")):
            try:
                pid = int(open(pid_file, "r").read().strip())
                if pid > 1:
                    os.kill(pid, signal.SIGTERM)
            except Exception:
                pass
        time.sleep(0.35)
        for pid_file in glob.glob(os.path.join(RUNTIME_DIR, ".pid_*")):
            try:
                pid = int(open(pid_file, "r").read().strip())
                if pid > 1:
                    os.kill(pid, 0)
                    os.kill(pid, signal.SIGKILL)
            except Exception:
                pass

    def recover_stale_network_if_needed(self):
        """If a previous session crashed with routes or DNS modified, restore cleanly."""
        run_cmd(["/sbin/route", "-n", "delete", "-net", "0.0.0.0/1"], timeout=4)
        run_cmd(["/sbin/route", "-n", "delete", "-net", "128.0.0.0/1"], timeout=4)
        run_cmd(["/sbin/route", "-n", "delete", "-inet6", "2000::/3"], timeout=4)
        self.clear_scutil_vpn_service()
        if os.path.exists(BACKUP_PATH):
            try:
                with open(BACKUP_PATH, "r", encoding="utf-8") as fp:
                    data = json.load(fp)
                for h in data.get("pinned_hosts", []):
                    run_cmd(["/sbin/route", "-n", "delete", "-host", h], timeout=4)
                svc = data.get("primary_service", "")
                saved_dns = data.get("saved_dns")
                if svc and saved_dns:
                    run_cmd(["/usr/sbin/networksetup", "-setdnsservers", svc] + saved_dns, timeout=4)
                if svc and data.get("restore_ipv6_auto"):
                    run_cmd(["/usr/sbin/networksetup", "-setv6automatic", svc], timeout=4)
                os.unlink(BACKUP_PATH)
                self.log("已自动恢复上次未正常退出的网络路由、IPv6 与 DNS 配置")
            except Exception as exc:
                self.log(f"恢复旧网络备份时提示: {exc}")

    def stage_runtime_binaries(self):
        os.makedirs(RUNTIME_DIR, mode=0o755, exist_ok=True)
        files_to_stage = []
        for fname in ("vpnclient", "vpncmd", "hamcore.se2"):
            src = os.path.join(self.res_softether_dir, fname)
            dst = os.path.join(RUNTIME_DIR, fname)
            if not os.path.exists(src):
                raise RuntimeError(f"缺少核心组件: {src}")
            changed = (not os.path.exists(dst)) or (os.path.getsize(src) != os.path.getsize(dst))
            if not changed:
                changed = file_sha256(src) != file_sha256(dst)
            if changed:
                files_to_stage.append((src, dst, fname in ("vpnclient", "vpncmd")))

        if files_to_stage:
            self.log(f"检测到 {len(files_to_stage)} 个核心组件更新，正在安全更新运行时文件...")
            self.stop_vpnclient_fast()
            for src, dst, is_exec in files_to_stage:
                tmp_dst = dst + ".tmp"
                shutil.copy2(src, tmp_dst)
                os.chmod(tmp_dst, 0o755 if is_exec else 0o644)
                os.replace(tmp_dst, dst)

        src_mods = os.path.join(self.res_softether_dir, "ossl-modules")
        dst_mods = os.path.join(RUNTIME_DIR, "ossl-modules")
        if os.path.isdir(src_mods):
            os.makedirs(dst_mods, mode=0o755, exist_ok=True)
            for mod_file in os.listdir(src_mods):
                s_mod = os.path.join(src_mods, mod_file)
                d_mod = os.path.join(dst_mods, mod_file)
                if os.path.isfile(s_mod):
                    if (not os.path.exists(d_mod)) or (file_sha256(s_mod) != file_sha256(d_mod)):
                        shutil.copy2(s_mod, d_mod)
                        os.chmod(d_mod, 0o755)
            os.environ["OPENSSL_MODULES"] = dst_mods

    def ensure_vpnclient_started(self):
        rc, out = self.vpncmd(["NicList"], timeout=4)
        if rc != 0:
            self.log("正在启动内置 SoftEther SSL-VPN 引擎 (arm64 + utun)...")
            run_cmd([self.vpnclient_bin, "start"], timeout=8)
            for _ in range(20):
                time.sleep(0.25)
                rc, out = self.vpncmd(["NicList"], timeout=4)
                if rc == 0:
                    break
            if rc != 0:
                raise RuntimeError(f"无法启动 vpnclient 服务: {out.strip()}")

        rc, out = self.vpncmd(["NicList"], timeout=5, csv_mode=True)
        has_nic = False
        for line in out.splitlines():
            if line.startswith(f"{NIC_NAME},"):
                has_nic = True
                break
        if not has_nic:
            self.log(f"正在创建 macOS 原生 utun 虚拟网卡 ({NIC_NAME})...")
            rc, out = self.vpncmd(["NicCreate", NIC_NAME], timeout=6)
            if rc != 0 and "already exists" not in out.lower() and "code: 31" not in out.lower():
                raise RuntimeError(f"创建虚拟网卡失败: {out.strip()}")
        self.vpncmd(["NicEnable", NIC_NAME], timeout=5)

    def _boot_engine_worker(self):
        try:
            self.recover_stale_network_if_needed()
            self.stage_runtime_binaries()
            self.ensure_vpnclient_started()
            with self.lock:
                if self.state == "initializing":
                    self.state = "disconnected"
                    self.phase = "未连接"
            self.log("SoftEther SSL-VPN 引擎初始化完成，随时可以连接节点")
        except Exception as exc:
            self.engine_init_error = str(exc)
            self.log(f"引擎初始化失败: {exc}")
            with self.lock:
                self.state = "error"
                self.phase = "引擎初始化失败"
                self.last_error = str(exc)
        finally:
            self.engine_ready_event.set()

    def vpncmd(self, cmd_tokens, timeout=10, csv_mode=False):
        args = [self.vpncmd_bin]
        if csv_mode:
            args.append("/CSV")
        args += ["/CLIENT", "localhost", "/CMD"] + list(cmd_tokens)
        return run_cmd(args, timeout=timeout)

    def detect_physical_network(self):
        """Find physical default IPv4 gateway, interface, macOS Network Service name, DNS & IPv6 mode."""
        gw = ""
        iface = ""

        # 1. Try scutil State:/Network/Global/IPv4
        try:
            proc = subprocess.run(
                ["/usr/sbin/scutil"],
                input="show State:/Network/Global/IPv4\n",
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                timeout=4,
            )
            if proc.returncode == 0:
                m_gw = re.search(r"Router\s*:\s*([0-9.]+)", proc.stdout)
                m_if = re.search(r"PrimaryInterface\s*:\s*(\S+)", proc.stdout)
                if m_gw and m_if and not m_if.group(1).startswith("utun"):
                    gw = m_gw.group(1)
                    iface = m_if.group(1)
        except Exception:
            pass

        # 2. Fallback to netstat -rn -f inet (always preserves non-utun default route)
        if not gw or not iface:
            rc, out = run_cmd(["/usr/sbin/netstat", "-rn", "-f", "inet"], timeout=5)
            if rc == 0:
                for line in out.splitlines():
                    parts = line.split()
                    if len(parts) >= 4 and parts[0] == "default":
                        cand_gw, cand_if = parts[1], parts[-1]
                        if not cand_if.startswith("utun") and re.match(r"^\d+\.\d+\.\d+\.\d+$", cand_gw):
                            gw = cand_gw
                            iface = cand_if
                            break

        # 3. Fallback to route -n get default
        if not gw or not iface:
            rc, out = run_cmd(["/sbin/route", "-n", "get", "default"], timeout=4)
            if rc == 0:
                m_gw = re.search(r"gateway:\s*([0-9.]+)", out)
                m_if = re.search(r"interface:\s*(\S+)", out)
                if m_gw and m_if and not m_if.group(1).startswith("utun"):
                    gw = m_gw.group(1)
                    iface = m_if.group(1)

        if not gw:
            raise RuntimeError("未能检测到当前物理网络默认网关，请确认 Wi-Fi 或以太网已连接。")

        # Map interface (e.g., en0) -> Network Service name (e.g., Wi-Fi)
        service_name = ""
        rc, out = run_cmd(["/usr/sbin/networksetup", "-listnetworkserviceorder"], timeout=5)
        if rc == 0 and iface:
            current_svc = ""
            for line in out.splitlines():
                m_svc = re.match(r"^\(\d+\)\s+(.+)$", line.strip())
                if m_svc:
                    current_svc = m_svc.group(1).strip()
                elif f"Device: {iface})" in line or f"Device: {iface}," in line:
                    service_name = current_svc
                    break

        saved_dns = ["Empty"]
        ipv6_was_enabled = True
        if service_name:
            rc, dns_out = run_cmd(["/usr/sbin/networksetup", "-getdnsservers", service_name], timeout=4)
            if rc == 0:
                if "aren't any DNS Servers" in dns_out or "There aren" in dns_out:
                    saved_dns = ["Empty"]
                else:
                    ips = [ln.strip() for ln in dns_out.splitlines() if re.match(r"^[0-9a-fA-F:.]+$", ln.strip())]
                    saved_dns = ips if ips else ["Empty"]
            rc6, info_out = run_cmd(["/usr/sbin/networksetup", "-getinfo", service_name], timeout=4)
            if rc6 == 0 and "IPv6: Off" in info_out:
                ipv6_was_enabled = False

        return gw, iface, service_name, saved_dns, ipv6_was_enabled

    def save_backup_file(self):
        try:
            os.makedirs(APP_SUPPORT_DIR, mode=0o755, exist_ok=True)
            payload = {
                "phys_gw": self.phys_gw,
                "phys_iface": self.phys_iface,
                "primary_service": self.primary_service,
                "saved_dns": self.saved_dns,
                "restore_ipv6_auto": self.restore_ipv6_auto,
                "pinned_hosts": list(self.pinned_hosts),
            }
            with open(BACKUP_PATH, "w", encoding="utf-8") as fp:
                json.dump(payload, fp, indent=2)
        except Exception as exc:
            self.log(f"保存网络快照失败: {exc}")

    def pin_server_host_route(self, ip_addr: str):
        if not ip_addr or not self.phys_gw:
            return
        if not re.match(r"^\d+\.\d+\.\d+\.\d+$", ip_addr):
            return
        with self.lock:
            if ip_addr in self.pinned_hosts:
                return
            self.pinned_hosts.add(ip_addr)
            self.save_backup_file()
        run_cmd(["/sbin/route", "-n", "delete", "-host", ip_addr], timeout=4)
        run_cmd(["/sbin/route", "-n", "add", "-host", ip_addr, self.phys_gw], timeout=4)

    def register_scutil_vpn_service(self, utun: str, vip: str, vgw: str, dns_servers):
        dns_str = " ".join(dns_servers)
        scutil_script = (
            "d.init\n"
            f"d.add InterfaceName {utun}\n"
            f"d.add Addresses * {vip}\n"
            f"d.add DestAddresses * {vgw}\n"
            f"d.add Router {vgw}\n"
            "d.add OverridePrimary # 1\n"
            "set State:/Network/Service/vpngate_macos/IPv4\n"
            "set Setup:/Network/Service/vpngate_macos/IPv4\n"
            "d.init\n"
            f"d.add ServerAddresses * {dns_str}\n"
            "set State:/Network/Service/vpngate_macos/DNS\n"
            "set Setup:/Network/Service/vpngate_macos/DNS\n"
        )
        try:
            subprocess.run(
                ["/usr/sbin/scutil"],
                input=scutil_script,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                timeout=4,
            )
        except Exception:
            pass

    def clear_scutil_vpn_service(self):
        scutil_script = (
            "remove State:/Network/Service/vpngate_macos/IPv4\n"
            "remove Setup:/Network/Service/vpngate_macos/IPv4\n"
            "remove State:/Network/Service/vpngate_macos/DNS\n"
            "remove Setup:/Network/Service/vpngate_macos/DNS\n"
        )
        try:
            subprocess.run(
                ["/usr/sbin/scutil"],
                input=scutil_script,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                timeout=4,
            )
        except Exception:
            pass

    def _probe_dns_server(self, dns_ip: str, timeout=1.3) -> bool:
        """Send a minimal DNS A query for example.com to verify tunnel DNS server responsiveness."""
        if not dns_ip or dns_ip == "0.0.0.0" or not re.match(r"^\d+\.\d+\.\d+\.\d+$", dns_ip):
            return False
        query = b"\x56\x50\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01"
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        try:
            sock.sendto(query, (dns_ip, 53))
            resp, _ = sock.recvfrom(512)
            return len(resp) >= 12 and resp[:2] == b"\x56\x50"
        except Exception:
            return False
        finally:
            sock.close()

    def select_tunnel_dns_servers(self, lease_data: dict, vgw: str):
        """Prefer the VPN node's own local/ISP DNS from DHCP (zero public-DNS mismatch), with fallback."""
        public_anycast = {"1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9"}
        candidates = []
        for ip_cand in (lease_data.get("dns1", ""), vgw, lease_data.get("dns2", "")):
            ip_cand = (ip_cand or "").strip()
            if ip_cand and ip_cand != "0.0.0.0" and ip_cand not in public_anycast and ip_cand not in candidates:
                candidates.append(ip_cand)

        for cand in candidates:
            if self._probe_dns_server(cand, timeout=1.3):
                self.log(f"已启用节点本地原生 DNS ({cand})，DNS 出口与节点 ISP 完全一致")
                return [cand]

        # If DHCP explicitly provided a working DNS (even public), check dns1 before hardcoded fallback
        d1 = (lease_data.get("dns1") or "").strip()
        if d1 in public_anycast and self._probe_dns_server(d1, timeout=1.2):
            return [d1]

        self.log("节点内网未开启本地 DNS 转发，自动回退至加密隧道内公共 DNS (1.1.1.1)")
        return ["1.1.1.1", "8.8.8.8"]

    def apply_dns_override(self, dns_servers):
        if self.primary_service:
            run_cmd(["/usr/sbin/networksetup", "-setdnsservers", self.primary_service] + list(dns_servers), timeout=4)
        run_cmd(["/usr/bin/dscacheutil", "-flushcache"], timeout=3)
        run_cmd(["/usr/bin/killall", "-HUP", "mDNSResponder"], timeout=3)

    def cleanup_tunnel_network(self, disconnect_account=True, restore_baseline=True):
        if disconnect_account:
            self.vpncmd(["AccountDisconnect", ACCOUNT_NAME], timeout=5)

        run_cmd(["/sbin/route", "-n", "delete", "-net", "0.0.0.0/1"], timeout=4)
        run_cmd(["/sbin/route", "-n", "delete", "-net", "128.0.0.0/1"], timeout=4)
        self.clear_scutil_vpn_service()

        with self.lock:
            hosts = list(self.pinned_hosts)
            self.pinned_hosts.clear()
            utun = self.utun_name
            svc = self.primary_service
            saved_dns = self.saved_dns
            restore_v6 = self.restore_ipv6_auto
            self.utun_name = ""
            self.assigned_ip = ""
            self.gateway_ip = ""
            self.cipher = ""
            self.udp_accel = False
            self.tx_bytes = 0
            self.rx_bytes = 0
            self.connected_since = 0.0
            self.public_vpn_ip = ""
            self.exit_ip = ""
            self.exit_country = ""
            self.exit_city = ""
            if restore_baseline:
                self.restore_ipv6_auto = False
                self.has_baseline = False

        for h in hosts:
            run_cmd(["/sbin/route", "-n", "delete", "-host", h], timeout=4)

        if utun:
            run_cmd(["/sbin/ifconfig", utun, "inet", "0.0.0.0", "0.0.0.0", "down"], timeout=4)

        if restore_baseline:
            run_cmd(["/sbin/route", "-n", "delete", "-inet6", "2000::/3"], timeout=4)
            if svc and restore_v6:
                run_cmd(["/usr/sbin/networksetup", "-setv6automatic", svc], timeout=4)
            if svc and saved_dns:
                run_cmd(["/usr/sbin/networksetup", "-setdnsservers", svc] + list(saved_dns), timeout=4)
                run_cmd(["/usr/bin/dscacheutil", "-flushcache"], timeout=3)
                run_cmd(["/usr/bin/killall", "-HUP", "mDNSResponder"], timeout=3)

        for p in (LEASE_PATH, LEASE_PATH + ".tmp"):
            try:
                if os.path.exists(p):
                    os.unlink(p)
            except Exception:
                pass
        if restore_baseline:
            try:
                if os.path.exists(BACKUP_PATH):
                    os.unlink(BACKUP_PATH)
            except Exception:
                pass

    def parse_account_status(self):
        rc, out = self.vpncmd(["AccountStatusGet", ACCOUNT_NAME], timeout=5, csv_mode=True)
        if rc != 0:
            if "Error code: 35" in out or "not connected" in out.lower():
                return {"active": False, "raw": out}
            return {"active": None, "raw": out}

        kv = {}
        reader = csv.reader(io.StringIO(out))
        for row in reader:
            if len(row) >= 2:
                kv[row[0].strip()] = row[1].strip()

        def parse_bytes(val):
            digits = re.sub(r"[^0-9]", "", val or "")
            return int(digits) if digits else 0

        enc_raw = kv.get("Encryption", "") or kv.get("Encryption Algorithm Name", "")
        m_alg = re.search(r"Algorithm:\s*([^)\s]+)", enc_raw)
        cipher = m_alg.group(1) if m_alg else (enc_raw if "Disabled" not in enc_raw else "")

        return {
            "active": True,
            "session_status": kv.get("Session Status", ""),
            "server_name": kv.get("Server Name", ""),
            "cipher": cipher,
            "udp_accel": "yes" in kv.get("UDP Acceleration is Active", "").lower(),
            "tx_bytes": parse_bytes(kv.get("Outgoing Data Size", "0")),
            "rx_bytes": parse_bytes(kv.get("Incoming Data Size", "0")),
        }

    def _probe_exit_ip_async(self, my_gen: int):
        try:
            req = urllib.request.Request(
                "http://ip-api.com/json?fields=status,country,countryCode,city,query",
                headers={"User-Agent": "VPNGateMac/1.1"},
            )
            with urllib.request.urlopen(req, timeout=7) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="replace"))
            if data.get("status") == "success":
                with self.lock:
                    if self.generation == my_gen and self.state == "connected":
                        self.exit_ip = data.get("query", "")
                        self.exit_country = data.get("country", "")
                        self.exit_city = data.get("city", "")
                        self.log(f"公网出口验证通过: {self.exit_ip} ({self.exit_country} · {self.exit_city})")
        except Exception as exc:
            self.log(f"出口 IP 检测提示: {exc}")

    def start_connect(self, params: dict):
        with self.lock:
            self.generation += 1
            my_gen = self.generation
            was_active = self.state in ("connected", "connecting")
            self.state = "connecting"
            self.phase = "正在初始化连接环境..."
            self.last_error = ""
            self.exit_ip = ""
            self.exit_country = ""
            self.exit_city = ""
            self.current_server = {
                "host": params.get("host", ""),
                "ip": params.get("ip", ""),
                "port": int(params.get("port", 443)),
                "country": params.get("country", ""),
                "hub": params.get("hub", "VPNGATE") or "VPNGATE",
                "username": params.get("username", "vpn") or "vpn",
            }

        t = threading.Thread(
            target=self._connect_worker,
            args=(my_gen, params, was_active),
            daemon=True,
        )
        t.start()
        return {"ok": True, "state": "connecting"}

    def _is_cancelled(self, my_gen: int) -> bool:
        with self.lock:
            return (not self.running) or (self.generation != my_gen)

    def _fail_connect(self, my_gen: int, message: str):
        if self._is_cancelled(my_gen):
            return
        self.log(f"连接失败: {message}")
        self.cleanup_tunnel_network(disconnect_account=True, restore_baseline=True)
        with self.lock:
            if self.generation == my_gen:
                self.state = "error"
                self.phase = "连接失败"
                self.last_error = message

    def _connect_worker(self, my_gen: int, params: dict, was_active: bool):
        try:
            if not self.engine_ready_event.is_set():
                with self.lock:
                    if self.generation == my_gen:
                        self.phase = "正在等待 SoftEther 内核引擎就绪..."
                self.engine_ready_event.wait(timeout=20.0)
                if self.engine_init_error:
                    self._fail_connect(my_gen, f"引擎启动失败: {self.engine_init_error}")
                    return

            if self._is_cancelled(my_gen):
                return

            if was_active:
                self.log("正在无缝切换节点（清理旧隧道路由）...")
                self.cleanup_tunnel_network(disconnect_account=True, restore_baseline=False)
                time.sleep(0.15)

            if self._is_cancelled(my_gen):
                return

            self.ensure_vpnclient_started()

            if not self.has_baseline:
                gw, iface, svc, saved_dns, ipv6_was_enabled = self.detect_physical_network()
                with self.lock:
                    if self.generation != my_gen:
                        return
                    self.phys_gw = gw
                    self.phys_iface = iface
                    self.primary_service = svc
                    self.saved_dns = saved_dns
                    self.restore_ipv6_auto = ipv6_was_enabled
                    self.has_baseline = True
                    self.save_backup_file()

                # Disable physical IPv6 once while entering VPN session so Safari/Chrome never leak ISP IPv6
                if svc and ipv6_was_enabled:
                    run_cmd(["/usr/sbin/networksetup", "-setv6off", svc], timeout=4)

            with self.lock:
                if self.generation != my_gen:
                    return
                self.phase = "正在解析节点地址并锁定物理路由..."

            host = (params.get("host") or "").strip()
            ip_str = (params.get("ip") or "").strip()
            port = int(params.get("port") or 443)
            hub = (params.get("hub") or "VPNGATE").strip()
            username = (params.get("username") or "vpn").strip()
            password = params.get("password") or ""
            auth_type = (params.get("auth_type") or "anonymous").strip().lower()

            target_addr = ip_str if re.match(r"^\d+\.\d+\.\d+\.\d+$", ip_str) else host
            if not target_addr:
                self._fail_connect(my_gen, "服务器地址为空")
                return

            resolved_ip = ip_str
            if not re.match(r"^\d+\.\d+\.\d+\.\d+$", resolved_ip):
                try:
                    resolved_ip = socket.gethostbyname(target_addr)
                except Exception as exc:
                    self._fail_connect(my_gen, f"DNS 无法解析节点域名 {target_addr}: {exc}")
                    return

            self.pin_server_host_route(resolved_ip)
            connect_endpoint = resolved_ip

            if self._is_cancelled(my_gen):
                return

            with self.lock:
                self.phase = f"正在向 {connect_endpoint}:{port} 发起 SSL-VPN 握手..."
            self.log(f"开始连接 SSL-VPN 节点: {host or resolved_ip} ({connect_endpoint}:{port}, Hub={hub})")

            for p in (LEASE_PATH, LEASE_PATH + ".tmp"):
                if os.path.exists(p):
                    os.unlink(p)

            self.vpncmd(["AccountDisconnect", ACCOUNT_NAME], timeout=4)
            self.vpncmd(["AccountDelete", ACCOUNT_NAME], timeout=4)

            rc, out = self.vpncmd(
                [
                    "AccountCreate",
                    ACCOUNT_NAME,
                    f"/SERVER:{connect_endpoint}:{port}",
                    f"/HUB:{hub}",
                    f"/USERNAME:{username}",
                    f"/NICNAME:{NIC_NAME}",
                ],
                timeout=6,
            )
            if rc != 0:
                self._fail_connect(my_gen, f"创建 SSL-VPN 账户配置失败: {out.strip()}")
                return

            if auth_type == "password" and password:
                self.vpncmd(
                    ["AccountPasswordSet", ACCOUNT_NAME, f"/PASSWORD:{password}", "/TYPE:standard"],
                    timeout=5,
                )
            else:
                self.vpncmd(["AccountAnonymousSet", ACCOUNT_NAME], timeout=5)

            self.vpncmd(["AccountServerCertDisable", ACCOUNT_NAME], timeout=5)
            self.vpncmd(
                [
                    "AccountDetailSet",
                    ACCOUNT_NAME,
                    "/MAXTCP:1",
                    "/INTERVAL:1",
                    "/TTL:0",
                    "/HALF:no",
                    "/BRIDGE:no",
                    "/MONITOR:no",
                    "/NOTRACK:yes",
                    "/NOQOS:no",
                ],
                timeout=5,
            )
            self.vpncmd(["AccountRetrySet", ACCOUNT_NAME, "/NUM:0", "/INTERVAL:5"], timeout=5)

            rc, out = self.vpncmd(["AccountConnect", ACCOUNT_NAME], timeout=6)
            if rc != 0:
                self._fail_connect(my_gen, f"启动 SSL-VPN 连接失败: {out.strip()}")
                return

            # Poll for SSL-VPN handshake + DHCP lease on utun
            start_ts = time.time()
            saw_active = False
            handshake_established = False
            lease_data = None

            while time.time() - start_ts < 20.0:
                if self._is_cancelled(my_gen):
                    return

                st = self.parse_account_status()
                if st.get("active") is True:
                    saw_active = True
                    srv_name = st.get("server_name", "")
                    if re.match(r"^\d+\.\d+\.\d+\.\d+$", srv_name):
                        self.pin_server_host_route(srv_name)
                    sess_str = st.get("session_status", "")
                    if "Completed" in sess_str or "Established" in sess_str:
                        if not handshake_established:
                            handshake_established = True
                            ciph = st.get("cipher") or "TLS"
                            self.log(f"SSL-VPN 隧道握手成功 ({ciph})，正在获取 DHCP 地址...")
                        with self.lock:
                            if self.generation == my_gen:
                                self.cipher = st.get("cipher") or "TLS"
                                self.udp_accel = bool(st.get("udp_accel"))
                                self.phase = "SSL-VPN 握手成功，正在等待虚拟集线器分配 IP..."
                    elif sess_str and not handshake_established:
                        with self.lock:
                            if self.generation == my_gen:
                                self.phase = f"正在建立 SSL-VPN 连接 ({sess_str})..."
                elif st.get("active") is False and (saw_active or (time.time() - start_ts) > 2.5):
                    self._fail_connect(
                        my_gen,
                        "远端节点拒绝或 SSL-VPN 握手失败（该志愿者节点可能已下线或会话已满），请点击其他节点重试。",
                    )
                    return

                if os.path.exists(LEASE_PATH):
                    try:
                        with open(LEASE_PATH, "r", encoding="utf-8") as fp:
                            cand = json.load(fp)
                        if cand.get("ready") and cand.get("ip") and cand.get("utun"):
                            lease_data = cand
                            break
                    except Exception:
                        pass

                time.sleep(0.30)

            if not lease_data:
                if handshake_established:
                    self._fail_connect(my_gen, "SSL-VPN 握手已建立，但虚拟集线器未在超时时间内返回 DHCP IP，请换一个节点重试。")
                else:
                    self._fail_connect(my_gen, "连接节点超时（20 秒未完成握手），建议先点「本机实测延迟」选择延迟最低的节点。")
                return

            if self._is_cancelled(my_gen):
                return

            utun = lease_data["utun"]
            vip = lease_data["ip"]
            vgw = lease_data["gw"]

            with self.lock:
                if self.generation != my_gen:
                    return
                self.utun_name = utun
                self.assigned_ip = vip
                self.gateway_ip = vgw
                self.phase = f"已获取内网 IP {vip} ({utun})，正在配置全局路由与防泄漏 DNS..."

            self.vpncmd(["AccountRetrySet", ACCOUNT_NAME, "/NUM:3", "/INTERVAL:5"], timeout=4)

            rc, out = run_cmd(
                ["/sbin/ifconfig", utun, "inet", vip, vgw, "netmask", "255.255.255.255", "mtu", "1500", "up"],
                timeout=5,
            )
            if rc != 0:
                self._fail_connect(my_gen, f"配置 {utun} 网卡地址失败: {out.strip()}")
                return

            run_cmd(["/sbin/route", "-n", "add", "-host", vgw, "-interface", utun], timeout=4)
            run_cmd(["/sbin/route", "-n", "delete", "-net", "0.0.0.0/1"], timeout=4)
            run_cmd(["/sbin/route", "-n", "delete", "-net", "128.0.0.0/1"], timeout=4)
            rc1, out1 = run_cmd(["/sbin/route", "-n", "add", "-net", "0.0.0.0/1", vgw], timeout=4)
            rc2, out2 = run_cmd(["/sbin/route", "-n", "add", "-net", "128.0.0.0/1", vgw], timeout=4)
            if rc1 != 0 or rc2 != 0:
                self._fail_connect(my_gen, f"添加系统全局路由失败: {out1} {out2}")
                return

            # Block global IPv6 egress while IPv4 SSL-VPN is active
            run_cmd(["/sbin/route", "-n", "delete", "-inet6", "2000::/3"], timeout=4)
            run_cmd(["/sbin/route", "-n", "add", "-inet6", "2000::/3", "::1", "-reject"], timeout=4)

            # Prefer node's local ISP DNS via DHCP/SecureNAT forwarder (with fast responsiveness check)
            chosen_dns = self.select_tunnel_dns_servers(lease_data, vgw)

            # Register utun as macOS primary IPv4 service in SCDynamicStore for Safari/Chrome/Network.framework
            self.register_scutil_vpn_service(utun, vip, vgw, chosen_dns)

            # Override DNS to chosen tunnel DNS & flush mDNSResponder
            self.apply_dns_override(chosen_dns)

            st = self.parse_account_status()
            with self.lock:
                if self.generation != my_gen:
                    return
                self.state = "connected"
                self.phase = "已连接 (SSL-VPN 全局代理中)"
                self.connected_since = time.time()
                if st.get("active"):
                    self.cipher = st.get("cipher") or self.cipher or "TLS"
                    self.udp_accel = bool(st.get("udp_accel", self.udp_accel))
                    self.tx_bytes = st.get("tx_bytes", 0)
                    self.rx_bytes = st.get("rx_bytes", 0)
                self.public_vpn_ip = connect_endpoint

            self.log(f"SSL-VPN 连接就绪! 接口={utun}, 内网IP={vip}, 网关={vgw}, 加密={self.cipher or 'TLS'}")
            threading.Thread(target=self._probe_exit_ip_async, args=(my_gen,), daemon=True).start()

        except Exception as exc:
            self._fail_connect(my_gen, str(exc))

    def disconnect(self):
        with self.lock:
            self.generation += 1
            self.state = "disconnecting"
            self.phase = "正在断开 SSL-VPN 并恢复本地网络..."
            self.last_error = ""

        self.log("正在断开当前 SSL-VPN 连接...")
        self.cleanup_tunnel_network(disconnect_account=True, restore_baseline=True)

        with self.lock:
            self.state = "disconnected"
            self.phase = "未连接"
            self.current_server = None
        self.log("已断开连接并恢复本地默认路由、IPv6 与 DNS")
        return {"ok": True, "state": "disconnected"}

    def get_status(self):
        with self.lock:
            return {
                "ok": True,
                "version": DAEMON_VERSION,
                "state": self.state,
                "phase": self.phase,
                "error": self.last_error,
                "server": self.current_server,
                "utun": self.utun_name,
                "assigned_ip": self.assigned_ip,
                "gateway_ip": self.gateway_ip,
                "cipher": self.cipher,
                "udp_accel": self.udp_accel,
                "tx_bytes": self.tx_bytes,
                "rx_bytes": self.rx_bytes,
                "connected_since": self.connected_since,
                "public_vpn_ip": self.public_vpn_ip,
                "exit_ip": self.exit_ip,
                "exit_country": self.exit_country,
                "exit_city": self.exit_city,
                "logs": list(self.logs[-80:]),
            }

    def watchdog_loop(self):
        while self.running:
            time.sleep(3.0)
            with self.lock:
                is_conn = self.state == "connected"
                cur_gen = self.generation
            if not is_conn:
                continue

            st = self.parse_account_status()
            if st.get("active") is True:
                srv_name = st.get("server_name", "")
                if re.match(r"^\d+\.\d+\.\d+\.\d+$", srv_name):
                    self.pin_server_host_route(srv_name)
                with self.lock:
                    if self.state == "connected" and self.generation == cur_gen:
                        self.tx_bytes = st.get("tx_bytes", self.tx_bytes)
                        self.rx_bytes = st.get("rx_bytes", self.rx_bytes)
                        if st.get("cipher"):
                            self.cipher = st["cipher"]
                        self.udp_accel = bool(st.get("udp_accel", self.udp_accel))
            elif st.get("active") is False:
                self.log("检测到远端 SSL-VPN 会话已中断，正在自动恢复系统路由与 DNS...")
                self.cleanup_tunnel_network(disconnect_account=False, restore_baseline=True)
                with self.lock:
                    if self.generation == cur_gen:
                        self.state = "error"
                        self.phase = "连接已中断"
                        self.last_error = "远端 VPN 节点已断开会话，系统网络、IPv6 与 DNS 已自动恢复。"

    def shutdown(self):
        if not self.running:
            return
        self.running = False
        self.log("正在关闭守护进程并清理资源...")
        try:
            self.cleanup_tunnel_network(disconnect_account=True, restore_baseline=True)
        except Exception:
            pass
        try:
            self.stop_vpnclient_fast()
        except Exception:
            pass
        for p in (SOCK_PATH, PID_PATH):
            try:
                if os.path.exists(p):
                    os.unlink(p)
            except Exception:
                pass

    def handle_client(self, conn: socket.socket):
        try:
            data = b""
            while len(data) < 65536:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                data += chunk
                if b"\n" in data:
                    break
            if not data:
                return
            req = json.loads(data.decode("utf-8", errors="replace").strip())
            cmd = req.get("cmd", "status")
            if cmd == "status":
                resp = self.get_status()
            elif cmd == "connect":
                resp = self.start_connect(req)
            elif cmd == "disconnect":
                resp = self.disconnect()
            elif cmd == "check_ip":
                with self.lock:
                    cur_gen = self.generation
                    is_conn = self.state == "connected"
                if is_conn:
                    threading.Thread(target=self._probe_exit_ip_async, args=(cur_gen,), daemon=True).start()
                resp = self.get_status()
            elif cmd == "shutdown":
                resp = {"ok": True, "state": "shutting_down"}
                conn.sendall((json.dumps(resp, ensure_ascii=False) + "\n").encode("utf-8"))
                conn.close()
                self.shutdown()
                os._exit(0)
            else:
                resp = {"ok": False, "error": f"Unknown command: {cmd}"}
            conn.sendall((json.dumps(resp, ensure_ascii=False) + "\n").encode("utf-8"))
        except Exception as exc:
            try:
                err_resp = {"ok": False, "error": str(exc)}
                conn.sendall((json.dumps(err_resp, ensure_ascii=False) + "\n").encode("utf-8"))
            except Exception:
                pass
        finally:
            try:
                conn.close()
            except Exception:
                pass

    def serve(self):
        if os.path.exists(PID_PATH):
            try:
                old_pid = int(open(PID_PATH, "r").read().strip())
                if old_pid != os.getpid():
                    os.kill(old_pid, signal.SIGTERM)
                    time.sleep(0.35)
            except Exception:
                pass

        if os.path.exists(SOCK_PATH):
            try:
                os.unlink(SOCK_PATH)
            except Exception:
                pass

        with open(PID_PATH, "w") as fp:
            fp.write(str(os.getpid()))

        # Bind Unix control socket IMMEDIATELY (<50ms) before engine staging/startup so GUI never times out!
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(SOCK_PATH)
        os.chown(SOCK_PATH, self.allowed_uid, 0)
        os.chmod(SOCK_PATH, 0o600)
        srv.listen(16)
        srv.settimeout(1.0)

        atexit.register(self.shutdown)
        for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
            signal.signal(sig, lambda _s, _f: (self.shutdown(), sys.exit(0)))

        threading.Thread(target=self._boot_engine_worker, daemon=True).start()
        threading.Thread(target=self.watchdog_loop, daemon=True).start()

        self.log(f"VPNGate Mac 特权守护服务 v{DAEMON_VERSION} 已就绪 (PID={os.getpid()}, UID={self.allowed_uid})")

        while self.running:
            try:
                conn, _ = srv.accept()
                threading.Thread(target=self.handle_client, args=(conn,), daemon=True).start()
            except socket.timeout:
                continue
            except Exception as exc:
                if self.running:
                    self.log(f"Socket accept error: {exc}")
                    time.sleep(0.2)


def daemonize_process(log_path="/tmp/vpngate_daemon_boot.log"):
    """Standard POSIX double-fork daemonization safe under macOS osascript/authtrampoline (no tty needed)."""
    pid = os.fork()
    if pid > 0:
        os._exit(0)
    os.setsid()
    pid2 = os.fork()
    if pid2 > 0:
        os._exit(0)

    os.chdir("/")
    os.umask(0o022)
    sys.stdout.flush()
    sys.stderr.flush()

    devnull_fd = os.open(os.devnull, os.O_RDONLY)
    log_fd = os.open(log_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
    os.dup2(devnull_fd, 0)
    os.dup2(log_fd, 1)
    os.dup2(log_fd, 2)
    if devnull_fd > 2:
        os.close(devnull_fd)
    if log_fd > 2:
        os.close(log_fd)


def install_launch_daemon(allowed_uid: int, res_softether_dir: str):
    """Install persistent LaunchDaemon so subsequent app launches authenticate with Touch ID or Password via LAContext."""
    os.makedirs(APP_SUPPORT_DIR, mode=0o755, exist_ok=True)
    os.makedirs(SEED_DIR, mode=0o755, exist_ok=True)

    # Copy this daemon script
    this_script = os.path.abspath(__file__)
    if this_script != INSTALLED_DAEMON_SCRIPT:
        tmp_s = INSTALLED_DAEMON_SCRIPT + ".tmp"
        shutil.copy2(this_script, tmp_s)
        os.chmod(tmp_s, 0o755)
        os.replace(tmp_s, INSTALLED_DAEMON_SCRIPT)

    # Copy softether binaries & ossl-modules to persistent seed dir
    src_se = os.path.abspath(res_softether_dir)
    if src_se != SEED_DIR:
        for fname in ("vpnclient", "vpncmd", "hamcore.se2"):
            s_path = os.path.join(src_se, fname)
            d_path = os.path.join(SEED_DIR, fname)
            if os.path.exists(s_path):
                tmp_d = d_path + ".tmp"
                shutil.copy2(s_path, tmp_d)
                os.chmod(tmp_d, 0o755 if fname in ("vpnclient", "vpncmd") else 0o644)
                os.replace(tmp_d, d_path)
        s_mods = os.path.join(src_se, "ossl-modules")
        d_mods = os.path.join(SEED_DIR, "ossl-modules")
        if os.path.isdir(s_mods):
            os.makedirs(d_mods, mode=0o755, exist_ok=True)
            for mf in os.listdir(s_mods):
                sp = os.path.join(s_mods, mf)
                dp = os.path.join(d_mods, mf)
                if os.path.isfile(sp):
                    shutil.copy2(sp, dp)
                    os.chmod(dp, 0o755)

    plist_xml = f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{LAUNCH_DAEMON_LABEL}</string>
    <key>ProgramArguments</key>
    <array>
        <string>/usr/bin/python3</string>
        <string>{INSTALLED_DAEMON_SCRIPT}</string>
        <string>--uid</string>
        <string>{allowed_uid}</string>
        <string>--res-dir</string>
        <string>{SEED_DIR}</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardOutPath</key>
    <string>/tmp/vpngate_daemon_boot.log</string>
    <key>StandardErrorPath</key>
    <string>/tmp/vpngate_daemon_boot.log</string>
</dict>
</plist>
"""
    # Unload any old launchd service or standalone daemon first
    run_cmd(["/bin/launchctl", "bootout", "system", LAUNCH_DAEMON_PLIST], timeout=5)
    if os.path.exists(PID_PATH):
        try:
            old_pid = int(open(PID_PATH, "r").read().strip())
            if old_pid > 1 and old_pid != os.getpid():
                os.kill(old_pid, signal.SIGTERM)
                time.sleep(0.35)
        except Exception:
            pass

    with open(LAUNCH_DAEMON_PLIST, "w", encoding="utf-8") as fp:
        fp.write(plist_xml)
    os.chown(LAUNCH_DAEMON_PLIST, 0, 0)
    os.chmod(LAUNCH_DAEMON_PLIST, 0o644)

    rc, out = run_cmd(["/bin/launchctl", "bootstrap", "system", LAUNCH_DAEMON_PLIST], timeout=8)
    if rc != 0:
        run_cmd(["/bin/launchctl", "load", "-w", LAUNCH_DAEMON_PLIST], timeout=8)
    run_cmd(["/bin/launchctl", "kickstart", "-k", f"system/{LAUNCH_DAEMON_LABEL}"], timeout=6)


def main():
    parser = argparse.ArgumentParser(description="VPNGate Mac Privileged SSL-VPN Daemon")
    parser.add_argument("--uid", type=int, required=True, help="Console user UID allowed to control daemon")
    parser.add_argument("--res-dir", type=str, required=True, help="Directory containing vpnclient, vpncmd, hamcore.se2")
    parser.add_argument("--daemonize", action="store_true", help="Fork into background daemon cleanly without nohup")
    parser.add_argument("--install-service", action="store_true", help="Install and start persistent LaunchDaemon")
    args = parser.parse_args()

    if os.geteuid() != 0:
        sys.stderr.write("vpngate-daemon.py must run as root.\n")
        sys.exit(1)

    if args.install_service:
        install_launch_daemon(allowed_uid=args.uid, res_softether_dir=args.res_dir)
        sys.exit(0)

    if args.daemonize:
        daemonize_process()

    daemon = VPNGateDaemon(allowed_uid=args.uid, res_softether_dir=args.res_dir)
    daemon.serve()


if __name__ == "__main__":
    main()
