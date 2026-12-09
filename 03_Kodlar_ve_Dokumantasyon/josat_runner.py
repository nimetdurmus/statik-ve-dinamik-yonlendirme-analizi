#!/usr/bin/env python3
"""
JOSAT GNS3 + FRRouting Otomasyon Betiği (Aşama 1 & Aşama 2: F1, F2, F3)
- Harici kütüphane gerektirmez (yalnızca Python 3 standart kütüphanesi).
- GNS3 REST API (http://127.0.0.1:3080) ve Telnet soketleri ile çalışır.
- Desteklenen arıza türleri:
    * F1: İki uç shutdown (R1 eth1 + R2 eth1 eş zamanlı shutdown) -> varsayılan 30+60 sn
    * F2: Tek uç shutdown (yalnızca R1 eth1 shutdown; R2 eth1 durumu loglanır) -> varsayılan 30+60 sn
    * F3: Arayüz UP iken iki yönlü %100 paket kaybı (GNS3 uBridge link filtresi;
          R1 ve R2 eth1 UP durumu loglanır) -> varsayılan 30+240 sn (180 sn RIP timer kapsar)

Kullanım örnekleri:
  1) Hızlı F2 veya F3 doğrulama testi (~30-40 sn):
     python josat_runner.py --smoke --failure F2
     python josat_runner.py --smoke --failure F3

  2) 40 deneylik tam koşu (4 protokol x 10 tekrar):
     python josat_runner.py --run --failure F2 --resume
     python josat_runner.py --run --failure F3 --resume

  3) Yalnızca belirli protokolleri çalıştırma (kaldığı yerden devam destekli):
     python josat_runner.py --run --failure F3 --only ospf,ripv2 --resume
"""

import argparse
import ctypes
import json
import os
import random
import socket
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

GNS3_API = "http://127.0.0.1:3080/v2"
DEFAULT_PROJECT = "JOSAT_3Router_v2"
OUTPUT_ROOT = Path("josat_deney_verileri")


# ---------------------------------------------------------------------------
# GNS3 REST API Yardımcıları
# ---------------------------------------------------------------------------
def api_request(method: str, path: str, payload=None, raw_bytes: bool = False):
    url = f"{GNS3_API}{path}"
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Content-Type": "application/json"} if data is not None else {}
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=30) as resp:
        body = resp.read()
        if raw_bytes:
            return body
        return json.loads(body.decode("utf-8")) if body else {}


def get_project_info(project_name: str):
    projects = api_request("GET", "/projects")
    matches = [p for p in projects if p["name"] == project_name]
    if not matches:
        names = [p["name"] for p in projects]
        raise RuntimeError(f"Proje bulunamadı: {project_name}. Mevcut projeler: {names}")
    pid = matches[0]["project_id"]
    nodes = api_request("GET", f"/projects/{pid}/nodes")
    links = api_request("GET", f"/projects/{pid}/links")
    node_map = {n["name"]: n for n in nodes}
    node_id_to_name = {n["node_id"]: n["name"] for n in nodes}

    link_map = {}
    for lk in links:
        n_a = node_id_to_name.get(lk["nodes"][0]["node_id"], "?")
        n_b = node_id_to_name.get(lk["nodes"][1]["node_id"], "?")
        pair = tuple(sorted([n_a, n_b]))
        link_map[pair] = lk["link_id"]

    return pid, node_map, link_map


def start_capture(pid: str, link_id: str, filename: str):
    # Yarım kalan eski yakalama varsa 409 Conflict almamak için önce durdur
    stop_capture(pid, link_id)
    time.sleep(0.15)
    return api_request(
        "POST",
        f"/projects/{pid}/links/{link_id}/start_capture",
        {"capture_file_name": filename, "data_link_type": "DLT_EN10MB"},
    )


def stop_capture(pid: str, link_id: str):
    try:
        return api_request("POST", f"/projects/{pid}/links/{link_id}/stop_capture", {})
    except Exception:
        return {}


def set_link_packet_loss(pid: str, link_id: str, loss_pct: int):
    """F3 sessiz arıza: GNS3 uBridge üzerinden arayüzü kapatmadan iki yönlü paket kaybı uygular."""
    filters = {"packet_loss": [loss_pct]} if loss_pct > 0 else {}
    return api_request("PUT", f"/projects/{pid}/links/{link_id}", {"filters": filters})


def download_capture(pid: str, filename: str, dest_path: Path) -> bool:
    quoted = urllib.parse.quote(filename)
    for _ in range(3):
        for rel in [
            f"/projects/{pid}/files/project-files/captures/{quoted}",
            f"/projects/{pid}/files/captures/{quoted}",
        ]:
            try:
                data = api_request("GET", rel, raw_bytes=True)
                if data and len(data) >= 24:
                    dest_path.write_bytes(data)
                    return True
            except Exception:
                continue
        time.sleep(0.6)
    return False


# ---------------------------------------------------------------------------
# Saf Python Telnet İstemcisi (Python 3.13 / 3.14 uyumlu)
# ---------------------------------------------------------------------------
class SimpleTelnet:
    IAC, DONT, DO, WONT, WILL, SB, SE = 255, 254, 253, 252, 251, 250, 240

    def __init__(self, host: str, port: int, name: str = "", timeout: float = 5.0):
        self.host = host
        self.port = port
        self.name = name
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.sock.settimeout(0.3)
        self.mode = "unknown"
        self._drain(0.6)
        self.send_raw("\n")
        self._drain(0.4)
        self._detect_mode()

    def _strip_iac(self, data: bytes) -> bytes:
        out = bytearray()
        i, n = 0, len(data)
        while i < n:
            b = data[i]
            if b == self.IAC and i + 1 < n:
                cmd = data[i + 1]
                if cmd in (self.DO, self.DONT, self.WILL, self.WONT) and i + 2 < n:
                    opt = data[i + 2]
                    reply = self.WONT if cmd == self.DO else self.DONT
                    try:
                        self.sock.sendall(bytes([self.IAC, reply, opt]))
                    except Exception:
                        pass
                    i += 3
                    continue
                elif cmd == self.SB:
                    i += 2
                    while i < n - 1 and not (data[i] == self.IAC and data[i + 1] == self.SE):
                        i += 1
                    i += 2
                    continue
                else:
                    i += 2
                    continue
            out.append(b)
            i += 1
        return bytes(out)

    def reconnect(self):
        try:
            self.sock.close()
        except Exception:
            pass
        time.sleep(0.5)
        self.sock = socket.create_connection((self.host, self.port), timeout=5.0)
        self.sock.settimeout(0.3)
        self._drain(0.4)

    def send_raw(self, text: str):
        data = text.encode("utf-8")
        try:
            self.sock.sendall(data)
        except OSError:
            self.reconnect()
            self.sock.sendall(data)

    def _drain(self, wait_s: float = 0.4) -> str:
        end = time.time() + wait_s
        chunks = []
        while time.time() < end:
            try:
                data = self.sock.recv(8192)
                if not data:
                    break
                chunks.append(self._strip_iac(data))
            except socket.timeout:
                continue
            except Exception:
                break
        return b"".join(chunks).decode("utf-8", errors="replace")

    def _detect_mode(self):
        self.send_raw("echo __SHELL_CHECK__\n")
        out = self._drain(0.8)
        self.mode = "shell" if ("__SHELL_CHECK__" in out and "Unknown command" not in out) else "vtysh"

    def run_shell(self, cmd: str, wait_s: float = 1.0) -> str:
        marker = f"__DONE_{random.randint(10000,99999)}__"
        self.send_raw(f"{cmd}; echo {marker}\n")
        end = time.time() + max(wait_s, 1.5)
        buf = ""
        while time.time() < end:
            buf += self._drain(0.25)
            if marker in buf:
                break
        return buf

    def run_vtysh_cmds(self, cmds: list[str], wait_s: float = 1.2) -> str:
        if self.mode == "shell":
            quoted = " ".join(f'-c "{c}"' for c in cmds)
            return self.run_shell(f"vtysh {quoted}", wait_s=wait_s)
        else:
            for c in cmds:
                self.send_raw(c + "\n")
                time.sleep(0.12)
            return self._drain(wait_s)

    def close(self):
        try:
            self.sock.close()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Ağ Yapılandırma ve Arıza Enjeksiyonu (F1 / F2 / F3)
# ---------------------------------------------------------------------------
def configure_linux_hosts(pc1: SimpleTelnet, sunucu: SimpleTelnet):
    print("[*] PC1 ve Sunucu IP adresleri doğrulanıyor...")
    pc1.run_shell(
        "ip addr flush dev eth0; ip addr add 192.168.1.10/24 dev eth0; "
        "ip link set eth0 up; ip route replace default via 192.168.1.1",
        wait_s=1.5,
    )
    sunucu.run_shell(
        "ip addr flush dev eth0; ip addr add 192.168.2.10/24 dev eth0; "
        "ip link set eth0 up; ip route replace default via 192.168.2.1",
        wait_s=1.5,
    )


def configure_base_router_ips(routers: dict[str, SimpleTelnet]):
    print("[*] R1, R2, R3 temel arayüz IP adresleri yapılandırılıyor...")
    base_cmds = {
        "R1": [
            "configure terminal",
            "interface eth0", "no shutdown", "ip address 192.168.1.1/24", "exit",
            "interface eth1", "no shutdown", "ip address 10.0.12.1/30", "exit",
            "interface eth2", "no shutdown", "ip address 10.0.13.1/30", "exit",
            "end",
        ],
        "R2": [
            "configure terminal",
            "interface eth0", "no shutdown", "ip address 192.168.2.1/24", "exit",
            "interface eth1", "no shutdown", "ip address 10.0.12.2/30", "exit",
            "interface eth2", "no shutdown", "ip address 10.0.23.2/30", "exit",
            "end",
        ],
        "R3": [
            "configure terminal",
            "interface eth0", "no shutdown", "ip address 10.0.13.2/30", "exit",
            "interface eth1", "no shutdown", "ip address 10.0.23.1/30", "exit",
            "end",
        ],
    }
    for rname, cmds in base_cmds.items():
        routers[rname].run_vtysh_cmds(cmds, wait_s=1.5)


def restore_all_faults(pid: str, link_map: dict, routers: dict[str, SimpleTelnet]):
    r1_r2_lid = link_map.get(("R1", "R2"))
    if r1_r2_lid:
        try:
            set_link_packet_loss(pid, r1_r2_lid, 0)
        except Exception:
            pass
    for rname in ("R1", "R2"):
        try:
            routers[rname].run_vtysh_cmds(["configure terminal", "interface eth1", "no shutdown", "end"], wait_s=0.8)
        except Exception:
            pass


def clear_all_routing(routers: dict[str, SimpleTelnet]):
    clear_cmds = {
        "R1": [
            "configure terminal",
            "no router rip", "no router ospf",
            "no ip route 192.168.2.0/24 10.0.12.2",
            "no ip route 192.168.2.0/24 10.0.13.2 200",
            "no ip route 192.168.2.0/24 10.0.13.2",
            "interface eth1", "no shutdown", "exit", "end",
        ],
        "R2": [
            "configure terminal",
            "no router rip", "no router ospf",
            "no ip route 192.168.1.0/24 10.0.12.1",
            "no ip route 192.168.1.0/24 10.0.23.1 200",
            "no ip route 192.168.1.0/24 10.0.23.1",
            "interface eth1", "no shutdown", "exit", "end",
        ],
        "R3": [
            "configure terminal",
            "no router rip", "no router ospf",
            "no ip route 192.168.1.0/24 10.0.13.1",
            "no ip route 192.168.2.0/24 10.0.23.2",
            "end",
        ],
    }
    for rname, cmds in clear_cmds.items():
        routers[rname].run_vtysh_cmds(cmds, wait_s=1.8)
        # Artık OSPF/RIP süreci kalmadığından emin olmak için ikinci doğrulama
        chk = routers[rname].run_vtysh_cmds(["show running-config"], wait_s=1.0)
        if "router ospf" in chk or "router rip" in chk:
            routers[rname].run_vtysh_cmds(["configure terminal", "no router ospf", "no router rip", "end"], wait_s=1.5)


def apply_protocol(routers: dict[str, SimpleTelnet], protocol: str):
    clear_all_routing(routers)
    time.sleep(1.0)
    if protocol == "static":
        cfg = {
            "R1": ["configure terminal", "ip route 192.168.2.0/24 10.0.12.2", "end"],
            "R2": ["configure terminal", "ip route 192.168.1.0/24 10.0.12.1", "end"],
            "R3": ["configure terminal", "ip route 192.168.1.0/24 10.0.13.1", "ip route 192.168.2.0/24 10.0.23.2", "end"],
        }
    elif protocol == "floating_static":
        cfg = {
            "R1": ["configure terminal", "ip route 192.168.2.0/24 10.0.12.2", "ip route 192.168.2.0/24 10.0.13.2 200", "end"],
            "R2": ["configure terminal", "ip route 192.168.1.0/24 10.0.12.1", "ip route 192.168.1.0/24 10.0.23.1 200", "end"],
            "R3": ["configure terminal", "ip route 192.168.1.0/24 10.0.13.1", "ip route 192.168.2.0/24 10.0.23.2", "end"],
        }
    elif protocol == "ripv2":
        cfg = {
            "R1": ["configure terminal", "router rip", "version 2", "network 192.168.1.0/24", "network 10.0.12.0/30", "network 10.0.13.0/30", "end"],
            "R2": ["configure terminal", "router rip", "version 2", "network 192.168.2.0/24", "network 10.0.12.0/30", "network 10.0.23.0/30", "end"],
            "R3": ["configure terminal", "router rip", "version 2", "network 10.0.13.0/30", "network 10.0.23.0/30", "end"],
        }
    elif protocol == "ospf":
        cfg = {
            "R1": ["configure terminal", "router ospf", "ospf router-id 1.1.1.1", "network 192.168.1.0/24 area 0", "network 10.0.12.0/30 area 0", "network 10.0.13.0/30 area 0", "end"],
            "R2": ["configure terminal", "router ospf", "ospf router-id 2.2.2.2", "network 192.168.2.0/24 area 0", "network 10.0.12.0/30 area 0", "network 10.0.23.0/30 area 0", "end"],
            "R3": ["configure terminal", "router ospf", "ospf router-id 3.3.3.3", "network 10.0.13.0/30 area 0", "network 10.0.23.0/30 area 0", "end"],
        }
    else:
        raise ValueError(f"Bilinmeyen protokol: {protocol}")

    for rname, cmds in cfg.items():
        routers[rname].run_vtysh_cmds(cmds, wait_s=1.2)


def wait_for_convergence(routers: dict[str, SimpleTelnet], pc1: SimpleTelnet, max_wait_s: float = 45.0) -> bool:
    deadline = time.time() + max_wait_s
    while time.time() < deadline:
        r1_route = routers["R1"].run_vtysh_cmds(["show ip route 192.168.2.0/24"], wait_s=0.8)
        if "10.0.12.2" in r1_route:
            ping_out = pc1.run_shell("ping -c 2 -W 1 192.168.2.10", wait_s=3.0)
            if "2 received" in ping_out or "ttl=" in ping_out.lower():
                return True
        time.sleep(1.0)
    return False


def get_eth1_status_line(router: SimpleTelnet) -> str:
    out = router.run_vtysh_cmds(["show interface eth1"], wait_s=0.7)
    for line in out.splitlines():
        if "Interface eth1 is" in line or "eth1 is" in line:
            return line.strip()
    return out.strip()[:160]


def trigger_fault(pid: str, link_map: dict, routers: dict[str, SimpleTelnet], failure_type: str) -> dict:
    times = {"failure_type": failure_type}
    if failure_type == "F1":
        def shut_one(rname: str):
            t0 = time.time()
            routers[rname].run_vtysh_cmds(["configure terminal", "interface eth1", "shutdown", "end"], wait_s=0.6)
            times[rname] = {"start_epoch": t0, "end_epoch": time.time()}

        t_r1 = threading.Thread(target=shut_one, args=("R1",))
        t_r2 = threading.Thread(target=shut_one, args=("R2",))
        t_global = time.time()
        t_r1.start(); t_r2.start(); t_r1.join(); t_r2.join()
        times["fault_epoch"] = t_global

    elif failure_type == "F2":
        t_global = time.time()
        routers["R1"].run_vtysh_cmds(["configure terminal", "interface eth1", "shutdown", "end"], wait_s=0.6)
        times["R1"] = {"start_epoch": t_global, "end_epoch": time.time()}
        times["fault_epoch"] = t_global

    elif failure_type == "F3":
        r1_r2_lid = link_map.get(("R1", "R2"))
        if not r1_r2_lid:
            raise RuntimeError("R1-R2 bağlantısı bulunamadı!")
        t_global = time.time()
        set_link_packet_loss(pid, r1_r2_lid, 100)
        times["filter_end_epoch"] = time.time()
        times["fault_epoch"] = t_global
    else:
        raise ValueError(f"Desteklenmeyen arıza türü: {failure_type}")

    times["fault_iso"] = datetime.fromtimestamp(times["fault_epoch"], tz=timezone.utc).isoformat()
    # Hocanın 3.2 şartı: F2'de R2 link-down oluyor mu, F3'te arayüzler UP kalıyor mu logla!
    times["r1_eth1_after_fault"] = get_eth1_status_line(routers["R1"])
    times["r2_eth1_after_fault"] = get_eth1_status_line(routers["R2"])
    return times


def poll_fib_backup(r1: SimpleTelnet, max_wait_s: float = 60.0):
    deadline = time.time() + max_wait_s
    while time.time() < deadline:
        t_check = time.time()
        if r1.mode == "shell":
            out = r1.run_shell("ip route get 192.168.2.10 2>&1", wait_s=0.35)
        else:
            out = r1.run_vtysh_cmds(["show ip route 192.168.2.0/24"], wait_s=0.4)
        if "10.0.13.2" in out:
            return t_check, out.strip()
        time.sleep(0.5)
    return None, None


# ---------------------------------------------------------------------------
# Tek Deney Çalıştırıcısı
# ---------------------------------------------------------------------------
def run_single_experiment(
    pid: str,
    link_map: dict,
    routers: dict[str, SimpleTelnet],
    pc1: SimpleTelnet,
    protocol: str,
    failure_type: str,
    repeat_idx: int,
    pre_s: float,
    post_s: float,
    phase_jitter_max: float,
    out_dir: Path,
):
    run_id = f"3R_{protocol}_{failure_type}_rep{repeat_idx:02d}"
    run_dir = out_dir / run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    print(f"\n==================== {run_id} ====================")

    restore_all_faults(pid, link_map, routers)
    apply_protocol(routers, protocol)
    print(f"[{run_id}] İlk kararlılık bekleniyor...")
    if not wait_for_convergence(routers, pc1, max_wait_s=45.0):
        print(f"[!] UYARI: {run_id} başlangıçta tam kararlı hale gelemedi, yine de kaydediliyor.")

    jitter = round(random.uniform(0.0, phase_jitter_max), 2) if phase_jitter_max > 0 else 0.0
    if jitter > 0:
        print(f"[{run_id}] Periyodik güncelleme faz kaydırması: {jitter} sn bekleniyor...")
        time.sleep(jitter)

    target_links = [
        ("PC1_R1", ("PC1", "R1")),
        ("R1_R2", ("R1", "R2")),
        ("R1_R3", ("R1", "R3")),
        ("R3_R2", ("R2", "R3")),
    ]
    cap_files = {}
    for label, pair in target_links:
        lid = link_map.get(pair)
        if not lid:
            continue
        fname = f"{run_id}_{label}.pcap"
        start_capture(pid, lid, fname)
        cap_files[label] = (lid, fname)
    time.sleep(1.0)

    total_s = int(pre_s + post_s + 3)
    pkt_count = int(total_s * 50)
    ping_log_remote = f"/tmp/{run_id}_ping.log"
    pc1.run_shell(f"rm -f {ping_log_remote}", wait_s=0.5)
    t_ping_start = time.time()
    pc1.run_shell(
        f"(nohup ping -i 0.02 -D -c {pkt_count} 192.168.2.10 > {ping_log_remote} 2>&1 &) && sleep 0.1",
        wait_s=1.5,
    )
    print(f"[{run_id}] 20 ms ping başladı ({pre_s} sn normal pencere)...")
    time.sleep(pre_s)

    print(f"[{run_id}] {failure_type} arızası uygulanıyor ({post_s} sn gözlem)...")
    fault_info = trigger_fault(pid, link_map, routers, failure_type)
    fault_epoch = fault_info["fault_epoch"]
    print(f"  -> R1 eth1: {fault_info['r1_eth1_after_fault']}")
    print(f"  -> R2 eth1: {fault_info['r2_eth1_after_fault']}")

    fib_epoch, fib_out = poll_fib_backup(routers["R1"], max_wait_s=post_s)
    remaining = post_s - (time.time() - fault_epoch)
    if remaining > 0:
        time.sleep(remaining)

    pc1.run_shell("pkill -INT ping 2>/dev/null || true", wait_s=0.8)
    time.sleep(0.5)
    # Uzun F3 koşularında ping logu ~1MB olabileceği için sadece özet + son satırlar gerekmez, tam çekeriz
    ping_text = pc1.run_shell(f"cat {ping_log_remote}", wait_s=45.0)
    (run_dir / "ping_pc1.log").write_text(ping_text, encoding="utf-8")

    downloaded = {}
    for label, (lid, fname) in cap_files.items():
        stop_capture(pid, lid)
    time.sleep(1.2)
    for label, (lid, fname) in cap_files.items():
        ok = download_capture(pid, fname, run_dir / fname)
        downloaded[label] = fname if ok else "DOWNLOAD_FAILED"

    if repeat_idx == 1:
        cfg_dir = run_dir / "configs"
        cfg_dir.mkdir(exist_ok=True)
        for rname, rconn in routers.items():
            rcfg = rconn.run_vtysh_cmds(["show running-config"], wait_s=1.5)
            (cfg_dir / f"{rname}_running_config.txt").write_text(rcfg, encoding="utf-8")
            extra_cmds = ["show version", "show interface brief"]
            if protocol == "ospf":
                extra_cmds += ["show ip ospf", "show ip ospf interface"]
            elif protocol == "ripv2":
                extra_cmds += ["show ip rip status"]
            extra_out = rconn.run_vtysh_cmds(extra_cmds, wait_s=1.8)
            (cfg_dir / f"{rname}_timers_and_version.txt").write_text(extra_out, encoding="utf-8")

    fib_delta = round(fib_epoch - fault_epoch, 4) if fib_epoch else None
    meta = {
        "run_id": run_id,
        "topology": "3R",
        "protocol": protocol,
        "failure_type": failure_type,
        "repeat": repeat_idx,
        "pre_window_s": pre_s,
        "post_window_s": post_s,
        "phase_jitter_s": jitter,
        "ping_start_epoch": t_ping_start,
        "fault_info": fault_info,
        "fib_change_epoch": fib_epoch,
        "fib_convergence_s": fib_delta,
        "fib_route_sample": fib_out,
        "captures": downloaded,
    }
    (run_dir / "metadata.json").write_text(json.dumps(meta, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"[{run_id}] Tamamlandı! FIB geçişi: {fib_delta} sn | Kayıtlar: {downloaded}")

    restore_all_faults(pid, link_map, routers)
    return meta


def set_windows_keep_awake(enable: bool = True):
    if os.name == "nt":
        try:
            flags = 0x80000003 if enable else 0x80000000
            ctypes.windll.kernel32.SetThreadExecutionState(flags)
        except Exception:
            pass


def is_run_clean(run_dir: Path, protocol: str, failure_type: str) -> bool:
    meta_path = run_dir / "metadata.json"
    if not meta_path.exists():
        return False
    try:
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        caps = meta.get("captures", {})
        if caps.get("PC1_R1") == "DOWNLOAD_FAILED" or caps.get("R1_R2") == "DOWNLOAD_FAILED":
            return False
        if protocol in ("ripv2", "ospf"):
            if caps.get("R1_R3") == "DOWNLOAD_FAILED" or caps.get("R3_R2") == "DOWNLOAD_FAILED":
                return False
        return True
    except Exception:
        return False


def main():
    parser = argparse.ArgumentParser(description="JOSAT GNS3+FRR Deney Otomasyon Betiği (F1/F2/F3)")
    parser.add_argument("--project", default=DEFAULT_PROJECT, help="GNS3 proje adı")
    parser.add_argument("--failure", default="F1", choices=["F1", "F2", "F3"], help="Arıza türü: F1, F2 veya F3")
    parser.add_argument("--smoke", action="store_true", help="Hızlı 1 deneylik doğrulama")
    parser.add_argument("--run", "--milestone1", dest="run_batch", action="store_true", help="Tam deney grubunu çalıştır (4 protokol x N tekrar)")
    parser.add_argument("--repeats", type=int, default=10, help="Her protokol için tekrar sayısı")
    parser.add_argument("--post-s", type=float, default=0.0, help="Arıza sonrası gözlem penceresi (0 = F1/F2 için 60 sn, F3 için 240 sn)")
    parser.add_argument("--resume", action="store_true", help="Tamamlanmış temiz deneyleri atlayıp eksiklerden devam et")
    parser.add_argument("--only", default="", help="Yalnızca belirtilen protokolleri çalıştır (ör. ripv2,ospf)")
    args = parser.parse_args()

    if not args.smoke and not args.run_batch:
        print("Lütfen --smoke veya --run parametresiyle çalıştırın.")
        sys.exit(1)

    ftype = args.failure
    default_post = 240.0 if ftype == "F3" else 60.0
    post_s = args.post_s if args.post_s > 0 else default_post

    pid, node_map, link_map = get_project_info(args.project)
    print(f"[*] Proje bulundu: {args.project} ({pid}) | Arıza Türü: {ftype}")

    needed = ["R1", "R2", "R3", "PC1", "Sunucu"]
    for name in needed:
        if name not in node_map or node_map[name]["status"] != "started":
            raise RuntimeError(f"Cihaz çalışmıyor veya bulunamadı: {name}")

    conns = {}
    for name in needed:
        n = node_map[name]
        conns[name] = SimpleTelnet(n["console_host"], int(n["console"]), name=name)
        print(f"  - {name}: {n['console_host']}:{n['console']} (mod: {conns[name].mode})")

    routers = {k: conns[k] for k in ("R1", "R2", "R3")}
    pc1, sunucu = conns["PC1"], conns["Sunucu"]

    try:
        set_windows_keep_awake(True)
        configure_linux_hosts(pc1, sunucu)
        configure_base_router_ips(routers)

        if args.smoke:
            out_dir = OUTPUT_ROOT / f"smoke_{ftype}"
            smoke_proto = "ospf" if ftype == "F3" else "floating_static"
            smoke_post = 45.0 if ftype == "F3" else 15.0
            run_single_experiment(
                pid, link_map, routers, pc1,
                protocol=smoke_proto, failure_type=ftype, repeat_idx=1,
                pre_s=10.0, post_s=smoke_post, phase_jitter_max=0.0,
                out_dir=out_dir,
            )
            print(f"\n[OK] {ftype} SMOKE TEST TAMAMLANDI! '{out_dir}' klasörünü kontrol edin.")
        elif args.run_batch:
            folder_name = "milestone1_3R_F1" if ftype == "F1" else f"milestone2_3R_{ftype}"
            out_dir = OUTPUT_ROOT / folder_name
            protocols = [x.strip() for x in args.only.split(",") if x.strip()] if args.only else ["static", "floating_static", "ripv2", "ospf"]
            all_meta = []
            for proto in protocols:
                for rep in range(1, args.repeats + 1):
                    run_id = f"3R_{proto}_{ftype}_rep{rep:02d}"
                    rdir = out_dir / run_id
                    if args.resume and is_run_clean(rdir, proto, ftype):
                        print(f"[ATLANDI - TEMİZ] {run_id}")
                        all_meta.append(json.loads((rdir / "metadata.json").read_text(encoding="utf-8")))
                        continue
                    m = run_single_experiment(
                        pid, link_map, routers, pc1,
                        protocol=proto, failure_type=ftype, repeat_idx=rep,
                        pre_s=30.0, post_s=post_s, phase_jitter_max=15.0,
                        out_dir=out_dir,
                    )
                    all_meta.append(m)
            (out_dir / "all_runs_metadata.json").write_text(
                json.dumps(all_meta, indent=2, ensure_ascii=False), encoding="utf-8"
            )
            print(f"\n[OK] 3R-{ftype} ({len(all_meta)} DENEY) TAMAMLANDI!")
    finally:
        restore_all_faults(pid, link_map, routers)
        set_windows_keep_awake(False)
        for c in conns.values():
            c.close()


if __name__ == "__main__":
    main()