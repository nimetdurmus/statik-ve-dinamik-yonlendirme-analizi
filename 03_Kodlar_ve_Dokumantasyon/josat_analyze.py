#!/usr/bin/env python3
"""
JOSAT Ham PCAP & Log Analiz Betiği (Aşama 3 — Harici paket gerektirmez)
- Yalnızca Python 3 standart kütüphanesiyle çalışır.
- GNS3'ten alınan 4 bağlantılı .pcap kayıtlarını (PC1_R1, R1_R2, R1_R3, R3_R2)
  ve metadata.json dosyalarını doğrudan ikili (binary) PCAP düzeyinde ayrıştırır.
- Hocanın 3.3 ve 4.1–4.4 maddelerindeki tüm formülleri eksiksiz uygular:
  * ICMP Echo Request/Reply (type 8 / type 0) sequence eşleştirme
  * ICMP Unreachable (type 3) yanıtlarını kesinlikle başarı saymama
  * Toplam ve arıza sonrası paket kaybı ayrımı
  * Veri düzlemi toparlanması, FIB toparlanması ve son ana yol -> ilk yedek yol farkı
  * 3 yönlendirici-arası hatta (R1-R2, R1-R3, R3-R2) RIP (UDP 520) + OSPF (IP proto 89)
    frame.len toplamı ve normal / arıza sonrası bit/s hesabı (istemci hattı ayrı!)
  * Bağımsız deneyler üzerinden ortalama, medyan, std, min-maks ve 5000 tekrarlı
    bootstrap %95 güven aralığı (toparlanamayan deneyler ortalamaya katılmaz)

Kullanım:
  python josat_analyze.py --dir josat_deney_verileri/milestone1_3R_F1
"""

import argparse
import csv
import json
import math
import random
import statistics
import struct
from collections import defaultdict
from pathlib import Path


# ---------------------------------------------------------------------------
# Saf Python PCAP Ayrıştırıcı (Ethernet + IPv4 + ICMP / UDP / OSPF)
# ---------------------------------------------------------------------------
def classify_pcap(pcap_path: Path) -> str:
    if not pcap_path.exists():
        return "MISSING"
    data = pcap_path.read_bytes()
    if len(data) < 24:
        return "EMPTY"
    pkts = list(iter_pcap_packets(pcap_path))
    return "VALID" if len(pkts) > 0 else "EMPTY"


def iter_pcap_packets(pcap_path: Path):
    """Standart libpcap (.pcap) dosyasından (ts_epoch, orig_len, raw_bytes) üretir."""
    if not pcap_path.exists():
        return
    data = pcap_path.read_bytes()
    if len(data) < 24:
        return

    magic = data[:4]
    if magic == b"\xd4\xc3\xb2\xa1":
        endian, ns_res = "<", False
    elif magic == b"\xa1\xb2\xc3\xd4":
        endian, ns_res = ">", False
    elif magic == b"\x4d\x3c\xb2\xa1":
        endian, ns_res = "<", True
    elif magic == b"\xa1\xb2\x3c\x4d":
        endian, ns_res = ">", True
    else:
        return  # Bilinmeyen format

    offset = 24
    n = len(data)
    hdr_fmt = endian + "IIII"
    while offset + 16 <= n:
        ts_sec, ts_sub, incl_len, orig_len = struct.unpack_from(hdr_fmt, data, offset)
        offset += 16
        if offset + incl_len > n:
            break
        pkt = data[offset : offset + incl_len]
        offset += incl_len
        ts = ts_sec + (ts_sub * 1e-9 if ns_res else ts_sub * 1e-6)
        yield ts, orig_len, pkt


def parse_ipv4_packet(pkt: bytes):
    """Ethernet (14B) + IPv4 başlığını ayrıştırır. IPv4 değilse None döner."""
    if len(pkt) < 34:
        return None
    eth_type = struct.unpack_from("!H", pkt, 12)[0]
    eth_hdr = 14
    if eth_type == 0x8100 and len(pkt) >= 38:  # 802.1Q VLAN etiketi varsa
        eth_type = struct.unpack_from("!H", pkt, 16)[0]
        eth_hdr = 18
    if eth_type != 0x0800:
        return None

    ver_ihl = pkt[eth_hdr]
    ihl = (ver_ihl & 0x0F) * 4
    if ihl < 20 or len(pkt) < eth_hdr + ihl:
        return None

    ttl = pkt[eth_hdr + 8]
    proto = pkt[eth_hdr + 9]
    src_ip = ".".join(str(b) for b in pkt[eth_hdr + 12 : eth_hdr + 16])
    dst_ip = ".".join(str(b) for b in pkt[eth_hdr + 16 : eth_hdr + 20])
    payload = pkt[eth_hdr + ihl :]
    return proto, ttl, src_ip, dst_ip, payload


def is_control_packet(proto: int, payload: bytes) -> str | None:
    """RIP (UDP 520) veya OSPF (IP proto 89) kontrol paketi ise türünü döner."""
    if proto == 89:
        return "OSPF"
    if proto == 17 and len(payload) >= 8:
        src_port, dst_port = struct.unpack_from("!HH", payload, 0)
        if src_port == 520 or dst_port == 520:
            return "RIP"
    return None


# ---------------------------------------------------------------------------
# Tek Deney Analizi
# ---------------------------------------------------------------------------
def analyze_single_run(run_dir: Path):
    meta_path = run_dir / "metadata.json"
    if not meta_path.exists():
        return None
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    run_id = meta["run_id"]
    topo = meta.get("topology", "3R")
    primary_ttl, backup_ttl = (61, 60) if topo == "5R" else (62, 61)
    raw_fault_epoch = float(meta["fault_info"]["fault_epoch"])
    ping_start_epoch = float(meta.get("ping_start_epoch", raw_fault_epoch - 30.0))
    fib_epoch = meta.get("fib_change_epoch")
    fib_epoch = float(fib_epoch) if fib_epoch is not None else None
    pre_window_s = float(meta.get("pre_window_s", 30.0))
    post_window_s = float(meta.get("post_window_s", 60.0))

    # 1. PC1_R1.pcap üzerinden ICMP Echo Request/Reply eşleştirme + saat kayması hizalama
    pc1_pcap = run_dir / f"{run_id}_PC1_R1.pcap"
    requests = {}  # (icmp_id, icmp_seq) -> req_ts
    replies = {}   # (icmp_id, icmp_seq) -> (rep_ts, ttl)
    unreach_count = 0
    client_ctrl_pkts = []  # (ts, orig_len)
    first_pkt_ts = None
    last_pkt_ts = None
    first_req_ts = None

    for ts, orig_len, pkt in iter_pcap_packets(pc1_pcap):
        if first_pkt_ts is None:
            first_pkt_ts = ts
        last_pkt_ts = ts

        parsed = parse_ipv4_packet(pkt)
        if not parsed:
            continue
        proto, ttl, src_ip, dst_ip, payload = parsed

        # İstemci bağlantısındaki kontrol trafiği (ayrı raporlanır!)
        ctrl = is_control_packet(proto, payload)
        if ctrl:
            client_ctrl_pkts.append((ts, orig_len))
            continue

        # ICMP analizi
        if proto == 1 and len(payload) >= 8:
            icmp_type = payload[0]
            if icmp_type == 8 and src_ip == "192.168.1.10" and dst_ip == "192.168.2.10":
                icmp_id, icmp_seq = struct.unpack_from("!HH", payload, 4)
                key = (icmp_id, icmp_seq)
                if key not in requests:
                    requests[key] = ts
                    if first_req_ts is None:
                        first_req_ts = ts
            elif icmp_type == 0 and src_ip == "192.168.2.10" and dst_ip == "192.168.1.10":
                icmp_id, icmp_seq = struct.unpack_from("!HH", payload, 4)
                key = (icmp_id, icmp_seq)
                if key not in replies:
                    replies[key] = (ts, ttl)
            elif icmp_type == 3:
                unreach_count += 1

    # Windows (host) ile GNS3 VM saat farkı varsa PCAP saat eksenine hizala
    clock_offset = (first_req_ts - ping_start_epoch) if first_req_ts is not None else 0.0
    if abs(clock_offset) > 1.5:
        fault_epoch = raw_fault_epoch + clock_offset
    else:
        fault_epoch = raw_fault_epoch

    client_ctrl_bytes_normal = sum(sz for t, sz in client_ctrl_pkts if t < fault_epoch)
    client_ctrl_bytes_post = sum(sz for t, sz in client_ctrl_pkts if t >= fault_epoch)

    # Paket düzeyinde satırları oluştur ve CSV olarak kaydet
    sorted_keys = sorted(requests.keys(), key=lambda k: requests[k])
    pkt_rows = []
    sent = len(sorted_keys)
    received = 0
    post_sent = 0
    post_received = 0
    rtts_all = []
    rtts_primary = []
    rtts_backup = []
    req_intervals_ms = []

    last_primary_reply_ts = None
    first_backup_reply_ts = None

    prev_req_ts = None
    for icmp_id, icmp_seq in sorted_keys:
        req_ts = requests[(icmp_id, icmp_seq)]
        if prev_req_ts is not None:
            req_intervals_ms.append((req_ts - prev_req_ts) * 1000.0)
        prev_req_ts = req_ts

        is_post = req_ts >= fault_epoch
        if is_post:
            post_sent += 1

        rep = replies.get((icmp_id, icmp_seq))
        if rep is not None:
            rep_ts, rep_ttl = rep
            rtt_ms = (rep_ts - req_ts) * 1000.0
            received += 1
            if is_post:
                post_received += 1
            rtts_all.append(rtt_ms)
            if rep_ttl == primary_ttl:
                rtts_primary.append(rtt_ms)
                if first_backup_reply_ts is None:
                    last_primary_reply_ts = rep_ts
            elif rep_ttl == backup_ttl:
                rtts_backup.append(rtt_ms)
                if first_backup_reply_ts is None:
                    first_backup_reply_ts = rep_ts
            pkt_rows.append([
                run_id, icmp_id, icmp_seq, f"{req_ts:.6f}", f"{req_ts - fault_epoch:.6f}",
                f"{rep_ts:.6f}", rep_ttl, f"{rtt_ms:.3f}", 1, int(is_post)
            ])
        else:
            pkt_rows.append([
                run_id, icmp_id, icmp_seq, f"{req_ts:.6f}", f"{req_ts - fault_epoch:.6f}",
                "", "", "", 0, int(is_post)
            ])

    # Paket düzeyinde CSV kaydet
    with (run_dir / "packets_pc1_r1.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow([
            "run_id", "icmp_id", "icmp_seq", "req_epoch", "rel_to_fault_s",
            "reply_epoch", "reply_ttl", "rtt_ms", "success", "is_post_failure"
        ])
        w.writerows(pkt_rows)

    lost = sent - received
    post_lost = post_sent - post_received
    loss_total_pct = (100.0 * lost / sent) if sent > 0 else None
    loss_post_pct = (100.0 * post_lost / post_sent) if post_sent > 0 else None

    # 2. Yönlendiriciler arası bağlantılarda kontrol yükü (çift sayım olmadan!)
    inter_router_links = ["R1_R2", "R2_R3", "R1_R4", "R4_R5", "R5_R3"] if topo == "5R" else ["R1_R2", "R1_R3", "R3_R2"]
    ctrl_normal_bytes = 0
    ctrl_post_bytes = 0
    ctrl_link_breakdown = {}
    missing_ctrl_pcaps = []
    for label in inter_router_links:
        l_norm, l_post = 0, 0
        lp = run_dir / f"{run_id}_{label}.pcap"
        st = classify_pcap(lp)
        if st == "MISSING":
            missing_ctrl_pcaps.append(label)
            ctrl_link_breakdown[label] = ("NA", "NA")
            continue
        for ts, orig_len, pkt in iter_pcap_packets(lp):
            parsed = parse_ipv4_packet(pkt)
            if not parsed:
                continue
            proto, _, _, _, payload = parsed
            if is_control_packet(proto, payload):
                if ts < fault_epoch:
                    l_norm += orig_len
                else:
                    l_post += orig_len
        ctrl_normal_bytes += l_norm
        ctrl_post_bytes += l_post
        ctrl_link_breakdown[label] = (l_norm, l_post)

    total_ctrl_bytes = ctrl_normal_bytes + ctrl_post_bytes
    duration_s = (last_pkt_ts - first_pkt_ts) if (first_pkt_ts and last_pkt_ts) else (pre_window_s + post_window_s)
    normal_dur_s = max(fault_epoch - first_pkt_ts, 1.0) if first_pkt_ts else pre_window_s
    post_dur_s = max(last_pkt_ts - fault_epoch, 1.0) if last_pkt_ts else post_window_s

    if missing_ctrl_pcaps:
        ctrl_normal_bps = "NA"
        ctrl_post_bps = "NA"
        ctrl_total_bps = "NA"
        total_ctrl_bytes = "NA"
        ctrl_normal_bytes = "NA"
        ctrl_post_bytes = "NA"
    else:
        ctrl_normal_bps = round(8.0 * ctrl_normal_bytes / normal_dur_s, 2)
        ctrl_post_bps = round(8.0 * ctrl_post_bytes / post_dur_s, 2)
        ctrl_total_bps = round(8.0 * total_ctrl_bytes / max(duration_s, 1.0), 2)

    # 3. Yakınsama ve toparlanma metrikleri
    recovered = first_backup_reply_ts is not None
    data_plane_rec_s = (first_backup_reply_ts - fault_epoch) if recovered else None
    sample = str(meta.get("fib_route_sample", ""))
    active_backup_ok = ("* 10.0.13.2" in sample) or (not sample)
    fib_rec_s = (fib_epoch - raw_fault_epoch) if (fib_epoch is not None and active_backup_ok) else None
    gap_primary_backup_s = (
        (first_backup_reply_ts - last_primary_reply_ts)
        if (recovered and last_primary_reply_ts is not None)
        else None
    )

    return {
        # Hocanın 3.3 maddesinde istediği kesin 17 sütun (birebir adlarla):
        "run_id": run_id,
        "topology": meta.get("topology", "3R"),
        "protocol": meta.get("protocol", ""),
        "failure_type": meta.get("failure_type", "F1"),
        "repeat": meta.get("repeat", 0),
        "failure_time": round(fault_epoch, 6),
        "fib_change_time": round(fib_epoch, 6) if fib_epoch is not None else "",
        "first_backup_reply": round(first_backup_reply_ts, 6) if first_backup_reply_ts is not None else "",
        "sent": sent,
        "received": received,
        "lost": lost,
        "post_failure_sent": post_sent,
        "post_failure_lost": post_lost,
        "control_bytes": total_ctrl_bytes,
        "duration_s": round(duration_s, 3),
        "rtt_mean_ms": round(statistics.mean(rtts_all), 3) if rtts_all else "",
        "recovered": int(recovered),
        # Aşama 3 analizinde gereken ek türetilmiş metrikler:
        "data_plane_recovery_s": round(data_plane_rec_s, 4) if data_plane_rec_s is not None else "",
        "fib_recovery_s": round(fib_rec_s, 4) if fib_rec_s is not None else "",
        "last_primary_to_first_backup_s": round(gap_primary_backup_s, 4) if gap_primary_backup_s is not None else "",
        "loss_total_pct": round(loss_total_pct, 3) if loss_total_pct is not None else "",
        "loss_post_failure_pct": round(loss_post_pct, 3) if loss_post_pct is not None else "",
        "ctrl_normal_bytes": ctrl_normal_bytes,
        "ctrl_post_failure_bytes": ctrl_post_bytes,
        "ctrl_normal_bps": ctrl_normal_bps,
        "ctrl_post_failure_bps": ctrl_post_bps,
        "ctrl_total_bps": ctrl_total_bps,
        "client_ctrl_bytes": client_ctrl_bytes_normal + client_ctrl_bytes_post,
        "rtt_primary_mean_ms": round(statistics.mean(rtts_primary), 3) if rtts_primary else "",
        "rtt_backup_mean_ms": round(statistics.mean(rtts_backup), 3) if rtts_backup else "",
        "ping_interval_mean_ms": round(statistics.mean(req_intervals_ms), 3) if req_intervals_ms else "",
        "icmp_unreach_pkts": unreach_count,
    }


# ---------------------------------------------------------------------------
# Bootstrap %95 Güven Aralığı ve Özet İstatistikler (Bağımsız Deneyler Üzerinden)
# ---------------------------------------------------------------------------
def bootstrap_ci95(values: list[float], n_boot: int = 5000, seed: int = 42):
    if not values:
        return None, None
    if len(values) == 1:
        return values[0], values[0]
    rng = random.Random(seed)
    n = len(values)
    means = []
    for _ in range(n_boot):
        sample = [values[rng.randrange(n)] for _ in range(n)]
        means.append(sum(sample) / n)
    means.sort()
    lo = means[int(0.025 * n_boot)]
    hi = means[int(0.975 * n_boot)]
    return lo, hi


def summarize_metric(values: list[float]):
    if not values:
        return {"n": 0, "mean": "", "median": "", "std": "", "min": "", "max": "", "ci95_low": "", "ci95_high": ""}
    lo, hi = bootstrap_ci95(values)
    return {
        "n": len(values),
        "mean": round(statistics.mean(values), 4),
        "median": round(statistics.median(values), 4),
        "std": round(statistics.stdev(values), 4) if len(values) > 1 else 0.0,
        "min": round(min(values), 4),
        "max": round(max(values), 4),
        "ci95_low": round(lo, 4),
        "ci95_high": round(hi, 4),
    }


def main():
    parser = argparse.ArgumentParser(description="JOSAT PCAP ve Deney Analiz Betiği")
    parser.add_argument("--dir", required=True, help="Deney klasörü (ör. josat_deney_verileri/milestone1_3R_F1)")
    args = parser.parse_args()

    root = Path(args.dir)
    if not root.exists():
        raise SystemExit(f"Klasör bulunamadı: {root}")

    run_dirs = sorted(p.parent for p in root.rglob("metadata.json"))
    if not run_dirs:
        raise SystemExit(f"Hiç metadata.json bulunamadı: {root}")

    rows = []
    for rd in run_dirs:
        row = analyze_single_run(rd)
        if row:
            rows.append(row)

    # 1. Ham deney özet CSV (summary_runs.csv)
    summary_csv = root / "summary_runs.csv"
    fieldnames = list(rows[0].keys())
    with summary_csv.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        w.writerows(rows)

    # 2. Koşul bazlı istatistik tablosu (stats_summary.csv)
    grouped = defaultdict(list)
    for r in rows:
        grouped[(r["topology"], r["protocol"], r["failure_type"])].append(r)

    metrics = [
        "data_plane_recovery_s",
        "fib_recovery_s",
        "last_primary_to_first_backup_s",
        "loss_total_pct",
        "loss_post_failure_pct",
        "ctrl_normal_bps",
        "ctrl_post_failure_bps",
        "rtt_primary_mean_ms",
        "rtt_backup_mean_ms",
        "ping_interval_mean_ms",
    ]
    stat_rows = []
    for (topo, proto, ftype), grp in sorted(grouped.items()):
        n_runs = len(grp)
        rec_cnt = sum(r["recovered"] for r in grp)
        rec_rate = round(100.0 * rec_cnt / n_runs, 1)
        for m in metrics:
            vals = [float(r[m]) for r in grp if r[m] != ""]
            s = summarize_metric(vals)
            stat_rows.append({
                "topology": topo,
                "protocol": proto,
                "failure_type": ftype,
                "n_runs": n_runs,
                "recovered_runs": rec_cnt,
                "recovery_rate_pct": rec_rate,
                "metric": m,
                **s,
            })

    stats_csv = root / "stats_summary.csv"
    with stats_csv.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(stat_rows[0].keys()))
        w.writeheader()
        w.writerows(stat_rows)

    # 3. Ekrana özet tablo yazdır
    print(f"\n[OK] {len(rows)} deney analiz edildi!")
    print(f"  -> Ham deney tablosu : {summary_csv}")
    print(f"  -> İstatistik tablosu: {stats_csv}\n")
    print(f"{'Koşul':<24} {'Toparlanma':<11} {'Veri Düzlemi (sn)':<22} {'FIB (sn)':<18} {'Arıza Sonrası Kayıp (%)':<24} {'Kontrol (bit/s)'}")
    print("-" * 112)
    for (topo, proto, ftype), grp in sorted(grouped.items()):
        rec_cnt = sum(r["recovered"] for r in grp)
        dp = summarize_metric([float(r["data_plane_recovery_s"]) for r in grp if r["data_plane_recovery_s"] != ""])
        fb = summarize_metric([float(r["fib_recovery_s"]) for r in grp if r["fib_recovery_s"] != ""])
        ls = summarize_metric([float(r["loss_post_failure_pct"]) for r in grp if r["loss_post_failure_pct"] != ""])
        cb = summarize_metric([float(r["ctrl_post_failure_bps"]) for r in grp if r["ctrl_post_failure_bps"] != ""])
        dp_s = f"{dp['mean']:.3f} [{dp['ci95_low']:.3f}, {dp['ci95_high']:.3f}]" if dp["n"] else "Yok (0/n)"
        fb_s = f"{fb['mean']:.3f} ± {fb['std']:.3f}" if fb["n"] else "Yok"
        ls_s = f"{ls['mean']:.2f}% [{ls['ci95_low']:.2f}, {ls['ci95_high']:.2f}]" if ls["n"] else "-"
        cb_s = f"{cb['mean']:.1f} bit/s" if cb["n"] else "-"
        cond = f"{topo}-{ftype}-{proto}"
        print(f"{cond:<24} {rec_cnt:>2}/{len(grp):<8} {dp_s:<22} {fb_s:<18} {ls_s:<24} {cb_s}")


if __name__ == "__main__":
    main()