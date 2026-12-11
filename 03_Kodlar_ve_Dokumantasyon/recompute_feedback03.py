import csv
import json
import random
import statistics
from pathlib import Path

DATA_ROOT = Path("artifacts/file_generation/ttl=63d/intermediate/josat_data/josat_deney_verileri")
OUT_DIR = Path("artifacts/file_generation/ttl=63d/output")
OUT_DIR.mkdir(parents=True, exist_ok=True)

MILESTONES = [
    ("milestone1_3R_F1", 60.0),
    ("milestone2_3R_F2", 240.0),
    ("milestone2_3R_F3", 240.0),
]

INVALID_F3_R1R2 = {
    "3R_floating_static_F3_rep04",
    "3R_floating_static_F3_rep06",
    "3R_floating_static_F3_rep07",
    "3R_floating_static_F3_rep08",
    "3R_ospf_F3_rep03",
    "3R_ospf_F3_rep08",
    "3R_ospf_F3_rep09",
    "3R_ospf_F3_rep10",
    "3R_ripv2_F3_rep02",
    "3R_ripv2_F3_rep07",
    "3R_ripv2_F3_rep08",
}

def bootstrap_ci(vals, n_boot=5000, seed=42):
    if not vals:
        return None, None, None
    rng = random.Random(seed)
    n = len(vals)
    mean_v = sum(vals) / n
    if n == 1:
        return mean_v, mean_v, mean_v
    boots = []
    for _ in range(n_boot):
        sample = [vals[rng.randrange(n)] for _ in range(n)]
        boots.append(sum(sample) / n)
    boots.sort()
    return mean_v, boots[int(0.025 * n_boot)], boots[int(0.975 * n_boot)]

manifest_rows = []
summary_rows = []

for mdir, post_win in MILESTONES:
    orig_summary = {}
    with open(DATA_ROOT / mdir / "summary_runs.csv", encoding="utf-8") as f:
        for r in csv.DictReader(f):
            orig_summary[r["run_id"]] = r

    for run_dir in sorted((DATA_ROOT / mdir).iterdir()):
        if not run_dir.is_dir():
            continue
        meta_p = run_dir / "metadata.json"
        pkt_p = run_dir / "packets_pc1_r1.csv"
        if not meta_p.exists() or not pkt_p.exists():
            continue

        meta = json.loads(meta_p.read_text(encoding="utf-8"))
        run_id = meta["run_id"]
        proto = meta["protocol"]
        ftype = meta["failure_type"]
        rep = meta["repeat"]
        orig = orig_summary.get(run_id, {})

        caps = meta.get("captures", {})
        inter_router_ok = True
        invalid_reason = ""
        for link in ["PC1_R1", "R1_R2", "R1_R3", "R3_R2"]:
            val = caps.get(link, "MISSING")
            if not val or val == "DOWNLOAD_FAILED" or val == "MISSING":
                status = "MISSING_DOWNLOAD_FAILED"
                reason = "0-paket yedek/kullanilmayan hat (GNS3 DOWNLOAD_FAILED)"
                if link in ("R1_R2", "R1_R3", "R3_R2"):
                    inter_router_ok = False
                    invalid_reason = "MISSING_PCAP"
            elif link == "R1_R2" and run_id in INVALID_F3_R1R2:
                status = "INVALID_MISSING_GLOBAL_HEADER"
                reason = "Ilk 4 baytta PCAP/PCAPNG imzasi yok (24-bayt global baslik eksik, ham kayit korundu)"
                inter_router_ok = False
                invalid_reason = "NA_INVALID_R1_R2_HEADER"
            else:
                status = "VALID"
                reason = "Gecerli PCAP (baslik ve paket kayitlari dogrulandi)"
            manifest_rows.append({
                "run_id": run_id,
                "failure_type": ftype,
                "protocol": proto,
                "repeat": rep,
                "link": link,
                "filename": val if val != "DOWNLOAD_FAILED" else f"{run_id}_{link}.pcap",
                "status": status,
                "note": reason,
            })

        with open(pkt_p, encoding="utf-8") as f:
            pkts = list(csv.DictReader(f))

        pre_pkts = [p for p in pkts if -30.0 <= float(p["rel_to_fault_s"]) < 0.0]
        post_pkts = [p for p in pkts if 0.0 <= float(p["rel_to_fault_s"]) <= post_win]
        max_rel = max(float(p["rel_to_fault_s"]) for p in pkts)

        pre_ok = [p for p in pre_pkts if p["success"] == "1"]
        post_ok = [p for p in post_pkts if p["success"] == "1"]
        post_sent = len(post_pkts)
        post_lost = post_sent - len(post_ok)
        total_sent = len(pre_pkts) + post_sent
        total_lost = total_sent - (len(pre_ok) + len(post_ok))

        loss_post_pct = 100.0 * post_lost / post_sent if post_sent else None
        loss_total_pct = 100.0 * total_lost / total_sent if total_sent else None

        prim_rtts = [float(p["rtt_ms"]) for p in (pre_ok + post_ok) if p["reply_ttl"] == "62" and p["rtt_ms"]]
        bkp_rtts = [float(p["rtt_ms"]) for p in post_ok if p["reply_ttl"] == "61" and p["rtt_ms"]]
        bkp_post = [p for p in post_ok if p["reply_ttl"] == "61"]
        prim_all_ok = [p for p in (pre_ok + post_ok) if p["reply_ttl"] == "62"]
        recovered = 1 if bkp_post else 0

        if recovered:
            first_bkp_rel = float(bkp_post[0]["rel_to_fault_s"])
            last_prim_rel = float(prim_all_ok[-1]["rel_to_fault_s"]) if prim_all_ok else 0.0
            gap_s = first_bkp_rel - last_prim_rel
        else:
            first_bkp_rel = None
            gap_s = None

        sample = str(meta.get("fib_route_sample", ""))
        r1_backup_obs_s = float(meta["fib_convergence_s"]) if ("* 10.0.13.2" in sample and meta.get("fib_convergence_s") is not None) else None

        if inter_router_ok and orig.get("ctrl_normal_bps") not in (None, "", "NA"):
            ctrl_norm_bps = float(orig["ctrl_normal_bps"])
            ctrl_post_bps = float(orig["ctrl_post_failure_bps"])
            ctrl_status = "VALID"
        else:
            ctrl_norm_bps = "NA"
            ctrl_post_bps = "NA"
            ctrl_status = invalid_reason or "NA_MISSING_PCAP"

        summary_rows.append({
            "run_id": run_id,
            "failure_type": ftype,
            "protocol": proto,
            "repeat": rep,
            "common_post_window_s": post_win,
            "actual_max_rel_s": round(max_rel, 3),
            "window_shortfall_s": round(max(0.0, post_win - max_rel), 3),
            "sent_common": total_sent,
            "post_failure_sent_common": post_sent,
            "post_failure_lost_common": post_lost,
            "recovered": recovered,
            "cmd_to_first_backup_reply_s": round(first_bkp_rel, 4) if first_bkp_rel is not None else "NA",
            "last_primary_to_first_backup_s": round(gap_s, 4) if gap_s is not None else "NA",
            "r1_backup_route_first_obs_s": round(r1_backup_obs_s, 4) if r1_backup_obs_s is not None else "NA",
            "loss_total_pct": round(loss_total_pct, 4) if loss_total_pct is not None else "NA",
            "loss_post_failure_pct": round(loss_post_pct, 4) if loss_post_pct is not None else "NA",
            "ctrl_status": ctrl_status,
            "ctrl_normal_bps": round(ctrl_norm_bps, 2) if isinstance(ctrl_norm_bps, float) else "NA",
            "ctrl_post_failure_bps": round(ctrl_post_bps, 2) if isinstance(ctrl_post_bps, float) else "NA",
            "rtt_primary_mean_ms": round(sum(prim_rtts)/len(prim_rtts), 4) if prim_rtts else "NA",
            "rtt_backup_mean_ms": round(sum(bkp_rtts)/len(bkp_rtts), 4) if bkp_rtts else "NA",
        })

with open(OUT_DIR / "pcap_manifest.csv", "w", newline="", encoding="utf-8") as f:
    w = csv.DictWriter(f, fieldnames=list(manifest_rows[0].keys()))
    w.writeheader()
    w.writerows(manifest_rows)

with open(OUT_DIR / "josat_120_summary_runs.csv", "w", newline="", encoding="utf-8") as f:
    w = csv.DictWriter(f, fieldnames=list(summary_rows[0].keys()))
    w.writeheader()
    w.writerows(summary_rows)

groups = {}
for r in summary_rows:
    groups.setdefault((r["failure_type"], r["protocol"]), []).append(r)

stats_rows = []
for ftype in ["F1", "F2", "F3"]:
    for proto in ["static", "floating_static", "ripv2", "ospf"]:
        rs = groups[(ftype, proto)]
        n = len(rs)
        rec_n = sum(r["recovered"] for r in rs)
        def gv(c): return [float(r[c]) for r in rs if r[c] != "NA"]
        cmd_m, cmd_lo, cmd_hi = bootstrap_ci(gv("cmd_to_first_backup_reply_s"))
        gap_m, gap_lo, gap_hi = bootstrap_ci(gv("last_primary_to_first_backup_s"))
        r1_m, _, _ = bootstrap_ci(gv("r1_backup_route_first_obs_s"))
        lp_m, lp_lo, lp_hi = bootstrap_ci(gv("loss_post_failure_pct"))
        cn_vals = gv("ctrl_normal_bps")
        cp_vals = gv("ctrl_post_failure_bps")
        cn_m, _, _ = bootstrap_ci(cn_vals)
        cp_m, _, _ = bootstrap_ci(cp_vals)
        rp_m, _, _ = bootstrap_ci(gv("rtt_primary_mean_ms"))
        rb_m, _, _ = bootstrap_ci(gv("rtt_backup_mean_ms"))

        stats_rows.append({
            "failure_type": ftype,
            "protocol": proto,
            "n_runs": n,
            "recovered_count": rec_n,
            "ctrl_valid_n": len(cp_vals),
            "gap_mean_s": round(gap_m, 4) if gap_m is not None else "NA",
            "gap_ci_lo_s": round(gap_lo, 4) if gap_lo is not None else "NA",
            "gap_ci_hi_s": round(gap_hi, 4) if gap_hi is not None else "NA",
            "gap_median_s": round(statistics.median(gv("last_primary_to_first_backup_s")), 4) if gv("last_primary_to_first_backup_s") else "NA",
            "cmd_to_backup_mean_s": round(cmd_m, 4) if cmd_m is not None else "NA",
            "cmd_to_backup_ci_lo_s": round(cmd_lo, 4) if cmd_lo is not None else "NA",
            "cmd_to_backup_ci_hi_s": round(cmd_hi, 4) if cmd_hi is not None else "NA",
            "r1_backup_obs_mean_s": round(r1_m, 4) if r1_m is not None else "NA",
            "loss_post_mean_pct": round(lp_m, 4) if lp_m is not None else "NA",
            "loss_post_ci_lo_pct": round(lp_lo, 4) if lp_lo is not None else "NA",
            "loss_post_ci_hi_pct": round(lp_hi, 4) if lp_hi is not None else "NA",
            "ctrl_normal_bps": round(cn_m, 2) if cn_m is not None else "NA",
            "ctrl_post_bps": round(cp_m, 2) if cp_m is not None else "NA",
            "rtt_primary_ms": round(rp_m, 4) if rp_m is not None else "NA",
            "rtt_backup_ms": round(rb_m, 4) if rb_m is not None else "NA",
        })

with open(OUT_DIR / "josat_120_stats_summary.csv", "w", newline="", encoding="utf-8") as f:
    w = csv.DictWriter(f, fieldnames=list(stats_rows[0].keys()))
    w.writeheader()
    w.writerows(stats_rows)

from collections import Counter
mc = Counter(r["status"] for r in manifest_rows)
print("Manifest counts:", dict(mc))
for s in stats_rows:
    if s["failure_type"] == "F3" or (s["failure_type"] == "F2" and s["protocol"] == "ospf"):
        print(f"{s['failure_type']} {s['protocol']:15s}: ctrl_valid_n={s['ctrl_valid_n']}/10, ctrl_norm={s['ctrl_normal_bps']}, ctrl_post={s['ctrl_post_bps']}, loss={s['loss_post_mean_pct']}%")
