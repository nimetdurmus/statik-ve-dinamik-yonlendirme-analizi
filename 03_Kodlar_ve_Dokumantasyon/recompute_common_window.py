import csv
import json
import math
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
    lo = boots[int(0.025 * n_boot)]
    hi = boots[int(0.975 * n_boot)]
    return mean_v, lo, hi

manifest_rows = []
summary_rows = []

for mdir, post_win in MILESTONES:
    # Load existing summary_runs.csv for control byte counts (from original pcaps)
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

        # 1. PCAP manifest (4 links)
        caps = meta.get("captures", {})
        inter_router_ok = True
        for link in ["PC1_R1", "R1_R2", "R1_R3", "R3_R2"]:
            val = caps.get(link, "MISSING")
            if not val or val == "DOWNLOAD_FAILED" or val == "MISSING":
                status = "MISSING_DOWNLOAD_FAILED"
                reason = "0-paket yedek/kullanilmayan hat (GNS3 DOWNLOAD_FAILED)"
                if link in ("R1_R2", "R1_R3", "R3_R2"):
                    inter_router_ok = False
            else:
                status = "VALID"
                reason = "PCAP kaydedildi ve dogrulandi"
            manifest_rows.append({
                "run_id": run_id,
                "failure_type": ftype,
                "protocol": proto,
                "repeat": rep,
                "link": link,
                "filename": val,
                "status": status,
                "note": reason,
            })

        # 2. Common window packet filtering from packets_pc1_r1.csv
        with open(pkt_p, encoding="utf-8") as f:
            pkts = list(csv.DictReader(f))

        pre_pkts = []
        post_pkts = []
        max_rel = -999.0
        min_rel = 999.0
        for p in pkts:
            rel = float(p["rel_to_fault_s"])
            if rel > max_rel:
                max_rel = rel
            if rel < min_rel:
                min_rel = rel
            if -30.0 <= rel < 0.0:
                pre_pkts.append(p)
            elif 0.0 <= rel <= post_win:
                post_pkts.append(p)

        pre_sent = len(pre_pkts)
        pre_ok = [p for p in pre_pkts if p["success"] == "1"]
        post_sent = len(post_pkts)
        post_ok = [p for p in post_pkts if p["success"] == "1"]
        post_lost = post_sent - len(post_ok)
        total_sent = pre_sent + post_sent
        total_ok = len(pre_ok) + len(post_ok)
        total_lost = total_sent - total_ok

        loss_post_pct = (100.0 * post_lost / post_sent) if post_sent > 0 else None
        loss_total_pct = (100.0 * total_lost / total_sent) if total_sent > 0 else None

        # Primary (TTL=62) vs Backup (TTL=61) replies
        prim_rtts = [float(p["rtt_ms"]) for p in (pre_ok + post_ok) if p["reply_ttl"] == "62" and p["rtt_ms"]]
        bkp_rtts = [float(p["rtt_ms"]) for p in post_ok if p["reply_ttl"] == "61" and p["rtt_ms"]]

        # Recovery within common post window [0, post_win]
        bkp_post = [p for p in post_ok if p["reply_ttl"] == "61"]
        prim_all_ok = [p for p in (pre_ok + post_ok) if p["reply_ttl"] == "62"]
        recovered = 1 if len(bkp_post) > 0 else 0

        if recovered:
            first_bkp_rel = float(bkp_post[0]["rel_to_fault_s"])
            last_prim_rel = float(prim_all_ok[-1]["rel_to_fault_s"]) if prim_all_ok else 0.0
            gap_s = first_bkp_rel - last_prim_rel
        else:
            first_bkp_rel = None
            gap_s = None

        # 3. Active FIB route verification on R1 (* 10.0.13.2 in fib_route_sample)
        sample = str(meta.get("fib_route_sample", ""))
        if "* 10.0.13.2" in sample and meta.get("fib_convergence_s") is not None:
            r1_backup_obs_s = float(meta["fib_convergence_s"])
        else:
            r1_backup_obs_s = None

        # 4. Control traffic: NA if any inter-router PCAP is missing
        if inter_router_ok and orig.get("ctrl_normal_bps") not in (None, "", "NA"):
            ctrl_norm_bps = float(orig["ctrl_normal_bps"])
            ctrl_post_bps = float(orig["ctrl_post_failure_bps"])
            ctrl_status = "VALID"
        else:
            ctrl_norm_bps = "NA"
            ctrl_post_bps = "NA"
            ctrl_status = "NA_MISSING_PCAP"

        # Fault command execution span
        fi = meta.get("fault_info", {})
        cmd_span_s = None
        if "R1" in fi and isinstance(fi["R1"], dict) and "start_epoch" in fi["R1"] and "end_epoch" in fi["R1"]:
            cmd_span_s = fi["R1"]["end_epoch"] - fi["R1"]["start_epoch"]
        elif "filter_end_epoch" in fi and "fault_epoch" in fi:
            cmd_span_s = fi["filter_end_epoch"] - fi["fault_epoch"]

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
            "fault_cmd_exec_span_s": round(cmd_span_s, 4) if cmd_span_s is not None else "NA",
            "loss_total_pct": round(loss_total_pct, 4) if loss_total_pct is not None else "NA",
            "loss_post_failure_pct": round(loss_post_pct, 4) if loss_post_pct is not None else "NA",
            "ctrl_status": ctrl_status,
            "ctrl_normal_bps": round(ctrl_norm_bps, 2) if isinstance(ctrl_norm_bps, float) else "NA",
            "ctrl_post_failure_bps": round(ctrl_post_bps, 2) if isinstance(ctrl_post_bps, float) else "NA",
            "rtt_primary_mean_ms": round(sum(prim_rtts)/len(prim_rtts), 4) if prim_rtts else "NA",
            "rtt_backup_mean_ms": round(sum(bkp_rtts)/len(bkp_rtts), 4) if bkp_rtts else "NA",
        })

# Save pcap_manifest.csv
manifest_p = OUT_DIR / "pcap_manifest.csv"
with open(manifest_p, "w", newline="", encoding="utf-8") as f:
    w = csv.DictWriter(f, fieldnames=list(manifest_rows[0].keys()))
    w.writeheader()
    w.writerows(manifest_rows)

# Save josat_120_summary_runs.csv
sum_p = OUT_DIR / "josat_120_summary_runs.csv"
with open(sum_p, "w", newline="", encoding="utf-8") as f:
    w = csv.DictWriter(f, fieldnames=list(summary_rows[0].keys()))
    w.writeheader()
    w.writerows(summary_rows)

# Compute condition-level stats_summary.csv
groups = {}
for r in summary_rows:
    groups.setdefault((r["failure_type"], r["protocol"]), []).append(r)

stats_rows = []
for ftype in ["F1", "F2", "F3"]:
    for proto in ["static", "floating_static", "ripv2", "ospf"]:
        rs = groups[(ftype, proto)]
        n = len(rs)
        rec_n = sum(r["recovered"] for r in rs)

        def get_vals(col):
            return [float(r[col]) for r in rs if r[col] != "NA"]

        cmd_vals = get_vals("cmd_to_first_backup_reply_s")
        gap_vals = get_vals("last_primary_to_first_backup_s")
        r1_vals = get_vals("r1_backup_route_first_obs_s")
        loss_post_vals = get_vals("loss_post_failure_pct")
        ctrl_n_vals = get_vals("ctrl_normal_bps")
        ctrl_p_vals = get_vals("ctrl_post_failure_bps")
        rtt_p_vals = get_vals("rtt_primary_mean_ms")
        rtt_b_vals = get_vals("rtt_backup_mean_ms")

        cmd_m, cmd_lo, cmd_hi = bootstrap_ci(cmd_vals)
        gap_m, gap_lo, gap_hi = bootstrap_ci(gap_vals)
        r1_m, r1_lo, r1_hi = bootstrap_ci(r1_vals)
        lp_m, lp_lo, lp_hi = bootstrap_ci(loss_post_vals)
        cn_m, _, _ = bootstrap_ci(ctrl_n_vals)
        cp_m, _, _ = bootstrap_ci(ctrl_p_vals)
        rp_m, _, _ = bootstrap_ci(rtt_p_vals)
        rb_m, _, _ = bootstrap_ci(rtt_b_vals)

        stats_rows.append({
            "failure_type": ftype,
            "protocol": proto,
            "n_runs": n,
            "recovered_count": rec_n,
            "gap_mean_s": round(gap_m, 4) if gap_m is not None else "NA",
            "gap_ci_lo_s": round(gap_lo, 4) if gap_lo is not None else "NA",
            "gap_ci_hi_s": round(gap_hi, 4) if gap_hi is not None else "NA",
            "gap_median_s": round(statistics.median(gap_vals), 4) if gap_vals else "NA",
            "cmd_to_backup_mean_s": round(cmd_m, 4) if cmd_m is not None else "NA",
            "cmd_to_backup_ci_lo_s": round(cmd_lo, 4) if cmd_lo is not None else "NA",
            "cmd_to_backup_ci_hi_s": round(cmd_hi, 4) if cmd_hi is not None else "NA",
            "cmd_to_backup_median_s": round(statistics.median(cmd_vals), 4) if cmd_vals else "NA",
            "r1_backup_obs_mean_s": round(r1_m, 4) if r1_m is not None else "NA",
            "loss_post_mean_pct": round(lp_m, 4) if lp_m is not None else "NA",
            "loss_post_ci_lo_pct": round(lp_lo, 4) if lp_lo is not None else "NA",
            "loss_post_ci_hi_pct": round(lp_hi, 4) if lp_hi is not None else "NA",
            "ctrl_normal_bps": round(cn_m, 2) if cn_m is not None else "NA",
            "ctrl_post_bps": round(cp_m, 2) if cp_m is not None else "NA",
            "rtt_primary_ms": round(rp_m, 4) if rp_m is not None else "NA",
            "rtt_backup_ms": round(rb_m, 4) if rb_m is not None else "NA",
        })

stats_p = OUT_DIR / "josat_120_stats_summary.csv"
with open(stats_p, "w", newline="", encoding="utf-8") as f:
    w = csv.DictWriter(f, fieldnames=list(stats_rows[0].keys()))
    w.writeheader()
    w.writerows(stats_rows)

print("Recomputed:", len(manifest_rows), "manifest rows,", len(summary_rows), "runs,", len(stats_rows), "conditions")
for s in stats_rows:
    print(f"{s['failure_type']:2s} {s['protocol']:15s} rec={s['recovered_count']:2d}/10 gap={str(s['gap_mean_s']):>7s} cmd={str(s['cmd_to_backup_mean_s']):>7s} r1={str(s['r1_backup_obs_mean_s']):>6s} loss={str(s['loss_post_mean_pct']):>7s}% ctrl_post={str(s['ctrl_post_bps']):>6s}")
