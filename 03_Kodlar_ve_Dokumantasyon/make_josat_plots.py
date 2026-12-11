#!/usr/bin/env python3
"""
JOSAT Aşama 3 Birleşik Grafik Üretim Betiği (Ortak Pencere ve Eksik PCAP Düzeltmeli)
Doğrudan recomputed output/josat_120_summary_runs.csv ve output/josat_120_stats_summary.csv
dosyalarından yayın kalitesinde (300 DPI) 5 grafik üretir.
"""
import csv
import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from pathlib import Path

BASE = Path("artifacts/file_generation/ttl=63d/intermediate/josat_data/josat_deney_verileri")
OUT_DIR = Path("artifacts/file_generation/ttl=63d/output")
FIG_DIR = Path("artifacts/file_generation/ttl=63d/intermediate/josat_figs")
FIG_DIR.mkdir(parents=True, exist_ok=True)
OUT_DIR.mkdir(parents=True, exist_ok=True)

PROTOS = ["static", "floating_static", "ripv2", "ospf"]
PROTO_LABELS = {
    "static": "Statik",
    "floating_static": "Floating Static",
    "ripv2": "RIPv2",
    "ospf": "OSPF",
}
COLORS = {
    "static": "#4B5563",
    "floating_static": "#D97706",
    "ripv2": "#2563EB",
    "ospf": "#059669",
}

plt.rcParams.update({
    "font.family": "DejaVu Sans",
    "font.size": 9.5,
    "axes.titlesize": 10.5,
    "axes.titleweight": "bold",
    "axes.labelsize": 9.5,
    "axes.grid": True,
    "grid.alpha": 0.25,
    "grid.linestyle": "--",
})

with open(OUT_DIR / "josat_120_summary_runs.csv", encoding="utf-8") as f:
    all_runs = list(csv.DictReader(f))
with open(OUT_DIR / "josat_120_stats_summary.csv", encoding="utf-8") as f:
    all_stats = list(csv.DictReader(f))

stats_map = {(s["failure_type"], s["protocol"]): s for s in all_stats}

def save_fig(fig, name):
    for d in (FIG_DIR, OUT_DIR):
        fig.savefig(d / name, dpi=300, bbox_inches="tight")
    plt.close(fig)
    print(f"[OK] {name}")

# =====================================================================
# FIG 1: Yakınsama Süresi (Boxplot + ECDF)
# =====================================================================
fig, axes = plt.subplots(2, 3, figsize=(15, 7.8), gridspec_kw={"height_ratios": [1.1, 1.0]})
titles = {
    "F1": "F1: İki Uç Shutdown (60 sn Pencere)",
    "F2": "F2: Tek Uç Shutdown (240 sn Pencere)",
    "F3": "F3: Sessiz Arıza / UP (240 sn Pencere)",
}
for idx, ftype in enumerate(["F1", "F2", "F3"]):
    ax_box = axes[0, idx]
    ax_ecdf = axes[1, idx]
    rec_protos = []
    box_data = []
    box_colors = []
    non_rec = []
    for p in PROTOS:
        vals = [
            float(r["cmd_to_first_backup_reply_s"])
            for r in all_runs
            if r["failure_type"] == ftype and r["protocol"] == p and r["recovered"] == "1" and r["cmd_to_first_backup_reply_s"] != "NA"
        ]
        if vals:
            rec_protos.append(PROTO_LABELS[p])
            box_data.append(vals)
            box_colors.append(COLORS[p])
            xs = np.sort(vals)
            ys = np.arange(1, len(xs) + 1) / len(xs)
            ax_ecdf.step(xs, ys, where="post", label=f"{PROTO_LABELS[p]} (n={len(xs)})", color=COLORS[p], linewidth=2.0)
        else:
            non_rec.append(f"{PROTO_LABELS[p]}: 0/10")

    bp = ax_box.boxplot(box_data, patch_artist=True, widths=0.5, medianprops={"color": "#111827", "linewidth": 1.8})
    for patch, c in zip(bp["boxes"], box_colors):
        patch.set_facecolor(c)
        patch.set_alpha(0.75)
    ax_box.set_xticks(range(1, len(rec_protos) + 1))
    ax_box.set_xticklabels(rec_protos, fontsize=9)
    ax_box.set_title(titles[ftype])
    if idx == 0:
        ax_box.set_ylabel("Komut Başlangıcından İlk\nYedek Yanıta Süre (sn)")
        ax_ecdf.set_ylabel("ECDF (Birikimli Olasılık)")
    if non_rec:
        loc_x = 0.03 if ftype == "F1" else 0.97
        ha_align = "left" if ftype == "F1" else "right"
        ax_box.text(
            loc_x, 0.95, "Toparlanma Yok:\n" + "\n".join(non_rec),
            transform=ax_box.transAxes, ha=ha_align, va="top", fontsize=8,
            bbox={"boxstyle": "round,pad=0.3", "facecolor": "#F3F4F6", "edgecolor": "#9CA3AF"},
        )
    ax_ecdf.set_xlabel("Komut Başlangıcından İlk Yedek Yanıta Süre (sn)")
    ax_ecdf.set_ylim(-0.05, 1.08)
    ax_ecdf.legend(loc="lower right", fontsize=8, frameon=True)

fig.suptitle("Toparlanabilen Protokollerin Ortak Gözlem Penceresinde Toparlanma Dağılımı ve ECDF Eğrileri (n = 10)", fontsize=12, fontweight="bold", y=1.01)
plt.tight_layout()
save_fig(fig, "fig1_yakinsama_boxplot_ecdf.png")

# =====================================================================
# FIG 2: Arıza Sonrası Paket Kaybı (%) ve %95 Bootstrap GA
# =====================================================================
fig, ax = plt.subplots(figsize=(11.5, 4.8))
x = np.arange(3)
width = 0.19
for i, p in enumerate(PROTOS):
    means, err_lo, err_hi = [], [], []
    for ftype in ["F1", "F2", "F3"]:
        s = stats_map[(ftype, p)]
        m = float(s["loss_post_mean_pct"])
        lo = max(0.0, m - float(s["loss_post_ci_lo_pct"]))
        hi = max(0.0, float(s["loss_post_ci_hi_pct"]) - m)
        means.append(m)
        err_lo.append(lo)
        err_hi.append(hi)
    offset = (i - 1.5) * width
    bars = ax.bar(x + offset, means, width, yerr=[err_lo, err_hi], capsize=3.5, label=PROTO_LABELS[p], color=COLORS[p], alpha=0.88, edgecolor="#1F2937", linewidth=0.6)
    for b, m, e_hi in zip(bars, means, err_hi):
        lbl = f"%{m:.4f}" if m < 0.01 else (f"%{m:.2f}" if m < 1.0 else f"%{m:.1f}")
        ax.text(b.get_x() + b.get_width() / 2, m + e_hi + 2.2, lbl, ha="center", va="bottom", fontsize=7.8, fontweight="bold")

ax.set_xticks(x)
ax.set_xticklabels(["F1: İki Uç Shutdown (60 sn)", "F2: Tek Uç Shutdown (240 sn)", "F3: Sessiz Arıza / UP (240 sn)"], fontsize=10)
ax.set_ylabel("Arıza Sonrası Paket Kaybı (%)")
ax.set_ylim(0, 114)
ax.set_title("Ortak Gözlem Penceresinde Arıza Sonrası Paket Kaybı Oranları (Ortalama ve %95 Bootstrap GA, n=10)")
ax.legend(loc="upper center", bbox_to_anchor=(0.5, -0.13), ncol=4, frameon=True)
plt.tight_layout()
save_fig(fig, "fig2_kayip_ve_guven_araligi.png")

# =====================================================================
# FIG 3: Kontrol Trafiği Yükü (bit/s) — Eksik PCAP koşulları NA işaretli
# =====================================================================
fig, axes = plt.subplots(1, 3, figsize=(14.5, 4.6), sharey=True)
for idx, ftype in enumerate(["F1", "F2", "F3"]):
    ax = axes[idx]
    xp = np.arange(len(PROTOS))
    w = 0.35
    norm_vals, post_vals = [], []
    na_flags = []
    for p in PROTOS:
        s = stats_map[(ftype, p)]
        if s["ctrl_normal_bps"] == "NA":
            norm_vals.append(0.0)
            post_vals.append(0.0)
            na_flags.append(True)
        else:
            norm_vals.append(float(s["ctrl_normal_bps"]))
            post_vals.append(float(s["ctrl_post_bps"]))
            na_flags.append(False)

    b1 = ax.bar(xp - w/2, norm_vals, w, label="Normal Dönem", color="#60A5FA", edgecolor="#1E3A8A", linewidth=0.7)
    b2 = ax.bar(xp + w/2, post_vals, w, label="Arıza Sonrası", color="#1E40AF", edgecolor="#111827", linewidth=0.7)
    for i_p, (bar1, bar2, is_na) in enumerate(zip(b1, b2, na_flags)):
        if is_na:
            ax.text(xp[i_p], 25, "NA\n(Eksik PCAP)", ha="center", va="bottom", fontsize=7.5, color="#B91C1C", fontweight="bold")
        else:
            v1, v2 = norm_vals[i_p], post_vals[i_p]
            ax.text(bar1.get_x() + bar1.get_width()/2, v1 + 12, f"{v1:.0f}", ha="center", va="bottom", fontsize=8)
            ax.text(bar2.get_x() + bar2.get_width()/2, v2 + 12, f"{v2:.0f}", ha="center", va="bottom", fontsize=8)

    ax.set_xticks(xp)
    ax.set_xticklabels([PROTO_LABELS[p] for p in PROTOS], rotation=18, ha="right", fontsize=9)
    ax.set_title(f"{ftype} Kontrol Yükü (bit/s)")
    if idx == 0:
        ax.set_ylabel("Kontrol Trafiği (bit/s)")
        ax.legend(loc="upper left", fontsize=8.5)
    ax.set_ylim(0, 900)

fig.suptitle("Yönlendiriciler Arası Bağlantılarda (R1-R2, R1-R3, R3-R2) Kontrol Trafiği Yükü (bit/s)", fontsize=11.5, fontweight="bold", y=1.02)
plt.tight_layout()
save_fig(fig, "fig3_kontrol_yuku_bps.png")

# =====================================================================
# FIG 4: Ana Yol vs Yedek Yol RTT Karşılaştırması
# =====================================================================
fig, axes = plt.subplots(1, 3, figsize=(14.5, 4.6), sharey=True)
for idx, ftype in enumerate(["F1", "F2", "F3"]):
    ax = axes[idx]
    xp = np.arange(len(PROTOS))
    w = 0.35
    prim_vals = [float(stats_map[(ftype, p)]["rtt_primary_ms"]) if stats_map[(ftype, p)]["rtt_primary_ms"] != "NA" else 0.0 for p in PROTOS]
    bkp_vals = [float(stats_map[(ftype, p)]["rtt_backup_ms"]) if stats_map[(ftype, p)]["rtt_backup_ms"] != "NA" else 0.0 for p in PROTOS]
    b1 = ax.bar(xp - w/2, prim_vals, w, label="Ana Yol (TTL=62)", color="#10B981", edgecolor="#064E3B", linewidth=0.7)
    b2 = ax.bar(xp + w/2, bkp_vals, w, label="Yedek Yol (TTL=61)", color="#F59E0B", edgecolor="#78350F", linewidth=0.7)
    for bar, v in zip(b1, prim_vals):
        if v > 0:
            ax.text(bar.get_x() + bar.get_width()/2, v + 0.01, f"{v:.2f}", ha="center", va="bottom", fontsize=8)
    for bar, v in zip(b2, bkp_vals):
        if v > 0:
            ax.text(bar.get_x() + bar.get_width()/2, v + 0.01, f"{v:.2f}", ha="center", va="bottom", fontsize=8)
    ax.set_xticks(xp)
    ax.set_xticklabels([PROTO_LABELS[p] for p in PROTOS], rotation=18, ha="right", fontsize=9)
    ax.set_title(f"{ftype} RTT Karşılaştırması")
    if idx == 0:
        ax.set_ylabel("Ortalama RTT (ms)")
        ax.legend(loc="upper right", fontsize=8.5)
    ax.set_ylim(0, 0.55)

fig.suptitle("Ana Yol (2 Atlama, TTL=62) ve Yedek Yol (3 Atlama, TTL=61) Ortalama RTT Dağılımı", fontsize=11.5, fontweight="bold", y=1.02)
plt.tight_layout()
save_fig(fig, "fig4_rtt_dagilimi.png")

# =====================================================================
# FIG 5: Arıza Anına Hizalanmış TTL Zaman Serisi
# =====================================================================
fig, axes = plt.subplots(3, 1, figsize=(12.5, 7.2))
examples = [
    ("milestone1_3R_F1", "3R_ospf_F1_rep01", "F1 (İki Uç Shutdown): OSPF Örnek Tekrarı (rep01)", (-10, 15)),
    ("milestone2_3R_F2", "3R_ripv2_F2_rep01", "F2 (Tek Uç Shutdown): RIPv2 180 sn Zamanlayıcı Davranışı (rep01)", (-15, 200)),
    ("milestone2_3R_F3", "3R_ospf_F3_rep01", "F3 (Sessiz Arıza / UP): OSPF Dead Timer Toparlanması (rep01)", (-15, 60)),
]
for idx, (mdir, run_id, title, xlim) in enumerate(examples):
    ax = axes[idx]
    with open(BASE / mdir / run_id / "packets_pc1_r1.csv", encoding="utf-8") as f:
        pkts = list(csv.DictReader(f))
    t_ok, y_ok, t_lost, y_lost = [], [], [], []
    for p in pkts:
        rel = float(p["rel_to_fault_s"])
        if xlim[0] <= rel <= xlim[1]:
            if p["success"] == "1":
                t_ok.append(rel)
                y_ok.append(int(p["reply_ttl"]))
            else:
                t_lost.append(rel)
                y_lost.append(60)
    ax.scatter(t_ok, y_ok, s=10, color="#059669", label="Başarılı Yanıt (TTL=62 Ana / 61 Yedek)", alpha=0.85)
    if t_lost:
        ax.scatter(t_lost, y_lost, s=10, color="#DC2626", marker="x", label="Kayıp Paket", alpha=0.75)
    ax.axvline(0.0, color="#111827", linestyle="--", linewidth=1.2, label="Arıza Komut Anı (t = 0)")
    ax.set_yticks([60, 61, 62])
    ax.set_yticklabels(["Kayıp", "61 (Yedek)", "62 (Ana)"])
    ax.set_ylim(59.5, 62.6)
    ax.set_xlim(xlim)
    ax.set_title(title, fontsize=10)
    ax.legend(loc="center right", fontsize=8, ncol=3 if t_lost else 2)
axes[-1].set_xlabel("Arıza Komutuna Göre Göreli Zaman (sn)")
fig.suptitle("Arıza Anına Hizalanmış (t = 0) Gerçek Paket Düzeyi TTL Yol Değişimi", fontsize=12, fontweight="bold", y=1.01)
plt.tight_layout()
save_fig(fig, "fig5_ttl_zaman_serisi.png")
