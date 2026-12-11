#!/usr/bin/env python3
"""
Feedback 03 — Windows PCAP Bütünlük Doğrulama ve 480-Satırlık Manifest Üretici
Kullanım:
  python verify_and_update_f3.py --dir C:\\Users\\nimet\\Desktop\\josat_deney_verileri
"""
import argparse
import csv
import hashlib
import json
import shutil
import struct
import subprocess
from collections import Counter
from pathlib import Path

MILESTONES = [
    ("milestone1_3R_F1", "F1"),
    ("milestone2_3R_F2", "F2"),
    ("milestone2_3R_F3", "F3"),
]
LINKS = ["PC1_R1", "R1_R2", "R1_R3", "R3_R2"]
PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": "PCAP_LE_US",
    b"\xa1\xb2\xc3\xd4": "PCAP_BE_US",
    b"\x4d\x3c\xb2\xa1": "PCAP_LE_NS",
    b"\xa1\xb2\x3c\x4d": "PCAP_BE_NS",
    b"\x0a\x0d\x0d\x0a": "PCAPNG",
}


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def count_pcap_packets(data: bytes, endian: str) -> tuple[int, bool]:
    if len(data) < 24:
        return 0, False
    pos = 24
    cnt = 0
    truncated = False
    while pos + 16 <= len(data):
        _, _, incl_len, _ = struct.unpack(endian + "IIII", data[pos:pos + 16])
        pos += 16
        if pos + incl_len > len(data):
            truncated = True
            break
        pos += incl_len
        cnt += 1
    if pos != len(data):
        truncated = True
    return cnt, truncated


def count_pcapng_blocks(data: bytes) -> tuple[int, bool]:
    pos = 0
    pkt_cnt = 0
    truncated = False
    while pos + 12 <= len(data):
        btype, blen = struct.unpack("<II", data[pos:pos + 8])
        if blen < 12 or pos + blen > len(data):
            truncated = True
            break
        if btype == 6:  # Enhanced Packet Block
            pkt_cnt += 1
        pos += blen
    if pos != len(data):
        truncated = True
    return pkt_cnt, truncated


def inspect_file(p: Path, tshark_bin: str | None) -> dict:
    if not p.exists():
        return {
            "status": "MISSING",
            "magic_hex": "",
            "size_bytes": 0,
            "packet_count": 0,
            "sha256": "",
            "detail": "Dosya diskte yok (GNS3 DOWNLOAD_FAILED)",
        }
    data = p.read_bytes()
    size_bytes = len(data)
    digest = sha256_file(p)
    magic = data[:4]
    magic_hex = magic.hex()
    fmt = PCAP_MAGICS.get(magic)
    if not fmt:
        preview = data[:80].decode("utf-8", errors="replace").replace("\n", " ").replace("\r", " ")
        return {
            "status": "INVALID_HEADER",
            "magic_hex": magic_hex,
            "size_bytes": size_bytes,
            "packet_count": 0,
            "sha256": digest,
            "detail": f"Gecersiz ilk 4 bayt (0x{magic_hex}): {preview[:60]}",
        }
    if fmt == "PCAPNG":
        cnt, trunc = count_pcapng_blocks(data)
    else:
        endian = "<" if "LE" in fmt else ">"
        cnt, trunc = count_pcap_packets(data, endian)

    tshark_ok = True
    tshark_note = ""
    if tshark_bin:
        res = subprocess.run([tshark_bin, "-r", str(p), "-T", "fields", "-e", "frame.number"], capture_output=True, text=True)
        if res.returncode != 0:
            tshark_ok = False
            tshark_note = f" | tshark_err: {res.stderr.strip()[:60]}"

    if cnt == 0:
        status = "EMPTY"
    elif trunc or not tshark_ok:
        status = "TRUNCATED_OR_CORRUPT"
    else:
        status = "VALID"
    return {
        "status": status,
        "magic_hex": magic_hex,
        "size_bytes": size_bytes,
        "packet_count": cnt,
        "sha256": digest,
        "detail": f"{fmt}, {cnt} pkt" + (" (truncated)" if trunc else "") + tshark_note,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", required=True, help="josat_deney_verileri klasoru")
    args = ap.parse_args()
    root = Path(args.dir)
    tshark_bin = shutil.which("tshark")
    print(f"[*] Dizin: {root} | tshark: {tshark_bin or 'bulunamadi (dahili parser kullaniliyor)'}")

    manifest = []
    counts = Counter()
    invalid_list = []

    for mdir, ftype in MILESTONES:
        base = root / mdir
        for run_dir in sorted(base.iterdir()):
            if not run_dir.is_dir():
                continue
            mp = run_dir / "metadata.json"
            if not mp.exists():
                continue
            meta = json.loads(mp.read_text(encoding="utf-8"))
            run_id = meta["run_id"]
            proto = meta["protocol"]
            rep = meta["repeat"]
            for link in LINKS:
                fname = f"{run_id}_{link}.pcap"
                info = inspect_file(run_dir / fname, tshark_bin)
                counts[info["status"]] += 1
                if info["status"] not in ("VALID", "MISSING"):
                    invalid_list.append((run_id, link, info["status"], info["size_bytes"], info["detail"]))
                manifest.append({
                    "run_id": run_id,
                    "failure_type": ftype,
                    "protocol": proto,
                    "repeat": rep,
                    "link": link,
                    "filename": fname,
                    **info,
                })

    out_csv = root / "pcap_manifest_verified.csv"
    with out_csv.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(manifest[0].keys()))
        w.writeheader()
        w.writerows(manifest)

    print("\n=== OZET (480 Planli Kayit) ===")
    for k, v in sorted(counts.items()):
        print(f"  {k:22s}: {v}")
    print(f"\n=== VALID / MISSING DISINDAKI KAYITLAR ({len(invalid_list)}) ===")
    for item in invalid_list:
        print(" ", item)
    print(f"\n[OK] Manifest kaydedildi: {out_csv}")


if __name__ == "__main__":
    main()