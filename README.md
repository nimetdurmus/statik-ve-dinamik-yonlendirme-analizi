# GNS3 ve FRRouting Tabanlı Ağlarda Bağlantı Arızaları Altında Yönlendirme Performansı (JOSAT Veri Seti ve Araçları)

Bu depo, **Nimet Durmuş** (İstanbul Esenyurt Üniversitesi, Bilgisayar Mühendisliği Bölümü) tarafından JOSAT (*Journal of Science, Art and Technology*) makale çalışması kapsamında yürütülen **120 bağımsız 3R deneyi** araştırmasının otomasyon betiklerini, analiz kodlarını, GNS3/FRR yapılandırmalarını ve doğrulanmış özet veri setini içerir. *(Not: 5 yönlendiricili 5R topoloji otomasyonu GNS3 kabuk zaman aşımı kısıtı nedeniyle gelecek çalışma olarak bırakılmıştır.)*

## Yazılım ve Ortam Sürümleri

- **Ana Makine / Sanallaştırma:** Windows 11 (16 GB RAM), Oracle VirtualBox + GNS3 VM (`GNS3 v2.2.61`)
- **Yönlendiriciler:** `FRRouting 10.3` (`frrdockerlite`, `Linux 7.0.0-44-generic`)
- **Uç Düğümler:** `gns3/ipterm` Linux Docker konteynerleri (`PC1: 192.168.1.10/24`, `Sunucu: 192.168.2.10/24`)
- **Python Analiz Ortamı:** Python 3.10+, `numpy`, `matplotlib`

## Deney Matrisi ve Veri Bütünlüğü

- **Topoloji:** 3 yönlendiricili yedekli üçgen (`R1–R2` ana yol TTL=62, `R1–R3–R2` yedek yol TTL=61)
- **Protokoller (4):** `static`, `floating_static` (AD=200), `ripv2`, `ospf` (Area 0)
- **Arıza Türleri (3) ve Ortak Gözlem Pencereleri:**
  - `F1` (`[0, 60]` sn): R1 `eth1` ve R2 `eth1` eş zamanlı shutdown
  - `F2` (`[0, 240]` sn): Yalnızca R1 `eth1` shutdown; R2 `eth1` UP doğrulamalı
  - `F3` (`[0, 240]` sn): GNS3 uBridge filtresi ile R1–R2 hattında iki yönlü %100 paket kaybı, iki uç da UP
- **Ham PCAP Manifesti:** 120 deney × 4 bağlantı = 480 planlı kaydın **400'ü geçerli `.pcap`** olarak doğrulanmıştır (`pcap_manifest.csv`). Yedek yolun hiç kullanılmadığı `F1/F2/F3 static` (60 kayıt) ve `F3 floating_static` (20 kayıt) deneylerindeki 0-paketlik `R1_R3`/`R3_R2` hatlarında GNS3 `DOWNLOAD_FAILED` döndürmüştür; analiz betiği bu eksik kayıtları `NA` olarak işaretler.

## Klasör Yapısı

- `01_Makale_ve_Rapor/` — `josat_makale_nimet.pdf`, `.docx`, `.tex` ve `duzeltme_raporu_2_nimet.pdf`
- `02_Grafikler/` — 300 DPI makale grafikleri (`fig1`–`fig5`)
- `03_Kodlar_ve_Dokumantasyon/` — `josat_runner.py`, `josat_analyze.py`, `make_josat_plots.py`, `README.md`
- `04_Ozet_Veriler_CSV/` — `pcap_manifest.csv`, `josat_120_summary_runs.csv`, `josat_120_stats_summary.csv` ve deney klasörleri (`configs/`, `metadata.json`, `packets_pc1_r1.csv`)
- `05_GNS3_Projeleri/` — GNS3 topoloji dosyaları (`.gns3`)

## Yeniden Üretme Komutları

```bash
python josat_runner.py --fault F1 --repeats 10
python josat_analyze.py --dir josat_deney_verileri/milestone1_3R_F1
python make_josat_plots.py
```