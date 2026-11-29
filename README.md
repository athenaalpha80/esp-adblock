# ESP-ADBLOCK

A lightweight, Pi-hole-inspired **DNS-level ad & tracker blocker** engineered specifically for the **ESP32-WROOM-32 (4 MB Flash, no PSRAM)**.

Instead of downloading and parsing multi-megabyte text/JSON blocklists on the microcontroller, a daily **GitHub Actions** pipeline merges, deduplicates, prunes redundant subdomains, and compiles curated ad/malware feeds into a compact, pre-indexed binary (`blocklist.bin`) that streams straight into a raw ESP32 flash partition for **< 1 ms** DNS lookups.

---

## Features

- **Pre-Compiled Binary Blocklist (`EADB` v1):**
  - 48-bit FNV-1a + Murmur3 hashed domains sorted into a **2,048-bucket RAM index** (`8 KB`) for single-read flash binary search (`< 0.5 ms` lookup, `< 0.05 ms` on RAM cache hits).
  - Suffix matching + parent-domain pruning removes redundant subdomains and blocks `370,000+` unique domains + `17,000+` malicious IPv4 addresses inside **2.22 MB** of flash.
  - **DNS + IPv4 Answer Filtering:** Blocks both ad/tracker domains (`0.0.0.0` / `::` or `NXDOMAIN`, `5s` TTL for fast unblocking) and upstream `A` record replies pointing to malicious IPs.
- **Automated Daily GitHub Actions Updates:**
  - Compiles fresh `blocklist.bin` daily at `03:00 UTC` from [sources.json](lists/sources.json) (**HaGeZi Multi Pro++**, **AdGuard DNS Filter**, **StevenBlack Unified**, **OISD Small**, and **IPsum Level 3**) and publishes to the `latest` GitHub Release.
  - ESP32 pulls `.bin` updates automatically on a schedule (6h / 12h / 24h / 48h / weekly) or manually via the dashboard with **atomic CRC32 verification** and zero internet downtime.
- **Dual-Core FreeRTOS + Zero-Churn Fixed Memory:**
  - **Core 1:** Dedicated non-blocking 16-slot UDP `:53` DNS server (`dns_task`).
  - **Core 0:** `ESPAsyncWebServer` (`AsyncTCP`) serving gzipped `LittleFS` UI, Wi-Fi/AP/NTP manager (`net_task`), and HTTPS `.bin` updater (`upd_task`).
  - Fixed static buffers (`char[]`, `strncpy`/`snprintf`) across config, JSON writer, DNS slots, and flash staging to avoid heap fragmentation and watchdog resets.
- **Minimalist Offline Dashboard:**
  - Live stats (Total Queries, Blocked %, Est. Bandwidth Saved, Blocklist metadata), 24-hour activity chart, Top Blocked domains, Recent Queries with one-click **Allow / Block**, custom Allowlist/Blocklist, manual **Pull Now** with live progress bar, NTP sync, Wi-Fi scanner, and Static IP config.
- **Automatic Fallback Access Point:**
  - If Wi-Fi is unconfigured or unreachable, launches SoftAP **`ESP-ADBLOCK`** (password: **`!milo123`**) at **`http://10.0.0.1`** with captive portal redirect.

---

## 4 MB Flash Layout (`partitions.csv`)

| Partition | Offset | Size | Purpose |
| --- | --- | --- | --- |
| `nvs` | `0x9000` | `20 KB` | Wi-Fi, DNS, NTP, custom rules, persisted stats |
| `otadata` | `0xE000` | `8 KB` | Boot metadata |
| `app0` | `0x10000` | `1.44 MB` | Dual-core FreeRTOS firmware |
| `spiffs` (LittleFS) | `0x180000` | `64 KB` | Gzipped dashboard UI (`index.html.gz`, ~6.8 KB) |
| `blocklist` | `0x190000` | `2.44 MB` | Raw `EADB` v1 `blocklist.bin` (up to ~412k domains) |

---

## Quick Start

### 1. Build & Flash with PlatformIO
```bash
# Flash firmware
pio run -t upload

# Compress web/index.html -> data/index.html.gz and flash LittleFS
pio run -t uploadfs
```

*(Optional)* Pre-build and flash an initial `blocklist.bin` locally over USB:
```bash
python scripts/build_blocklist.py
python -m esptool --chip esp32 --baud 921600 write-flash 0x190000 dist/blocklist.bin
```

### 2. Connect to Wi-Fi
1. Join Wi-Fi **`ESP-ADBLOCK`** (password: **`!milo123`**) and open **`http://10.0.0.1`**.
2. Go to **Settings → Wi-Fi**, select your router, and click **Save & Connect**.
3. Open the dashboard via **`http://esp-adblock.local`** or the ESP32's assigned LAN IP.
4. Set a **Static IP** (or DHCP Reservation in your router) and point your router's **LAN/DHCP DNS Server** to the ESP32's IP.

### 3. Enable Daily `.bin` Auto-Updates
1. Push this repository to a **public** GitHub repo and run **Actions → Build Blocklist Binary**.
2. In the dashboard (**Lists → Feed URL**), paste:
   ```text
   https://github.com/<YOUR_USERNAME>/<YOUR_REPO>/releases/download/latest/blocklist.bin
   ```
3. Set **Auto Pull** to **Daily (24h)** → **Save** → **Pull Now**.

---

## Customizing Sources

Edit [lists/sources.json](lists/sources.json) to add/remove domain or IP feeds, and [lists/allowlist.txt](lists/allowlist.txt) for domains that must never be blocked. Pushing changes to `main` automatically rebuilds and publishes a fresh `blocklist.bin`.

## Inspiration

Inspired by [s60sc/ESP32_AdBlocker](https://github.com/s60sc/ESP32_AdBlocker), redesigned from the ground up for PSRAM-less 4 MB ESP32-WROOM-32 boards using an offline-compiled binary flash index.
