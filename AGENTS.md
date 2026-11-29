# AGENTS.md — ESP-ADBLOCK Engineering Rules

Project rules and architecture invariants for **ESP-ADBLOCK** (ESP32-WROOM-32, 4 MB Flash, no PSRAM). Follow these strictly on every change.

---

## 1. Memory & Allocation Policy (Zero Heap Churn)
- **No dynamic allocation in application code:** Do **not** use `malloc`, `calloc`, `realloc`, `new`, `std::vector`, `std::string`, or Arduino `String` in `src/` or `include/`.
- **Always use fixed static buffers:** Use fixed-size `char[]` / `uint8_t[]` arrays and safe null-terminated helpers (`copyStr()`, `strncpy`, `snprintf`, `JsonWriter`).
- **Keep task stacks lean:** Never place large structs (e.g., `AppConfig`, `StatsSnapshot`) on FreeRTOS task stacks. Use `gConfig.lockRead()` / `gConfig.unlockRead()` or static BSS buffers guarded by a mutex.
- **Respect ESP32-WROOM-32 RAM limits:**
  - Static DRAM (`.bss` + `.data`) limit is `~124.5 KB`. Keep static DRAM **< 90%** (`> 12 KB` headroom).
  - Preserve **≥ 55 KB** minimum free heap during peak HTTPS TLS (`.bin` pull via `WiFiClientSecure` / mbedTLS).

---

## 2. Dual-Core FreeRTOS Architecture
- **Core 1 (`APP_CPU`) — Real-Time DNS Only:**
  - `dns_task` (priority `3`, `src/dns_server.cpp`) exclusively handles UDP `:53` DNS, 128-entry TTL answer cache, local DNS, and 48-bit flash lookups.
  - Never perform blocking Wi-Fi, HTTP, NVS writes, or slow I/O on Core 1.
- **Core 0 (`PRO_CPU`) — Networking, Web UI & Background Jobs:**
  - `AsyncTCP` / `ESPAsyncWebServer` (`CONFIG_ASYNC_TCP_RUNNING_CORE=0`).
  - `net_task` (priority `1`, `src/net_manager.cpp`): Wi-Fi STA/AP state machine, NTP sync, timed-pause expiry, NVS stats flush, `GPIO 2` LED ticks, and `.bin` schedule checks.
  - `upd_task` (priority `1`, on-demand, `src/updater.cpp`): HTTPS `.bin` streaming flasher.
- **No Arduino `loop()` polling:** `loop()` calls `vTaskDelete(nullptr)` after `setup()`.
- **Watchdog (WDT) safety:** Never run blocking calls (`WiFi.scanNetworks()`, `delay()`, long flash erases) inside `ESPAsyncWebServer` callbacks. Use async scans, deferred flags handled by `net_task`, and `vTaskDelay(1)` during flash sector erases.

---

## 3. Storage & Binary Blocklist (`EADB` v1)
- **4 MB Flash Partition Layout (`partitions.csv`):**
  - `nvs` (`0x9000`, `20 KB`), `otadata` (`0xE000`, `8 KB`), `app0` (`0x10000`, `1.44 MB`), `spiffs` / LittleFS (`0x180000`, `64 KB`), `blocklist` (`0x190000`, `2.44 MB`).
- **Keep Python & C++ binary format bit-identical:**
  - `scripts/build_blocklist.py` and `src/blocklist.cpp` must match `EADB` v1 header (64 B), `hashDomain48()` (FNV-1a 64 + Murmur3 fmix64 → 48-bit LE), 2,048-bucket index, sorted 6-byte domain hashes, sorted 4-byte IPv4s, and IEEE CRC32.
- **Atomic flash updates only:** Erase sector 0 first, stage sector 0 in fixed static RAM, verify payload CRC32 over all bytes, and write sector 0 last so power/Wi-Fi loss can never leave corrupt data.
- **Minimize flash wear:** Never write NVS per DNS query; persist lifetime stats at most once every 10 minutes and only if changed.

---

## 4. Networking & Security Invariants
- **AP Fallback:** Unconfigured or unreachable Wi-Fi must fall back to SoftAP `ESP-ADBLOCK` / `!milo123` at `10.0.0.1` with captive portal redirect.
- **DHCP Reset on Arduino-ESP32 3.x:** Always use `IPAddress(0, 0, 0, 0)` (never `INADDR_NONE` / `255.255.255.255`) when switching back to DHCP.
- **Self-DNS Loop Prevention:** Always force ESP32's internal lwIP resolver (`dns_setserver`) to configured upstream DNS (`1.1.1.1` / `8.8.8.8`), never itself.
- **Blocked DNS TTL:** Keep blocked responses at `5s` TTL (fast unblock/pause) and local DNS at `30s` TTL.
- **Dashboard Auth:** Optional PIN uses `HttpOnly; SameSite=Lax` cookies signed with `SHA-256(nvsSecret + ":" + expEpoch)` so sessions survive reboots and expire cleanly.

---

## 5. Web Dashboard UI (`web/index.html` → LittleFS)
- **LittleFS gzipped assets only:** Never embed HTML in PROGMEM; `scripts/prepare_fs.py` compresses `web/index.html` → `data/index.html.gz` for `pio run -t uploadfs`.
- **100% offline, zero external CDNs:** No external fonts, scripts, or CSS links (must load instantaneously on `10.0.0.1` in AP mode).
- **Minimalist & non-cluttered:** Clean dashboard aesthetic—no walls of text or verbose explanations.
- **Zero layout shift / zero twitching:**
  - Use `minmax(0, 1fr)` on all CSS grids and `min-width: 0; overflow: hidden` on cards/rows.
  - Truncate long domains with `text-overflow: ellipsis` + full domain in `title`.
  - Use fixed-height scrollable lists, DOM diffing (`setHtml()`), and in-place chart bar height updates.
  - Anchor the header clock to ESP32's NTP `epoch` + `tz` and tick smoothly per second on the client in **12-hour AM/PM** format.

---

## 6. Build & Verification Checklist
- Build with `pio run` — must compile with **zero warnings** (`-Wall -Wextra`).
- When editing `web/index.html`, always upload LittleFS with `pio run -t uploadfs`.
- When editing `scripts/build_blocklist.py` or `lists/sources.json`, run `python scripts/build_blocklist.py` and confirm `truncated: 0` and total size `< 2,550,000` bytes.
- After flashing firmware, verify free heap, blocklist load, and live DNS resolution (`adblock.lan`, blocked domain, cached allowed domain).
