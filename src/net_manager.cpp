#include "net_manager.h"
#include "config.h"
#include "dns_server.h"
#include "led.h"
#include "stats.h"
#include "updater.h"

#include <ESPmDNS.h>
#include <WiFi.h>
#include <esp_timer.h>
#include <freertos/FreeRTOS.h>
#include <freertos/task.h>
#include <lwip/dns.h>
#include <lwip/inet.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

NetManager gNet;
StatusLed gLed;

static constexpr uint32_t STA_CONNECT_TIMEOUT_MS = 15000;
static constexpr uint32_t STA_RETRY_INTERVAL_MS = 30000;
static constexpr uint32_t NTP_RESYNC_INTERVAL_MS = 6UL * 3600UL * 1000UL;

void NetManager::begin() {
    WiFi.persistent(false);
    WiFi.setHostname("esp-adblock");
    WiFi.setSleep(false);

    const AppConfig& cfg = gConfig.lockRead();
    bool hasSsid = (cfg.wifiSsid[0] != '\0');
    gConfig.unlockRead();

    if (hasSsid) {
        startStaConnect();
    } else {
        Serial.println("[NET] No Wi-Fi configured -> starting AP ESP-ADBLOCK (10.0.0.1)");
        startAp();
    }
}

void NetManager::startTask() {
    // Pinned to Core 0 (PRO_CPU) alongside Wi-Fi/lwIP/AsyncTCP
    xTaskCreatePinnedToCore(
        taskEntry,
        "net_task",
        4608,
        this,
        1,
        nullptr,
        0
    );
}

void NetManager::taskEntry(void* arg) {
    static_cast<NetManager*>(arg)->runLoop();
}

void NetManager::startAp() {
    if (_apActive) return;

    WiFi.mode(_staConnecting ? WIFI_AP_STA : WIFI_AP);
    IPAddress apIp(AP_IP_OCTETS[0], AP_IP_OCTETS[1], AP_IP_OCTETS[2], AP_IP_OCTETS[3]);
    IPAddress apMask(AP_MASK_OCTETS[0], AP_MASK_OCTETS[1], AP_MASK_OCTETS[2], AP_MASK_OCTETS[3]);
    WiFi.softAPConfig(apIp, apIp, apMask);
    WiFi.softAP(AP_SSID, AP_PASS, 1, false, 4);

    _apActive = true;
    gDnsServer.setCaptiveMode(!isStaConnected());
    gDnsServer.setLocalIp((uint32_t)apIp);

    char ipBuf[16];
    getIpString(ipBuf, sizeof(ipBuf));
    Serial.printf("[NET] AP Active: SSID=%s PASS=%s IP=%s\n", AP_SSID, AP_PASS, ipBuf);
}

void NetManager::stopAp() {
    if (!_apActive) return;
    WiFi.softAPdisconnect(true);
    WiFi.mode(WIFI_STA);
    _apActive = false;
    Serial.println("[NET] Fallback AP stopped (STA connected)");
}

void NetManager::applyInternalDns() {
    char pri[16], sec[16];
    const AppConfig& cfg = gConfig.lockRead();
    copyStr(pri, sizeof(pri), cfg.primaryDns);
    copyStr(sec, sizeof(sec), cfg.secondaryDns);
    gConfig.unlockRead();
    ip_addr_t d1{}, d2{};
    if (ipaddr_aton(pri, &d1)) dns_setserver(0, &d1);
    if (ipaddr_aton(sec, &d2)) dns_setserver(1, &d2);
}

void NetManager::startStaConnect() {
    char ssid[33], pass[65], staticIp[16], gwStr[16], snStr[16], pri[16], sec[16];
    const AppConfig& cfg = gConfig.lockRead();
    copyStr(ssid, sizeof(ssid), cfg.wifiSsid);
    copyStr(pass, sizeof(pass), cfg.wifiPass);
    bool useStat = cfg.useStaticIp;
    copyStr(staticIp, sizeof(staticIp), cfg.staticIp);
    copyStr(gwStr, sizeof(gwStr), cfg.gateway);
    copyStr(snStr, sizeof(snStr), cfg.subnet);
    copyStr(pri, sizeof(pri), cfg.primaryDns);
    copyStr(sec, sizeof(sec), cfg.secondaryDns);
    gConfig.unlockRead();

    if (ssid[0] == '\0') {
        startAp();
        return;
    }

    WiFi.mode(_apActive ? WIFI_AP_STA : WIFI_STA);
    if (useStat) {
        IPAddress ip, gw, sn, d1, d2;
        if (ip.fromString(staticIp) && gw.fromString(gwStr) && sn.fromString(snStr)) {
            d1.fromString(pri);
            d2.fromString(sec);
            WiFi.config(ip, gw, sn, d1, d2);
        }
    } else {
        IPAddress zero(0, 0, 0, 0);
        WiFi.config(zero, zero, zero);
    }

    WiFi.begin(ssid, pass);
    _staConnecting = true;
    _connectStartMs = millis();
    Serial.printf("[NET] Connecting to Wi-Fi '%s'...\n", ssid);
}

void NetManager::requestWifiApply() {
    _pendingWifiApply = true;
}

void NetManager::requestNtpSync() {
    _pendingNtpSync = true;
}

void NetManager::requestReboot() {
    _pendingReboot = true;
    _rebootAtMs = millis() + 400;
}

void NetManager::syncNtpInternal() {
    if (!isStaConnected()) return;
    char srv[64];
    const AppConfig& cfg = gConfig.lockRead();
    copyStr(srv, sizeof(srv), cfg.ntpServer[0] ? cfg.ntpServer : "pool.ntp.org");
    int16_t tzMin = cfg.utcOffsetMinutes;
    gConfig.unlockRead();

    long offsetSec = (long)tzMin * 60L;
    configTime(offsetSec, 0, srv, "time.cloudflare.com", "time.google.com");
    _lastNtpSyncMs = millis();
    Serial.printf("[NTP] Sync requested (%s, UTC%+d:%02d)\n",
                  srv, tzMin / 60, abs(tzMin % 60));
}

bool NetManager::isTimeSynced() const {
    return time(nullptr) > 1700000000;
}

uint32_t NetManager::getEpoch() const {
    time_t now = time(nullptr);
    return (now > 1700000000) ? (uint32_t)now : 0;
}

void NetManager::getTimeString(char* out, size_t outSize) const {
    if (!isTimeSynced()) {
        copyStr(out, outSize, "--:--:--");
        return;
    }
    struct tm tmNow{};
    if (!getLocalTime(&tmNow, 5)) {
        copyStr(out, outSize, "--:--:--");
        return;
    }
    snprintf(out, outSize, "%02d:%02d:%02d", tmNow.tm_hour, tmNow.tm_min, tmNow.tm_sec);
}

void NetManager::getDateTimeString(uint32_t epoch, char* out, size_t outSize) const {
    if (epoch < 1700000000) {
        copyStr(out, outSize, "Never");
        return;
    }
    const AppConfig& cfg = gConfig.lockRead();
    int16_t tzMin = cfg.utcOffsetMinutes;
    gConfig.unlockRead();
    time_t t = (time_t)epoch + (time_t)tzMin * 60;
    struct tm tmVal{};
    gmtime_r(&t, &tmVal);
    snprintf(out, outSize, "%04d-%02d-%02d %02d:%02d",
             tmVal.tm_year + 1900, tmVal.tm_mon + 1, tmVal.tm_mday,
             tmVal.tm_hour, tmVal.tm_min);
}

bool NetManager::isStaConnected() const {
    return WiFi.status() == WL_CONNECTED;
}

void NetManager::getIpString(char* out, size_t outSize) const {
    IPAddress ip = isStaConnected() ? WiFi.localIP() : WiFi.softAPIP();
    snprintf(out, outSize, "%u.%u.%u.%u", ip[0], ip[1], ip[2], ip[3]);
}

void NetManager::getSsidString(char* out, size_t outSize) const {
    if (isStaConnected()) {
        const AppConfig& cfg = gConfig.lockRead();
        if (cfg.wifiSsid[0]) {
            copyStr(out, outSize, cfg.wifiSsid);
            gConfig.unlockRead();
            return;
        }
        gConfig.unlockRead();
    }
    copyStr(out, outSize, AP_SSID);
}

int32_t NetManager::getRssi() const {
    return isStaConnected() ? WiFi.RSSI() : 0;
}

void NetManager::getCpuUsage(uint8_t& core0Pct, uint8_t& core1Pct) const {
    core0Pct = _cpu0Pct;
    core1Pct = _cpu1Pct;
}

void NetManager::sampleCpuUsage() {
    uint32_t nowMs = millis();
    if (_lastCpuSampleMs != 0 && (nowMs - _lastCpuSampleMs) < 1000UL) return;
    _lastCpuSampleMs = nowMs;

    uint32_t nowUs = (uint32_t)esp_timer_get_time();
    uint32_t idle0 = (uint32_t)ulTaskGetIdleRunTimeCounterForCore(0);
    uint32_t idle1 = (uint32_t)ulTaskGetIdleRunTimeCounterForCore(1);

    if (_prevTotalUs != 0) {
        uint32_t dt = nowUs - _prevTotalUs;
        if (dt > 10000u) {
            uint32_t di0 = idle0 - _prevIdle0Us;
            uint32_t di1 = idle1 - _prevIdle1Us;
            uint32_t busy0 = (di0 >= dt) ? 0u : ((dt - di0) * 100u / dt);
            uint32_t busy1 = (di1 >= dt) ? 0u : ((dt - di1) * 100u / dt);
            _cpu0Pct = (uint8_t)(busy0 > 100u ? 100u : busy0);
            _cpu1Pct = (uint8_t)(busy1 > 100u ? 100u : busy1);
        }
    }
    _prevTotalUs = nowUs;
    _prevIdle0Us = idle0;
    _prevIdle1Us = idle1;
}

void NetManager::runLoop() {
    Serial.printf("[NET] Core %d: Management task running\n", xPortGetCoreID());

    while (true) {
        uint32_t now = millis();

        if (_pendingReboot && (int32_t)(now - _rebootAtMs) >= 0) {
            gStats.persistIfNeeded(true);
            ESP.restart();
        }

        if (_pendingWifiApply) {
            _pendingWifiApply = false;
            _wasConnected = false;
            _mdnsStarted = false;
            WiFi.disconnect(false, false);
            const AppConfig& cfg = gConfig.lockRead();
            bool hasSsid = (cfg.wifiSsid[0] != '\0');
            gConfig.unlockRead();
            if (hasSsid) {
                startStaConnect();
            } else {
                _staConnecting = false;
                startAp();
            }
        }

        if (_pendingNtpSync) {
            _pendingNtpSync = false;
            syncNtpInternal();
        }

        bool connected = isStaConnected();
        if (connected) {
            if (!_wasConnected) {
                _wasConnected = true;
                _staConnecting = false;

                IPAddress ip = WiFi.localIP();
                gDnsServer.setCaptiveMode(false);
                gDnsServer.setLocalIp((uint32_t)ip);
                applyInternalDns();

                if (_apActive) stopAp();

                if (!_mdnsStarted && MDNS.begin("esp-adblock")) {
                    MDNS.addService("http", "tcp", 80);
                    _mdnsStarted = true;
                }

                char ipBuf[16];
                getIpString(ipBuf, sizeof(ipBuf));
                Serial.printf("[NET] Connected! IP=%s RSSI=%d dBm\n", ipBuf, (int)WiFi.RSSI());
                syncNtpInternal();
            } else if (millis() - _lastNtpSyncMs >= NTP_RESYNC_INTERVAL_MS) {
                syncNtpInternal();
            }
        } else {
            if (_wasConnected) {
                _wasConnected = false;
                _mdnsStarted = false;
                _lastRetryMs = now;
                Serial.println("[NET] Wi-Fi lost -> reconnecting...");
                startStaConnect();
            }

            if (_staConnecting && (now - _connectStartMs >= STA_CONNECT_TIMEOUT_MS)) {
                _staConnecting = false;
                _lastRetryMs = now;
                Serial.println("[NET] Wi-Fi connect timeout -> enabling AP ESP-ADBLOCK (10.0.0.1)");
                startAp();
            }

            if (!_staConnecting && (now - _lastRetryMs >= STA_RETRY_INTERVAL_MS)) {
                const AppConfig& cfg = gConfig.lockRead();
                bool hasSsid = (cfg.wifiSsid[0] != '\0');
                gConfig.unlockRead();
                if (hasSsid) {
                    _lastRetryMs = now;
                    startStaConnect();
                }
            }
        }

        sampleCpuUsage();
        gConfig.checkPauseExpiry();
        gUpdater.checkSchedule();
        gStats.persistIfNeeded(false);
        gLed.tick(connected, _apActive, gUpdater.getStatus().state == UPD_RUNNING);

        vTaskDelay(pdMS_TO_TICKS(50));
    }
}
