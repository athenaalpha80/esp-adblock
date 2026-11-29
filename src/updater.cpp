#include "updater.h"
#include "blocklist.h"
#include "config.h"
#include "net_manager.h"

#include <HTTPClient.h>
#include <WiFiClient.h>
#include <WiFiClientSecure.h>
#include <freertos/FreeRTOS.h>
#include <freertos/task.h>
#include <stdio.h>
#include <string.h>

BlocklistUpdater gUpdater;

// Fixed download chunk buffer (used only by single updater task)
static uint8_t sDlBuf[1024];

void BlocklistUpdater::begin() {
    _lastScheduleCheckMs = millis();
}

UpdateStatus BlocklistUpdater::getStatus() const {
    return _status;
}

void BlocklistUpdater::setStatus(UpdateState st, uint8_t pct, uint32_t done, uint32_t total, const char* msg) {
    _status.state = st;
    _status.percent = pct;
    _status.bytesDone = done;
    _status.bytesTotal = total;
    copyStr(_status.message, sizeof(_status.message), msg);
}

bool BlocklistUpdater::triggerNow(const char* overrideUrl) {
    if (_running) return false;
    if (!gNet.isStaConnected()) {
        setStatus(UPD_ERROR, 0, 0, 0, "Wi-Fi not connected");
        return false;
    }

    char urlBuf[MAX_URL_LEN];
    if (overrideUrl && overrideUrl[0] != '\0') {
        copyStr(urlBuf, sizeof(urlBuf), overrideUrl);
    } else {
        const AppConfig& cfg = gConfig.lockRead();
        copyStr(urlBuf, sizeof(urlBuf), cfg.blocklistUrl);
        gConfig.unlockRead();
    }

    if (strlen(urlBuf) < 8 ||
        (strncmp(urlBuf, "http://", 7) != 0 && strncmp(urlBuf, "https://", 8) != 0)) {
        setStatus(UPD_ERROR, 0, 0, 0, "Invalid blocklist URL");
        return false;
    }

    copyStr(_targetUrl, sizeof(_targetUrl), urlBuf);
    _running = true;
    setStatus(UPD_RUNNING, 0, 0, 0, "Connecting...");

    // Run downloader on Core 0 so Core 1 DNS stays 100% dedicated
    BaseType_t ok = xTaskCreatePinnedToCore(
        taskEntry,
        "upd_task",
        9216,
        this,
        1,
        nullptr,
        0
    );
    if (ok != pdPASS) {
        _running = false;
        setStatus(UPD_ERROR, 0, 0, 0, "Task alloc failed");
        return false;
    }
    return true;
}

void BlocklistUpdater::taskEntry(void* arg) {
    static_cast<BlocklistUpdater*>(arg)->runUpdateTask();
    vTaskDelete(nullptr);
}

void BlocklistUpdater::runUpdateTask() {
    Serial.printf("[UPDATER] Core %d: Pulling %s\n", xPortGetCoreID(), _targetUrl);

    HTTPClient http;
    WiFiClient plainClient;
    WiFiClientSecure tlsClient;

    bool isHttps = (strncmp(_targetUrl, "https://", 8) == 0);
    bool began = false;
    if (isHttps) {
        tlsClient.setInsecure();
        tlsClient.setTimeout(20);
        began = http.begin(tlsClient, _targetUrl);
    } else {
        plainClient.setTimeout(20);
        began = http.begin(plainClient, _targetUrl);
    }

    if (!began) {
        setStatus(UPD_ERROR, 0, 0, 0, "HTTP init failed");
        _running = false;
        return;
    }

    http.setUserAgent("ESP-ADBLOCK/1.0");
    http.setFollowRedirects(HTTPC_STRICT_FOLLOW_REDIRECTS);
    http.setRedirectLimit(6);
    http.setTimeout(25000);

    int code = http.GET();
    if (code != HTTP_CODE_OK) {
        char msg[48];
        snprintf(msg, sizeof(msg), "HTTP error %d", code);
        setStatus(UPD_ERROR, 0, 0, 0, msg);
        http.end();
        _running = false;
        return;
    }

    WiFiClient* stream = http.getStreamPtr();
    if (!stream) {
        setStatus(UPD_ERROR, 0, 0, 0, "No stream");
        http.end();
        _running = false;
        return;
    }

    BlocklistHeader hdr{};
    uint8_t* hdrPtr = reinterpret_cast<uint8_t*>(&hdr);
    size_t hdrRead = 0;
    uint32_t waitStart = millis();
    while (hdrRead < sizeof(hdr) && (millis() - waitStart < 15000)) {
        int avail = stream->available();
        if (avail > 0) {
            int r = stream->readBytes(hdrPtr + hdrRead, sizeof(hdr) - hdrRead);
            if (r > 0) {
                hdrRead += (size_t)r;
                waitStart = millis();
            }
        } else if (!http.connected()) {
            break;
        } else {
            vTaskDelay(pdMS_TO_TICKS(10));
        }
    }

    if (hdrRead != sizeof(hdr)) {
        setStatus(UPD_ERROR, 0, 0, 0, "Header read timeout");
        http.end();
        _running = false;
        return;
    }

    char err[64] = {0};
    if (!gBlocklist.beginUpdate(hdr, err, sizeof(err))) {
        setStatus(UPD_ERROR, 0, 0, 0, err);
        http.end();
        _running = false;
        return;
    }

    uint32_t payloadTotal = hdr.totalBytes - EADB_HEADER_SIZE;
    uint32_t payloadDone = 0;
    setStatus(UPD_RUNNING, 1, 0, payloadTotal, "Downloading...");

    uint32_t lastDataMs = millis();
    bool failed = false;

    while (payloadDone < payloadTotal) {
        int avail = stream->available();
        if (avail > 0) {
            size_t want = min((size_t)sizeof(sDlBuf), (size_t)(payloadTotal - payloadDone));
            int r = stream->readBytes(sDlBuf, want);
            if (r > 0) {
                if (!gBlocklist.writeUpdatePayload(sDlBuf, (size_t)r, err, sizeof(err))) {
                    failed = true;
                    break;
                }
                payloadDone += (uint32_t)r;
                lastDataMs = millis();
                uint8_t pct = (uint8_t)((uint64_t)payloadDone * 99ULL / payloadTotal);
                setStatus(UPD_RUNNING, pct, payloadDone, payloadTotal, "Flashing...");
            }
        } else if (!http.connected()) {
            copyStr(err, sizeof(err), "Connection dropped");
            failed = true;
            break;
        } else if (millis() - lastDataMs > 20000) {
            copyStr(err, sizeof(err), "Stream timeout");
            failed = true;
            break;
        } else {
            vTaskDelay(pdMS_TO_TICKS(5));
        }
    }

    http.end();

    if (failed) {
        gBlocklist.abortUpdate();
        setStatus(UPD_ERROR, 0, payloadDone, payloadTotal, err);
        Serial.printf("[UPDATER] Failed: %s\n", err);
        _running = false;
        return;
    }

    setStatus(UPD_RUNNING, 99, payloadDone, payloadTotal, "Verifying CRC...");
    if (!gBlocklist.finishUpdate(err, sizeof(err))) {
        setStatus(UPD_ERROR, 0, payloadDone, payloadTotal, err);
        Serial.printf("[UPDATER] Commit failed: %s\n", err);
        _running = false;
        return;
    }

    uint32_t nowEpoch = gNet.getEpoch();
    if (nowEpoch > 0) {
        gConfig.saveLastUpdate(nowEpoch);
    }

    char doneMsg[64];
    snprintf(doneMsg, sizeof(doneMsg), "Loaded %u domains", (unsigned)hdr.domainCount);
    setStatus(UPD_OK, 100, payloadTotal, payloadTotal, doneMsg);
    Serial.printf("[UPDATER] Success! %u domains, %u IPs\n", (unsigned)hdr.domainCount, (unsigned)hdr.ipCount);
    _running = false;
}

void BlocklistUpdater::checkSchedule() {
    if (_running) return;
    uint32_t nowMs = millis();
    if (nowMs - _lastScheduleCheckMs < 60000UL) return;
    _lastScheduleCheckMs = nowMs;

    const AppConfig& cfg = gConfig.lockRead();
    uint16_t ivHours = cfg.updateIntervalHours;
    size_t urlLen = strlen(cfg.blocklistUrl);
    uint32_t lastUpd = cfg.lastUpdateEpoch;
    gConfig.unlockRead();

    if (ivHours == 0 || urlLen < 8) return;
    if (!gNet.isStaConnected() || !gNet.isTimeSynced()) return;

    uint32_t nowEpoch = gNet.getEpoch();
    uint32_t intervalSec = (uint32_t)ivHours * 3600u;
    if (lastUpd == 0 || (nowEpoch > lastUpd && (nowEpoch - lastUpd) >= intervalSec)) {
        Serial.println("[UPDATER] Scheduled auto-update triggered");
        triggerNow();
    }
}
