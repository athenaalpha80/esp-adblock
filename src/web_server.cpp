#include "web_server.h"
#include "blocklist.h"
#include "config.h"
#include "dns_server.h"
#include "net_manager.h"
#include "stats.h"
#include "updater.h"

#include <ESPAsyncWebServer.h>
#include <LittleFS.h>
#include <WiFi.h>
#include <freertos/FreeRTOS.h>
#include <freertos/semphr.h>
#include <mbedtls/sha256.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

AdblockWebServer gWebServer;

static AsyncWebServer server(80);
static SemaphoreHandle_t sJsonMutex = nullptr;
static char sJsonBuf[5632]; // Fixed static JSON buffer - zero heap churn

struct JsonWriter {
    char* buf;
    size_t cap;
    size_t pos;

    JsonWriter(char* b, size_t c) : buf(b), cap(c), pos(0) {
        if (cap > 0) buf[0] = '\0';
    }

    void raw(const char* s) {
        if (!s) return;
        while (*s && pos + 1 < cap) buf[pos++] = *s++;
        buf[pos] = '\0';
    }

    void ch(char c) {
        if (pos + 1 < cap) {
            buf[pos++] = c;
            buf[pos] = '\0';
        }
    }

    void fmt(const char* f, ...) {
        if (pos + 1 >= cap) return;
        va_list ap;
        va_start(ap, f);
        int n = vsnprintf(buf + pos, cap - pos, f, ap);
        va_end(ap);
        if (n > 0) {
            size_t adv = (size_t)n;
            pos = (pos + adv < cap) ? (pos + adv) : (cap - 1);
        }
    }

    void esc(const char* s) {
        if (!s) return;
        while (*s && pos + 2 < cap) {
            unsigned char c = (unsigned char)*s++;
            if (c == '"' || c == '\\') {
                buf[pos++] = '\\';
                buf[pos++] = (char)c;
            } else if (c == '\n') {
                buf[pos++] = '\\';
                buf[pos++] = 'n';
            } else if (c == '\r') {
                buf[pos++] = '\\';
                buf[pos++] = 'r';
            } else if (c >= 0x20) {
                buf[pos++] = (char)c;
            }
        }
        buf[pos] = '\0';
    }
};

// --- Expiring Signed Cookie Auth (SHA-256 keyed by NVS secret) ---
static void computeAuthSig(const char* secret, uint32_t expEpoch, char outHex[17]) {
    char msg[48];
    int mlen = snprintf(msg, sizeof(msg), "%s:%08x", secret, (unsigned)expEpoch);
    uint8_t digest[32];
    mbedtls_sha256((const uint8_t*)msg, (size_t)mlen, digest, 0);
    for (int i = 0; i < 8; ++i) {
        snprintf(outHex + i * 2, 3, "%02x", digest[i]);
    }
    outHex[16] = '\0';
}

static bool constTimeEq(const char* a, const char* b, size_t n) {
    uint8_t diff = 0;
    for (size_t i = 0; i < n; ++i) diff |= (uint8_t)(a[i] ^ b[i]);
    return diff == 0;
}

static void attachAuthCookie(AsyncWebServerResponse* res, const char* secret, uint16_t expireDays) {
    uint32_t nowEp = gNet.getEpoch();
    uint32_t maxAge = (uint32_t)expireDays * 86400UL;
    uint32_t expEp = (nowEp > 1700000000) ? (nowEp + maxAge) : 0;
    char sig[17];
    computeAuthSig(secret, expEp, sig);

    char cookie[128];
    snprintf(cookie, sizeof(cookie),
             "eadb_auth=%08x.%s; Path=/; Max-Age=%lu; HttpOnly; SameSite=Lax",
             (unsigned)expEp, sig, (unsigned long)maxAge);
    res->addHeader("Set-Cookie", cookie);
}

static bool checkAuth(AsyncWebServerRequest* req) {
    char pin[24], secret[17];
    const AppConfig& cfg = gConfig.lockRead();
    copyStr(pin, sizeof(pin), cfg.authPin);
    copyStr(secret, sizeof(secret), cfg.authSecret);
    gConfig.unlockRead();

    if (pin[0] == '\0') return true; // Auth disabled

    if (req->hasHeader("Cookie")) {
        const AsyncWebHeader* hdr = req->getHeader("Cookie");
        if (hdr) {
            const char* cstr = hdr->value().c_str();
            const char* p = strstr(cstr, "eadb_auth=");
            if (p) {
                p += 10;
                // Expect exactly 8 hex + '.' + 16 hex = 25 chars
                if (strlen(p) >= 25 && p[8] == '.') {
                    char expHex[9];
                    memcpy(expHex, p, 8);
                    expHex[8] = '\0';
                    uint32_t expEp = (uint32_t)strtoul(expHex, nullptr, 16);

                    char expectedSig[17];
                    computeAuthSig(secret, expEp, expectedSig);
                    if (constTimeEq(p + 9, expectedSig, 16)) {
                        uint32_t nowEp = gNet.getEpoch();
                        if (expEp == 0 || nowEp == 0 || expEp > nowEp) {
                            return true;
                        }
                    }
                }
            }
        }
    }

    req->send(401, "application/json", "{\"authRequired\":true}");
    return false;
}

static void copyParam(AsyncWebServerRequest* req, const char* name, char* dst, size_t dstSize, bool post = true) {
    if (!dst || dstSize == 0) return;
    dst[0] = '\0';
    if (req->hasParam(name, post)) {
        const AsyncWebParameter* p = req->getParam(name, post);
        if (p) copyStr(dst, dstSize, p->value().c_str());
    }
}

static bool hasParamFlag(AsyncWebServerRequest* req, const char* name, bool post = true) {
    return req->hasParam(name, post);
}

static void handleRoot(AsyncWebServerRequest* req) {
    if (LittleFS.exists("/index.html.gz")) {
        AsyncWebServerResponse* res = req->beginResponse(LittleFS, "/index.html.gz", "text/html; charset=utf-8");
        res->addHeader("Content-Encoding", "gzip");
        res->addHeader("Cache-Control", "no-cache");
        req->send(res);
    } else if (LittleFS.exists("/index.html")) {
        req->send(LittleFS, "/index.html", "text/html; charset=utf-8");
    } else {
        req->send(500, "text/plain", "UI missing - run uploadfs");
    }
}

static void handleCaptiveRedirect(AsyncWebServerRequest* req) {
    if (gNet.isApActive() && !gNet.isStaConnected()) {
        req->redirect("http://10.0.0.1/");
    } else {
        req->send(404, "text/plain", "Not found");
    }
}

static void handleLogin(AsyncWebServerRequest* req) {
    char tryPin[24], realPin[24], secret[17];
    copyParam(req, "pin", tryPin, sizeof(tryPin));

    const AppConfig& cfg = gConfig.lockRead();
    copyStr(realPin, sizeof(realPin), cfg.authPin);
    copyStr(secret, sizeof(secret), cfg.authSecret);
    uint16_t expDays = cfg.authExpireDays;
    gConfig.unlockRead();

    if (realPin[0] == '\0' || strcmp(tryPin, realPin) == 0) {
        AsyncWebServerResponse* res = req->beginResponse(200, "application/json", "{\"ok\":true}");
        if (realPin[0] != '\0') attachAuthCookie(res, secret, expDays);
        req->send(res);
    } else {
        req->send(403, "application/json", "{\"ok\":false,\"error\":\"Wrong PIN\"}");
    }
}

static void handleLogout(AsyncWebServerRequest* req) {
    char allFlag[4];
    copyParam(req, "all", allFlag, sizeof(allFlag));
    if (allFlag[0] == '1') {
        if (!checkAuth(req)) return;
        gConfig.rotateAuthSecret();
    }
    AsyncWebServerResponse* res = req->beginResponse(200, "application/json", "{\"ok\":true}");
    res->addHeader("Set-Cookie", "eadb_auth=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax");
    req->send(res);
}

static void handleStatus(AsyncWebServerRequest* req) {
    if (!checkAuth(req)) return;
    if (xSemaphoreTake(sJsonMutex, pdMS_TO_TICKS(250)) != pdTRUE) {
        req->send(503, "application/json", "{\"error\":\"busy\"}");
        return;
    }

    static StatsSnapshot st;
    gStats.snapshot(st);
    const AppConfig& cfg = gConfig.lockRead();
    bool adEn = cfg.adblockEnabled;
    bool authEn = (cfg.authPin[0] != '\0');
    uint32_t lastUpdEpoch = cfg.lastUpdateEpoch;
    int16_t tzMin = cfg.utcOffsetMinutes;
    gConfig.unlockRead();

    uint32_t pauseRem = gConfig.getPauseRemainingSec();
    BlocklistInfo bl = gBlocklist.getInfo();
    UpdateStatus up = gUpdater.getStatus();

    char ssidBuf[33], ipBuf[16], clkBuf[16], lastUpdBuf[32];
    gNet.getSsidString(ssidBuf, sizeof(ssidBuf));
    gNet.getIpString(ipBuf, sizeof(ipBuf));
    gNet.getTimeString(clkBuf, sizeof(clkBuf));
    gNet.getDateTimeString(lastUpdEpoch, lastUpdBuf, sizeof(lastUpdBuf));

    JsonWriter w(sJsonBuf, sizeof(sJsonBuf));
    w.fmt("{\"enabled\":%s,\"pauseRem\":%u,\"auth\":%s",
          adEn ? "true" : "false", (unsigned)pauseRem, authEn ? "true" : "false");

    w.fmt(",\"net\":{\"sta\":%s,\"ap\":%s,\"ssid\":\"",
          gNet.isStaConnected() ? "true" : "false",
          gNet.isApActive() ? "true" : "false");
    w.esc(ssidBuf);
    w.fmt("\",\"ip\":\"%s\",\"rssi\":%ld}", ipBuf, (long)gNet.getRssi());

    w.fmt(",\"time\":{\"synced\":%s,\"epoch\":%u,\"tz\":%d,\"clock\":\"%s\",\"lastUpdate\":\"%s\",\"lastUpdateEpoch\":%u}",
          gNet.isTimeSynced() ? "true" : "false",
          (unsigned)gNet.getEpoch(), (int)tzMin, clkBuf, lastUpdBuf, (unsigned)lastUpdEpoch);

    w.fmt(",\"stats\":{\"total\":%llu,\"blocked\":%llu,\"cached\":%llu,\"ipBlocked\":%llu,\"bytesSaved\":%llu}",
          (unsigned long long)st.totalQueries,
          (unsigned long long)st.blockedQueries,
          (unsigned long long)st.cachedQueries,
          (unsigned long long)st.ipBlockedQueries,
          (unsigned long long)st.bytesSaved);

    w.fmt(",\"list\":{\"valid\":%s,\"domains\":%u,\"ips\":%u,\"bytes\":%u,\"partSize\":%u,\"label\":\"",
          bl.valid ? "true" : "false",
          (unsigned)bl.domainCount, (unsigned)bl.ipCount,
          (unsigned)bl.totalBytes, (unsigned)bl.partitionSize);
    w.esc(bl.label);
    w.raw("\"}");

    w.fmt(",\"update\":{\"state\":%u,\"pct\":%u,\"done\":%u,\"total\":%u,\"msg\":\"",
          (unsigned)up.state, (unsigned)up.percent,
          (unsigned)up.bytesDone, (unsigned)up.bytesTotal);
    w.esc(up.message);
    w.raw("\"}");

    uint8_t cpu0 = 0, cpu1 = 0;
    gNet.getCpuUsage(cpu0, cpu1);
    w.fmt(",\"sys\":{\"uptime\":%lu,\"heap\":%u,\"minHeap\":%u,\"cpu0\":%u,\"cpu1\":%u}",
          (unsigned long)(millis() / 1000UL),
          (unsigned)ESP.getFreeHeap(),
          (unsigned)ESP.getMinFreeHeap(),
          (unsigned)cpu0,
          (unsigned)cpu1);

    w.raw(",\"hours\":[");
    for (int i = 0; i < 24; ++i) {
        if (i > 0) w.ch(',');
        w.fmt("{\"t\":%u,\"b\":%u}", (unsigned)st.hours[i].total, (unsigned)st.hours[i].blocked);
    }

    w.raw("],\"top\":[");
    for (size_t i = 0; i < st.topCount; ++i) {
        if (i > 0) w.ch(',');
        w.raw("{\"d\":\"");
        w.esc(st.top[i].domain);
        w.fmt("\",\"c\":%u}", (unsigned)st.top[i].count);
    }

    w.raw("],\"clients\":[");
    for (size_t i = 0; i < st.clientCount; ++i) {
        if (i > 0) w.ch(',');
        uint32_t ip = st.clients[i].ip;
        char cIp[16], cName[20];
        snprintf(cIp, sizeof(cIp), "%u.%u.%u.%u",
                 (unsigned)((ip >> 24) & 0xFF), (unsigned)((ip >> 16) & 0xFF),
                 (unsigned)((ip >> 8) & 0xFF), (unsigned)(ip & 0xFF));
        gConfig.findDeviceName(cIp, cName, sizeof(cName));
        w.fmt("{\"ip\":\"%s\",\"n\":\"", cIp);
        w.esc(cName);
        w.fmt("\",\"t\":%u,\"b\":%u}", (unsigned)st.clients[i].total, (unsigned)st.clients[i].blocked);
    }

    w.raw("],\"recent\":[");
    for (size_t i = 0; i < st.recentCount; ++i) {
        if (i > 0) w.ch(',');
        uint32_t ip = st.recent[i].clientIp;
        char cIp[16], cName[20];
        snprintf(cIp, sizeof(cIp), "%u.%u.%u.%u",
                 (unsigned)((ip >> 24) & 0xFF), (unsigned)((ip >> 16) & 0xFF),
                 (unsigned)((ip >> 8) & 0xFF), (unsigned)(ip & 0xFF));
        gConfig.findDeviceName(cIp, cName, sizeof(cName));
        w.raw("{\"d\":\"");
        w.esc(st.recent[i].domain);
        w.fmt("\",\"ip\":\"%s\",\"n\":\"", cIp);
        w.esc(cName);
        w.fmt("\",\"b\":%u,\"c\":%u,\"ms\":%u}",
              (unsigned)st.recent[i].blocked,
              (unsigned)st.recent[i].cached,
              (unsigned)st.recent[i].latencyMs);
    }
    w.raw("]}");

    req->send(200, "application/json", sJsonBuf);
    xSemaphoreGive(sJsonMutex);
}

static void handleGetConfig(AsyncWebServerRequest* req) {
    if (!checkAuth(req)) return;
    if (xSemaphoreTake(sJsonMutex, pdMS_TO_TICKS(250)) != pdTRUE) {
        req->send(503, "application/json", "{\"error\":\"busy\"}");
        return;
    }

    const AppConfig& c = gConfig.lockRead();

    JsonWriter w(sJsonBuf, sizeof(sJsonBuf));
    w.raw("{\"wifiSsid\":\""); w.esc(c.wifiSsid);
    w.fmt("\",\"useStaticIp\":%s,\"staticIp\":\"", c.useStaticIp ? "true" : "false");
    w.esc(c.staticIp);
    w.raw("\",\"gateway\":\""); w.esc(c.gateway);
    w.raw("\",\"subnet\":\""); w.esc(c.subnet);
    w.raw("\",\"primaryDns\":\""); w.esc(c.primaryDns);
    w.raw("\",\"secondaryDns\":\""); w.esc(c.secondaryDns);
    w.fmt("\",\"blockMode\":%u,\"blocklistUrl\":\"", (unsigned)c.blockMode);
    w.esc(c.blocklistUrl);
    w.fmt("\",\"updateInterval\":%u,\"ntpServer\":\"", (unsigned)c.updateIntervalHours);
    w.esc(c.ntpServer);
    w.fmt("\",\"utcOffset\":%d,\"ledEnabled\":%s,\"authEnabled\":%s,\"authExpireDays\":%u,\"allowlist\":[",
          (int)c.utcOffsetMinutes,
          c.ledEnabled ? "true" : "false",
          c.authPin[0] ? "true" : "false",
          (unsigned)c.authExpireDays);

    for (uint8_t i = 0; i < c.allowCount; ++i) {
        if (i > 0) w.ch(',');
        w.ch('"'); w.esc(c.allowlist[i]); w.ch('"');
    }
    w.raw("],\"blocklist\":[");
    for (uint8_t i = 0; i < c.blockCount; ++i) {
        if (i > 0) w.ch(',');
        w.ch('"'); w.esc(c.customBlocklist[i]); w.ch('"');
    }
    w.raw("],\"localDns\":[");
    for (uint8_t i = 0; i < c.localDnsCount; ++i) {
        if (i > 0) w.ch(',');
        w.raw("{\"h\":\""); w.esc(c.localDns[i].host);
        w.raw("\",\"ip\":\""); w.esc(c.localDns[i].ip); w.raw("\"}");
    }
    w.raw("]}");
    gConfig.unlockRead();

    req->send(200, "application/json", sJsonBuf);
    xSemaphoreGive(sJsonMutex);
}

static void handlePostConfig(AsyncWebServerRequest* req) {
    if (!checkAuth(req)) return;
    char sec[16];
    copyParam(req, "section", sec, sizeof(sec));

    if (strcmp(sec, "wifi") == 0) {
        char ssid[33], pass[65], statFlag[4], ip[16], gw[16], sn[16];
        copyParam(req, "wifiSsid", ssid, sizeof(ssid));
        copyParam(req, "wifiPass", pass, sizeof(pass));
        copyParam(req, "useStaticIp", statFlag, sizeof(statFlag));
        copyParam(req, "staticIp", ip, sizeof(ip));
        copyParam(req, "gateway", gw, sizeof(gw));
        copyParam(req, "subnet", sn, sizeof(sn));

        gConfig.setWifi(ssid, pass, pass[0] != '\0', statFlag[0] == '1', ip, gw, sn);
        gNet.requestWifiApply();
        req->send(200, "application/json", "{\"ok\":true}");
        return;
    }

    if (strcmp(sec, "dns") == 0) {
        char pri[16], secDns[16], modeBuf[4];
        copyParam(req, "primaryDns", pri, sizeof(pri));
        copyParam(req, "secondaryDns", secDns, sizeof(secDns));
        copyParam(req, "blockMode", modeBuf, sizeof(modeBuf));

        gConfig.setDns(pri, secDns, (uint8_t)atoi(modeBuf));
        const AppConfig& cfg = gConfig.lockRead();
        copyStr(pri, sizeof(pri), cfg.primaryDns);
        copyStr(secDns, sizeof(secDns), cfg.secondaryDns);
        gConfig.unlockRead();
        gDnsServer.updateUpstreams(pri, secDns);
        req->send(200, "application/json", "{\"ok\":true}");
        return;
    }

    if (strcmp(sec, "feed") == 0) {
        char url[MAX_URL_LEN], intBuf[8];
        copyParam(req, "blocklistUrl", url, sizeof(url));
        copyParam(req, "updateInterval", intBuf, sizeof(intBuf));
        gConfig.setFeed(url, (uint16_t)atoi(intBuf));
        req->send(200, "application/json", "{\"ok\":true}");
        return;
    }

    if (strcmp(sec, "ntp") == 0) {
        char srv[64], tzBuf[8];
        copyParam(req, "ntpServer", srv, sizeof(srv));
        copyParam(req, "utcOffset", tzBuf, sizeof(tzBuf));
        gConfig.setNtp(srv, (int16_t)atoi(tzBuf));
        gNet.requestNtpSync();
        req->send(200, "application/json", "{\"ok\":true}");
        return;
    }

    if (strcmp(sec, "led") == 0) {
        char en[4];
        copyParam(req, "enabled", en, sizeof(en));
        gConfig.setLedEnabled(en[0] == '1');
        req->send(200, "application/json", "{\"ok\":true}");
        return;
    }

    if (strcmp(sec, "auth") == 0) {
        char pin[24], chg[4], expBuf[8];
        copyParam(req, "pin", pin, sizeof(pin));
        copyParam(req, "changePin", chg, sizeof(chg));
        copyParam(req, "expireDays", expBuf, sizeof(expBuf));
        uint16_t expDays = (uint16_t)atoi(expBuf);
        if (expDays < 1) expDays = 30;
        gConfig.setAuth(pin, chg[0] == '1', expDays);

        // Immediately issue a fresh cookie so the user stays logged in seamlessly
        char secret[17];
        bool hasPin = false;
        const AppConfig& cfg = gConfig.lockRead();
        hasPin = (cfg.authPin[0] != '\0');
        copyStr(secret, sizeof(secret), cfg.authSecret);
        expDays = cfg.authExpireDays;
        gConfig.unlockRead();

        AsyncWebServerResponse* res = req->beginResponse(200, "application/json", "{\"ok\":true}");
        if (hasPin) attachAuthCookie(res, secret, expDays);
        else res->addHeader("Set-Cookie", "eadb_auth=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax");
        req->send(res);
        return;
    }

    req->send(400, "application/json", "{\"ok\":false,\"error\":\"Invalid section\"}");
}

static void handleToggle(AsyncWebServerRequest* req) {
    if (!checkAuth(req)) return;
    char enBuf[4], durBuf[12];
    copyParam(req, "enabled", enBuf, sizeof(enBuf));
    copyParam(req, "duration", durBuf, sizeof(durBuf));
    uint32_t durSec = durBuf[0] ? (uint32_t)strtoul(durBuf, nullptr, 10) : 0;
    gConfig.setAdblockEnabled(enBuf[0] == '1', durSec);
    req->send(200, "application/json", "{\"ok\":true}");
}

static void handleUpdate(AsyncWebServerRequest* req) {
    if (!checkAuth(req)) return;
    char url[MAX_URL_LEN], intBuf[8];
    copyParam(req, "url", url, sizeof(url));
    if (url[0] != '\0') {
        const AppConfig& cfg = gConfig.lockRead();
        uint16_t iv = cfg.updateIntervalHours;
        gConfig.unlockRead();
        if (hasParamFlag(req, "updateInterval")) {
            copyParam(req, "updateInterval", intBuf, sizeof(intBuf));
            iv = (uint16_t)atoi(intBuf);
        }
        gConfig.setFeed(url, iv);
    }

    if (gUpdater.triggerNow(url[0] ? url : nullptr)) {
        req->send(200, "application/json", "{\"ok\":true}");
    } else {
        UpdateStatus st = gUpdater.getStatus();
        char resp[128];
        JsonWriter w(resp, sizeof(resp));
        w.raw("{\"ok\":false,\"error\":\"");
        w.esc(st.message);
        w.raw("\"}");
        req->send(200, "application/json", resp);
    }
}

static void handleRules(AsyncWebServerRequest* req) {
    if (!checkAuth(req)) return;
    char list[12], act[12], dom[MAX_DOMAIN_LEN];
    copyParam(req, "list", list, sizeof(list));
    copyParam(req, "action", act, sizeof(act));
    copyParam(req, "domain", dom, sizeof(dom));

    bool ok = false;
    if (strcmp(list, "allow") == 0) {
        ok = (strcmp(act, "add") == 0) ? gConfig.addAllowRule(dom) : gConfig.removeAllowRule(dom);
    } else if (strcmp(list, "block") == 0) {
        ok = (strcmp(act, "add") == 0) ? gConfig.addBlockRule(dom) : gConfig.removeBlockRule(dom);
    }
    if (ok) {
        gBlocklist.clearCache();
        req->send(200, "application/json", "{\"ok\":true}");
    } else {
        req->send(200, "application/json", "{\"ok\":false,\"error\":\"Invalid or full\"}");
    }
}

static void handleLocalDns(AsyncWebServerRequest* req) {
    if (!checkAuth(req)) return;
    char act[12], host[40], ip[16];
    copyParam(req, "action", act, sizeof(act));
    copyParam(req, "host", host, sizeof(host));
    copyParam(req, "ip", ip, sizeof(ip));

    bool ok = (strcmp(act, "add") == 0) ? gConfig.addLocalDns(host, ip) : gConfig.removeLocalDns(host);
    req->send(200, "application/json", ok ? "{\"ok\":true}" : "{\"ok\":false,\"error\":\"Invalid host/IP or full\"}");
}

static void handleClientName(AsyncWebServerRequest* req) {
    if (!checkAuth(req)) return;
    char ip[16], name[20];
    copyParam(req, "ip", ip, sizeof(ip));
    copyParam(req, "name", name, sizeof(name));

    bool ok = gConfig.setDeviceName(ip, name);
    req->send(200, "application/json", ok ? "{\"ok\":true}" : "{\"ok\":false,\"error\":\"Invalid IP or full\"}");
}

static void handleScan(AsyncWebServerRequest* req) {
    if (!checkAuth(req)) return;
    int n = WiFi.scanComplete();
    if (n == WIFI_SCAN_FAILED) {
        WiFi.scanNetworks(true, false);
        req->send(200, "application/json", "{\"scanning\":true,\"nets\":[]}");
        return;
    }
    if (n == WIFI_SCAN_RUNNING) {
        req->send(200, "application/json", "{\"scanning\":true,\"nets\":[]}");
        return;
    }

    if (xSemaphoreTake(sJsonMutex, pdMS_TO_TICKS(250)) != pdTRUE) {
        req->send(503, "application/json", "{\"scanning\":false,\"nets\":[]}");
        return;
    }

    JsonWriter w(sJsonBuf, sizeof(sJsonBuf));
    w.raw("{\"scanning\":false,\"nets\":[");
    int added = 0;
    for (int i = 0; i < n && added < 15; ++i) {
        char ssidBuf[33];
        copyStr(ssidBuf, sizeof(ssidBuf), WiFi.SSID(i).c_str());
        if (ssidBuf[0] == '\0') continue;
        if (added > 0) w.ch(',');
        w.raw("{\"ssid\":\"");
        w.esc(ssidBuf);
        w.fmt("\",\"rssi\":%ld}", (long)WiFi.RSSI(i));
        added++;
    }
    w.raw("]}");
    WiFi.scanDelete();

    req->send(200, "application/json", sJsonBuf);
    xSemaphoreGive(sJsonMutex);
}

void AdblockWebServer::begin() {
    if (!sJsonMutex) {
        sJsonMutex = xSemaphoreCreateMutex();
    }

    server.on("/", HTTP_GET, handleRoot);
    server.on("/api/login", HTTP_POST, handleLogin);
    server.on("/api/logout", HTTP_POST, handleLogout);
    server.on("/api/status", HTTP_GET, handleStatus);
    server.on("/api/config", HTTP_GET, handleGetConfig);
    server.on("/api/config", HTTP_POST, handlePostConfig);
    server.on("/api/toggle", HTTP_POST, handleToggle);
    server.on("/api/update", HTTP_POST, handleUpdate);
    server.on("/api/rules", HTTP_POST, handleRules);
    server.on("/api/local-dns", HTTP_POST, handleLocalDns);
    server.on("/api/client-name", HTTP_POST, handleClientName);
    server.on("/api/scan", HTTP_GET, handleScan);
    server.on("/api/ntp", HTTP_POST, [](AsyncWebServerRequest* req) {
        if (!checkAuth(req)) return;
        gNet.requestNtpSync();
        req->send(200, "application/json", "{\"ok\":true}");
    });
    server.on("/api/reset-stats", HTTP_POST, [](AsyncWebServerRequest* req) {
        if (!checkAuth(req)) return;
        gStats.reset();
        req->send(200, "application/json", "{\"ok\":true}");
    });
    server.on("/api/reboot", HTTP_POST, [](AsyncWebServerRequest* req) {
        if (!checkAuth(req)) return;
        req->send(200, "application/json", "{\"ok\":true}");
        gNet.requestReboot();
    });

    // Captive portal probes
    server.on("/generate_204", HTTP_GET, handleCaptiveRedirect);
    server.on("/gen_204", HTTP_GET, handleCaptiveRedirect);
    server.on("/hotspot-detect.html", HTTP_GET, handleCaptiveRedirect);
    server.on("/connecttest.txt", HTTP_GET, handleCaptiveRedirect);
    server.on("/ncsi.txt", HTTP_GET, handleCaptiveRedirect);
    server.onNotFound(handleCaptiveRedirect);

    server.begin();
    Serial.println("[WEB] ESPAsyncWebServer listening on HTTP :80 (LittleFS)");
}
