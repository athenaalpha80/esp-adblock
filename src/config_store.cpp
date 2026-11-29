#include "config.h"
#include <Preferences.h>
#include <ctype.h>
#include <lwip/inet.h>
#include <stdio.h>
#include <string.h>

ConfigStore gConfig;

// Single fixed serialization scratch buffer (reused under _mutex, zero heap alloc)
static char sRuleBuf[MAX_CUSTOM_RULES * MAX_DOMAIN_LEN + 64];

static void loadNvsStr(Preferences& p, const char* key, char* dst, size_t dstSize, const char* defVal) {
    if (p.isKey(key)) {
        size_t n = p.getString(key, dst, dstSize);
        if (n > 0) {
            dst[dstSize - 1] = '\0';
            return;
        }
    }
    copyStr(dst, dstSize, defVal);
}

bool ConfigStore::normalizeDomain(const char* raw, char* out, size_t outSize) {
    if (!raw || !out || outSize < 4) return false;
    while (*raw && isspace((unsigned char)*raw)) ++raw;

    if (strncasecmp(raw, "http://", 7) == 0) raw += 7;
    else if (strncasecmp(raw, "https://", 8) == 0) raw += 8;

    size_t len = 0;
    while (*raw && *raw != '/' && *raw != '?' && *raw != '#' && !isspace((unsigned char)*raw)) {
        if (len + 1 >= outSize) break;
        char c = *raw++;
        if (c >= 'A' && c <= 'Z') c = (char)(c + 32);
        out[len++] = c;
    }
    while (len > 0 && out[len - 1] == '.') --len;
    out[len] = '\0';

    if (len < 3) return false;
    return strchr(out, '.') != nullptr;
}

void ConfigStore::serializeList(const char list[][MAX_DOMAIN_LEN], uint8_t count, char* buf, size_t bufSize) {
    size_t pos = 0;
    buf[0] = '\0';
    for (uint8_t i = 0; i < count; ++i) {
        size_t itemLen = strlen(list[i]);
        if (itemLen == 0) continue;
        if (pos > 0 && pos + 1 < bufSize) buf[pos++] = '\n';
        if (pos + itemLen >= bufSize) break;
        memcpy(buf + pos, list[i], itemLen);
        pos += itemLen;
    }
    buf[pos] = '\0';
}

void ConfigStore::deserializeList(const char* raw, char list[][MAX_DOMAIN_LEN], uint8_t& count) {
    count = 0;
    if (!raw || !raw[0]) return;

    const char* p = raw;
    char line[MAX_DOMAIN_LEN];
    while (*p && count < MAX_CUSTOM_RULES) {
        const char* nl = strchr(p, '\n');
        size_t segLen = nl ? (size_t)(nl - p) : strlen(p);
        if (segLen >= sizeof(line)) segLen = sizeof(line) - 1;
        memcpy(line, p, segLen);
        line[segLen] = '\0';

        char norm[MAX_DOMAIN_LEN];
        if (normalizeDomain(line, norm, sizeof(norm))) {
            copyStr(list[count], MAX_DOMAIN_LEN, norm);
            count++;
        }
        if (!nl) break;
        p = nl + 1;
    }
}

void ConfigStore::ensureAuthSecretLocked() {
    if (strlen(_cfg.authSecret) == 16) return;
    uint32_t r1 = esp_random();
    uint32_t r2 = esp_random();
    snprintf(_cfg.authSecret, sizeof(_cfg.authSecret), "%08x%08x", (unsigned)r1, (unsigned)r2);
}

void ConfigStore::begin() {
    if (!_mutex) {
        _mutex = xSemaphoreCreateMutex();
    }
    xSemaphoreTake(_mutex, portMAX_DELAY);

    Preferences prefs;
    if (prefs.begin("adblock", false)) {
        loadNvsStr(prefs, "w_ssid", _cfg.wifiSsid, sizeof(_cfg.wifiSsid), "");
        loadNvsStr(prefs, "w_pass", _cfg.wifiPass, sizeof(_cfg.wifiPass), "");
        _cfg.useStaticIp = prefs.getBool("w_stat", false);
        loadNvsStr(prefs, "w_ip", _cfg.staticIp, sizeof(_cfg.staticIp), "192.168.1.53");
        loadNvsStr(prefs, "w_gw", _cfg.gateway, sizeof(_cfg.gateway), "192.168.1.1");
        loadNvsStr(prefs, "w_sn", _cfg.subnet, sizeof(_cfg.subnet), "255.255.255.0");

        loadNvsStr(prefs, "d_pri", _cfg.primaryDns, sizeof(_cfg.primaryDns), "1.1.1.1");
        loadNvsStr(prefs, "d_sec", _cfg.secondaryDns, sizeof(_cfg.secondaryDns), "8.8.8.8");
        _cfg.blockMode = prefs.getUChar("d_mode", BLOCK_MODE_ZERO_IP);
        _cfg.adblockEnabled = prefs.getBool("d_en", true);

        loadNvsStr(prefs, "b_url", _cfg.blocklistUrl, sizeof(_cfg.blocklistUrl), "");
        _cfg.updateIntervalHours = prefs.getUShort("b_int", 24);
        _cfg.lastUpdateEpoch = prefs.getUInt("b_ts", 0);

        loadNvsStr(prefs, "n_srv", _cfg.ntpServer, sizeof(_cfg.ntpServer), "pool.ntp.org");
        _cfg.utcOffsetMinutes = prefs.getShort("n_tz", 480);

        _cfg.ledEnabled = prefs.getBool("s_led", true);
        loadNvsStr(prefs, "a_pin", _cfg.authPin, sizeof(_cfg.authPin), "");
        loadNvsStr(prefs, "a_sec", _cfg.authSecret, sizeof(_cfg.authSecret), "");
        _cfg.authExpireDays = prefs.getUShort("a_exp", 30);
        if (_cfg.authExpireDays < 1 || _cfg.authExpireDays > 90) _cfg.authExpireDays = 30;
        if (strlen(_cfg.authSecret) != 16) {
            ensureAuthSecretLocked();
            prefs.putString("a_sec", _cfg.authSecret);
        }

        sRuleBuf[0] = '\0';
        loadNvsStr(prefs, "r_allow", sRuleBuf, sizeof(sRuleBuf), "");
        deserializeList(sRuleBuf, _cfg.allowlist, _cfg.allowCount);

        sRuleBuf[0] = '\0';
        loadNvsStr(prefs, "r_block", sRuleBuf, sizeof(sRuleBuf), "");
        deserializeList(sRuleBuf, _cfg.customBlocklist, _cfg.blockCount);

        // Local DNS: "host=ip\n..."
        sRuleBuf[0] = '\0';
        loadNvsStr(prefs, "r_ldns", sRuleBuf, sizeof(sRuleBuf), "");
        _cfg.localDnsCount = 0;
        const char* p = sRuleBuf;
        while (*p && _cfg.localDnsCount < MAX_LOCAL_DNS) {
            const char* nl = strchr(p, '\n');
            const char* eq = strchr(p, '=');
            if (eq && (!nl || eq < nl)) {
                size_t hLen = (size_t)(eq - p);
                size_t iLen = nl ? (size_t)(nl - (eq + 1)) : strlen(eq + 1);
                if (hLen > 0 && hLen < sizeof(_cfg.localDns[0].host) &&
                    iLen >= 7 && iLen < sizeof(_cfg.localDns[0].ip)) {
                    memcpy(_cfg.localDns[_cfg.localDnsCount].host, p, hLen);
                    _cfg.localDns[_cfg.localDnsCount].host[hLen] = '\0';
                    memcpy(_cfg.localDns[_cfg.localDnsCount].ip, eq + 1, iLen);
                    _cfg.localDns[_cfg.localDnsCount].ip[iLen] = '\0';
                    _cfg.localDnsCount++;
                }
            }
            if (!nl) break;
            p = nl + 1;
        }

        // Device nicknames: "ip=name\n..."
        sRuleBuf[0] = '\0';
        loadNvsStr(prefs, "r_devs", sRuleBuf, sizeof(sRuleBuf), "");
        _cfg.devNameCount = 0;
        p = sRuleBuf;
        while (*p && _cfg.devNameCount < MAX_DEV_NAMES) {
            const char* nl = strchr(p, '\n');
            const char* eq = strchr(p, '=');
            if (eq && (!nl || eq < nl)) {
                size_t iLen = (size_t)(eq - p);
                size_t nLen = nl ? (size_t)(nl - (eq + 1)) : strlen(eq + 1);
                if (iLen >= 7 && iLen < sizeof(_cfg.devNames[0].ip) &&
                    nLen > 0 && nLen < sizeof(_cfg.devNames[0].name)) {
                    memcpy(_cfg.devNames[_cfg.devNameCount].ip, p, iLen);
                    _cfg.devNames[_cfg.devNameCount].ip[iLen] = '\0';
                    memcpy(_cfg.devNames[_cfg.devNameCount].name, eq + 1, nLen);
                    _cfg.devNames[_cfg.devNameCount].name[nLen] = '\0';
                    _cfg.devNameCount++;
                }
            }
            if (!nl) break;
            p = nl + 1;
        }

        prefs.end();
    }

    _adblockEnabled = _cfg.adblockEnabled;
    _blockMode = _cfg.blockMode;
    _ledEnabled = _cfg.ledEnabled;
    xSemaphoreGive(_mutex);
}

const AppConfig& ConfigStore::lockRead() const {
    if (_mutex) xSemaphoreTake(_mutex, portMAX_DELAY);
    return _cfg;
}

void ConfigStore::unlockRead() const {
    if (_mutex) xSemaphoreGive(_mutex);
}

bool ConfigStore::matchCustomRule(const char* domain, size_t len, bool isAllowlist) const {
    if (!_mutex || !domain || len < 3) return false;
    if (xSemaphoreTake(_mutex, pdMS_TO_TICKS(5)) != pdTRUE) return false;

    const auto& list = isAllowlist ? _cfg.allowlist : _cfg.customBlocklist;
    uint8_t count = isAllowlist ? _cfg.allowCount : _cfg.blockCount;
    bool matched = false;

    for (uint8_t i = 0; i < count; ++i) {
        size_t rlen = strlen(list[i]);
        if (rlen == 0 || rlen > len) continue;
        if (rlen == len) {
            if (strncasecmp(domain, list[i], len) == 0) {
                matched = true;
                break;
            }
        } else if (domain[len - rlen - 1] == '.' &&
                   strncasecmp(domain + (len - rlen), list[i], rlen) == 0) {
            matched = true;
            break;
        }
    }

    xSemaphoreGive(_mutex);
    return matched;
}

bool ConfigStore::resolveLocalDns(const char* domain, uint8_t outIp[4]) const {
    if (!_mutex || !domain || !domain[0]) return false;
    if (xSemaphoreTake(_mutex, pdMS_TO_TICKS(5)) != pdTRUE) return false;

    bool found = false;
    for (uint8_t i = 0; i < _cfg.localDnsCount; ++i) {
        if (strcasecmp(domain, _cfg.localDns[i].host) == 0) {
            struct in_addr a{};
            if (inet_aton(_cfg.localDns[i].ip, &a)) {
                memcpy(outIp, &a.s_addr, 4);
                found = true;
            }
            break;
        }
    }

    xSemaphoreGive(_mutex);
    return found;
}

void ConfigStore::saveLocked() {
    Preferences prefs;
    if (!prefs.begin("adblock", false)) return;
    prefs.putString("w_ssid", _cfg.wifiSsid);
    prefs.putString("w_pass", _cfg.wifiPass);
    prefs.putBool("w_stat", _cfg.useStaticIp);
    prefs.putString("w_ip", _cfg.staticIp);
    prefs.putString("w_gw", _cfg.gateway);
    prefs.putString("w_sn", _cfg.subnet);

    prefs.putString("d_pri", _cfg.primaryDns);
    prefs.putString("d_sec", _cfg.secondaryDns);
    prefs.putUChar("d_mode", _cfg.blockMode);
    prefs.putBool("d_en", _cfg.adblockEnabled);

    prefs.putString("b_url", _cfg.blocklistUrl);
    prefs.putUShort("b_int", _cfg.updateIntervalHours);
    prefs.putUInt("b_ts", _cfg.lastUpdateEpoch);

    prefs.putString("n_srv", _cfg.ntpServer);
    prefs.putShort("n_tz", _cfg.utcOffsetMinutes);

    prefs.putBool("s_led", _cfg.ledEnabled);
    prefs.putString("a_pin", _cfg.authPin);
    prefs.putString("a_sec", _cfg.authSecret);
    prefs.putUShort("a_exp", _cfg.authExpireDays);
    prefs.end();
}

void ConfigStore::saveRulesLocked() {
    Preferences prefs;
    if (!prefs.begin("adblock", false)) return;
    serializeList(_cfg.allowlist, _cfg.allowCount, sRuleBuf, sizeof(sRuleBuf));
    prefs.putString("r_allow", sRuleBuf);
    serializeList(_cfg.customBlocklist, _cfg.blockCount, sRuleBuf, sizeof(sRuleBuf));
    prefs.putString("r_block", sRuleBuf);
    prefs.end();
}

void ConfigStore::saveLocalDnsLocked() {
    size_t pos = 0;
    sRuleBuf[0] = '\0';
    for (uint8_t i = 0; i < _cfg.localDnsCount; ++i) {
        int n = snprintf(sRuleBuf + pos, sizeof(sRuleBuf) - pos, "%s%s=%s",
                         (i > 0 ? "\n" : ""), _cfg.localDns[i].host, _cfg.localDns[i].ip);
        if (n > 0 && pos + (size_t)n < sizeof(sRuleBuf)) pos += (size_t)n;
    }
    Preferences prefs;
    if (prefs.begin("adblock", false)) {
        prefs.putString("r_ldns", sRuleBuf);
        prefs.end();
    }
}

void ConfigStore::saveDevNamesLocked() {
    size_t pos = 0;
    sRuleBuf[0] = '\0';
    for (uint8_t i = 0; i < _cfg.devNameCount; ++i) {
        int n = snprintf(sRuleBuf + pos, sizeof(sRuleBuf) - pos, "%s%s=%s",
                         (i > 0 ? "\n" : ""), _cfg.devNames[i].ip, _cfg.devNames[i].name);
        if (n > 0 && pos + (size_t)n < sizeof(sRuleBuf)) pos += (size_t)n;
    }
    Preferences prefs;
    if (prefs.begin("adblock", false)) {
        prefs.putString("r_devs", sRuleBuf);
        prefs.end();
    }
}

void ConfigStore::setAdblockEnabled(bool enabled, uint32_t pauseSeconds) {
    xSemaphoreTake(_mutex, portMAX_DELAY);
    _cfg.adblockEnabled = enabled;
    _adblockEnabled = enabled;
    if (!enabled && pauseSeconds > 0) {
        _pauseTimed = true;
        _pauseEndMs = millis() + pauseSeconds * 1000UL;
    } else {
        _pauseTimed = false;
        _pauseEndMs = 0;
    }
    // Persist indefinite pause/enable; timed pause auto-resumes on reboot too
    Preferences prefs;
    if (prefs.begin("adblock", false)) {
        prefs.putBool("d_en", enabled || _pauseTimed);
        prefs.end();
    }
    _cacheGen = _cacheGen + 1;
    xSemaphoreGive(_mutex);
}

uint32_t ConfigStore::getPauseRemainingSec() const {
    if (_adblockEnabled || !_pauseTimed) return 0;
    int32_t remMs = (int32_t)(_pauseEndMs - millis());
    if (remMs <= 0) return 0;
    return (uint32_t)((remMs + 999) / 1000);
}

void ConfigStore::checkPauseExpiry() {
    if (!_adblockEnabled && _pauseTimed) {
        if ((int32_t)(millis() - _pauseEndMs) >= 0) {
            Serial.println("[ADBLOCK] Timed pause expired -> resuming");
            setAdblockEnabled(true, 0);
        }
    }
}

void ConfigStore::setWifi(const char* ssid, const char* pass, bool updatePass,
                          bool useStatic, const char* ip, const char* gw, const char* sn) {
    xSemaphoreTake(_mutex, portMAX_DELAY);
    copyStr(_cfg.wifiSsid, sizeof(_cfg.wifiSsid), ssid);
    if (updatePass || _cfg.wifiSsid[0] == '\0') {
        copyStr(_cfg.wifiPass, sizeof(_cfg.wifiPass), pass);
    }
    _cfg.useStaticIp = useStatic;
    if (ip && ip[0]) copyStr(_cfg.staticIp, sizeof(_cfg.staticIp), ip);
    if (gw && gw[0]) copyStr(_cfg.gateway, sizeof(_cfg.gateway), gw);
    if (sn && sn[0]) copyStr(_cfg.subnet, sizeof(_cfg.subnet), sn);
    saveLocked();
    xSemaphoreGive(_mutex);
}

void ConfigStore::setDns(const char* pri, const char* sec, uint8_t mode) {
    xSemaphoreTake(_mutex, portMAX_DELAY);
    if (pri && strlen(pri) >= 7) copyStr(_cfg.primaryDns, sizeof(_cfg.primaryDns), pri);
    if (sec && strlen(sec) >= 7) copyStr(_cfg.secondaryDns, sizeof(_cfg.secondaryDns), sec);
    _cfg.blockMode = (mode == BLOCK_MODE_NXDOMAIN) ? BLOCK_MODE_NXDOMAIN : BLOCK_MODE_ZERO_IP;
    _blockMode = _cfg.blockMode;
    _cacheGen = _cacheGen + 1;
    saveLocked();
    xSemaphoreGive(_mutex);
}

void ConfigStore::setFeed(const char* url, uint16_t intervalHours) {
    xSemaphoreTake(_mutex, portMAX_DELAY);
    if (url) copyStr(_cfg.blocklistUrl, sizeof(_cfg.blocklistUrl), url);
    _cfg.updateIntervalHours = intervalHours;
    saveLocked();
    xSemaphoreGive(_mutex);
}

void ConfigStore::setNtp(const char* server, int16_t utcOffsetMin) {
    xSemaphoreTake(_mutex, portMAX_DELAY);
    if (server && strlen(server) >= 3) copyStr(_cfg.ntpServer, sizeof(_cfg.ntpServer), server);
    _cfg.utcOffsetMinutes = utcOffsetMin;
    saveLocked();
    xSemaphoreGive(_mutex);
}

void ConfigStore::setLedEnabled(bool enabled) {
    xSemaphoreTake(_mutex, portMAX_DELAY);
    _cfg.ledEnabled = enabled;
    _ledEnabled = enabled;
    Preferences prefs;
    if (prefs.begin("adblock", false)) {
        prefs.putBool("s_led", enabled);
        prefs.end();
    }
    xSemaphoreGive(_mutex);
}

void ConfigStore::setAuth(const char* newPin, bool changePin, uint16_t expireDays) {
    xSemaphoreTake(_mutex, portMAX_DELAY);
    if (expireDays < 1) expireDays = 1;
    if (expireDays > 90) expireDays = 90;
    _cfg.authExpireDays = expireDays;
    if (changePin) {
        copyStr(_cfg.authPin, sizeof(_cfg.authPin), newPin ? newPin : "");
        // Rotate signing key whenever PIN changes so old cookies expire
        _cfg.authSecret[0] = '\0';
        ensureAuthSecretLocked();
    }
    saveLocked();
    xSemaphoreGive(_mutex);
}

void ConfigStore::rotateAuthSecret() {
    xSemaphoreTake(_mutex, portMAX_DELAY);
    _cfg.authSecret[0] = '\0';
    ensureAuthSecretLocked();
    Preferences prefs;
    if (prefs.begin("adblock", false)) {
        prefs.putString("a_sec", _cfg.authSecret);
        prefs.end();
    }
    xSemaphoreGive(_mutex);
}

void ConfigStore::saveLastUpdate(uint32_t epoch) {
    xSemaphoreTake(_mutex, portMAX_DELAY);
    _cfg.lastUpdateEpoch = epoch;
    Preferences prefs;
    if (prefs.begin("adblock", false)) {
        prefs.putUInt("b_ts", epoch);
        prefs.end();
    }
    xSemaphoreGive(_mutex);
}

bool ConfigStore::removeRuleLocked(char list[][MAX_DOMAIN_LEN], uint8_t& count, const char* normalized) {
    for (uint8_t i = 0; i < count; ++i) {
        if (strcmp(list[i], normalized) == 0) {
            for (uint8_t j = i; j + 1 < count; ++j) {
                copyStr(list[j], MAX_DOMAIN_LEN, list[j + 1]);
            }
            count--;
            list[count][0] = '\0';
            return true;
        }
    }
    return false;
}

bool ConfigStore::addAllowRule(const char* domain) {
    char norm[MAX_DOMAIN_LEN];
    if (!normalizeDomain(domain, norm, sizeof(norm))) return false;

    xSemaphoreTake(_mutex, portMAX_DELAY);
    removeRuleLocked(_cfg.customBlocklist, _cfg.blockCount, norm);
    for (uint8_t i = 0; i < _cfg.allowCount; ++i) {
        if (strcmp(_cfg.allowlist[i], norm) == 0) {
            saveRulesLocked();
            _cacheGen = _cacheGen + 1;
            xSemaphoreGive(_mutex);
            return true;
        }
    }
    if (_cfg.allowCount >= MAX_CUSTOM_RULES) {
        xSemaphoreGive(_mutex);
        return false;
    }
    copyStr(_cfg.allowlist[_cfg.allowCount++], MAX_DOMAIN_LEN, norm);
    saveRulesLocked();
    _cacheGen = _cacheGen + 1;
    xSemaphoreGive(_mutex);
    return true;
}

bool ConfigStore::removeAllowRule(const char* domain) {
    char norm[MAX_DOMAIN_LEN];
    if (!normalizeDomain(domain, norm, sizeof(norm))) return false;

    xSemaphoreTake(_mutex, portMAX_DELAY);
    bool ok = removeRuleLocked(_cfg.allowlist, _cfg.allowCount, norm);
    if (ok) {
        saveRulesLocked();
        _cacheGen = _cacheGen + 1;
    }
    xSemaphoreGive(_mutex);
    return ok;
}

bool ConfigStore::addBlockRule(const char* domain) {
    char norm[MAX_DOMAIN_LEN];
    if (!normalizeDomain(domain, norm, sizeof(norm))) return false;

    xSemaphoreTake(_mutex, portMAX_DELAY);
    removeRuleLocked(_cfg.allowlist, _cfg.allowCount, norm);
    for (uint8_t i = 0; i < _cfg.blockCount; ++i) {
        if (strcmp(_cfg.customBlocklist[i], norm) == 0) {
            saveRulesLocked();
            _cacheGen = _cacheGen + 1;
            xSemaphoreGive(_mutex);
            return true;
        }
    }
    if (_cfg.blockCount >= MAX_CUSTOM_RULES) {
        xSemaphoreGive(_mutex);
        return false;
    }
    copyStr(_cfg.customBlocklist[_cfg.blockCount++], MAX_DOMAIN_LEN, norm);
    saveRulesLocked();
    _cacheGen = _cacheGen + 1;
    xSemaphoreGive(_mutex);
    return true;
}

bool ConfigStore::removeBlockRule(const char* domain) {
    char norm[MAX_DOMAIN_LEN];
    if (!normalizeDomain(domain, norm, sizeof(norm))) return false;

    xSemaphoreTake(_mutex, portMAX_DELAY);
    bool ok = removeRuleLocked(_cfg.customBlocklist, _cfg.blockCount, norm);
    if (ok) {
        saveRulesLocked();
        _cacheGen = _cacheGen + 1;
    }
    xSemaphoreGive(_mutex);
    return ok;
}

bool ConfigStore::addLocalDns(const char* host, const char* ip) {
    char norm[40];
    if (!normalizeDomain(host, norm, sizeof(norm))) return false;
    struct in_addr a{};
    if (!ip || !inet_aton(ip, &a)) return false;

    xSemaphoreTake(_mutex, portMAX_DELAY);
    for (uint8_t i = 0; i < _cfg.localDnsCount; ++i) {
        if (strcmp(_cfg.localDns[i].host, norm) == 0) {
            copyStr(_cfg.localDns[i].ip, sizeof(_cfg.localDns[i].ip), ip);
            saveLocalDnsLocked();
            _cacheGen = _cacheGen + 1;
            xSemaphoreGive(_mutex);
            return true;
        }
    }
    if (_cfg.localDnsCount >= MAX_LOCAL_DNS) {
        xSemaphoreGive(_mutex);
        return false;
    }
    copyStr(_cfg.localDns[_cfg.localDnsCount].host, sizeof(_cfg.localDns[0].host), norm);
    copyStr(_cfg.localDns[_cfg.localDnsCount].ip, sizeof(_cfg.localDns[0].ip), ip);
    _cfg.localDnsCount++;
    saveLocalDnsLocked();
    _cacheGen = _cacheGen + 1;
    xSemaphoreGive(_mutex);
    return true;
}

bool ConfigStore::removeLocalDns(const char* host) {
    char norm[40];
    if (!normalizeDomain(host, norm, sizeof(norm))) return false;

    xSemaphoreTake(_mutex, portMAX_DELAY);
    bool ok = false;
    for (uint8_t i = 0; i < _cfg.localDnsCount; ++i) {
        if (strcmp(_cfg.localDns[i].host, norm) == 0) {
            for (uint8_t j = i; j + 1 < _cfg.localDnsCount; ++j) {
                _cfg.localDns[j] = _cfg.localDns[j + 1];
            }
            _cfg.localDnsCount--;
            memset(&_cfg.localDns[_cfg.localDnsCount], 0, sizeof(LocalDnsEntry));
            saveLocalDnsLocked();
            _cacheGen = _cacheGen + 1;
            ok = true;
            break;
        }
    }
    xSemaphoreGive(_mutex);
    return ok;
}

bool ConfigStore::setDeviceName(const char* ip, const char* name) {
    struct in_addr a{};
    if (!ip || !inet_aton(ip, &a)) return false;

    char clean[20];
    size_t len = 0;
    if (name) {
        while (*name && isspace((unsigned char)*name)) ++name;
        while (*name && len + 1 < sizeof(clean)) {
            char c = *name++;
            if (c == '\n' || c == '\r' || c == '=') continue;
            clean[len++] = c;
        }
        while (len > 0 && isspace((unsigned char)clean[len - 1])) --len;
    }
    clean[len] = '\0';

    xSemaphoreTake(_mutex, portMAX_DELAY);
    for (uint8_t i = 0; i < _cfg.devNameCount; ++i) {
        if (strcmp(_cfg.devNames[i].ip, ip) == 0) {
            if (len == 0) {
                // Remove nickname
                for (uint8_t j = i; j + 1 < _cfg.devNameCount; ++j) {
                    _cfg.devNames[j] = _cfg.devNames[j + 1];
                }
                _cfg.devNameCount--;
                memset(&_cfg.devNames[_cfg.devNameCount], 0, sizeof(DeviceNameEntry));
            } else {
                copyStr(_cfg.devNames[i].name, sizeof(_cfg.devNames[i].name), clean);
            }
            saveDevNamesLocked();
            xSemaphoreGive(_mutex);
            return true;
        }
    }

    if (len == 0) {
        xSemaphoreGive(_mutex);
        return true;
    }
    if (_cfg.devNameCount >= MAX_DEV_NAMES) {
        xSemaphoreGive(_mutex);
        return false;
    }
    copyStr(_cfg.devNames[_cfg.devNameCount].ip, sizeof(_cfg.devNames[0].ip), ip);
    copyStr(_cfg.devNames[_cfg.devNameCount].name, sizeof(_cfg.devNames[0].name), clean);
    _cfg.devNameCount++;
    saveDevNamesLocked();
    xSemaphoreGive(_mutex);
    return true;
}

bool ConfigStore::findDeviceName(const char* ip, char* outName, size_t outSize) const {
    if (!outName || outSize == 0) return false;
    outName[0] = '\0';
    if (!_mutex || !ip || !ip[0]) return false;
    if (xSemaphoreTake(_mutex, pdMS_TO_TICKS(5)) != pdTRUE) return false;

    bool found = false;
    for (uint8_t i = 0; i < _cfg.devNameCount; ++i) {
        if (strcmp(_cfg.devNames[i].ip, ip) == 0) {
            copyStr(outName, outSize, _cfg.devNames[i].name);
            found = true;
            break;
        }
    }
    xSemaphoreGive(_mutex);
    return found;
}

void ConfigStore::loadPersistedStats(uint64_t& total, uint64_t& blocked, uint64_t& bytesSaved) {
    Preferences prefs;
    if (prefs.begin("adstats", false)) {
        total = prefs.getULong64("tot", 0);
        blocked = prefs.getULong64("blk", 0);
        bytesSaved = prefs.getULong64("sav", 0);
        prefs.end();
    } else {
        total = blocked = bytesSaved = 0;
    }
}

void ConfigStore::savePersistedStats(uint64_t total, uint64_t blocked, uint64_t bytesSaved) {
    Preferences prefs;
    if (prefs.begin("adstats", false)) {
        prefs.putULong64("tot", total);
        prefs.putULong64("blk", blocked);
        prefs.putULong64("sav", bytesSaved);
        prefs.end();
    }
}
