#pragma once

#include <Arduino.h>
#include <freertos/FreeRTOS.h>
#include <freertos/semphr.h>
#include <stddef.h>
#include <stdint.h>

static constexpr const char* AP_SSID = "ESP-ADBLOCK";
static constexpr const char* AP_PASS = "!milo123";
static constexpr uint8_t AP_IP_OCTETS[4] = {10, 0, 0, 1};
static constexpr uint8_t AP_MASK_OCTETS[4] = {255, 255, 255, 0};

static constexpr size_t MAX_CUSTOM_RULES = 32;
static constexpr size_t MAX_DOMAIN_LEN = 48;
static constexpr size_t MAX_URL_LEN = 192;
static constexpr uint32_t AVG_BYTES_SAVED_PER_BLOCK = 38000;

enum BlockMode : uint8_t {
    BLOCK_MODE_ZERO_IP = 0,
    BLOCK_MODE_NXDOMAIN = 1
};

struct AppConfig {
    char wifiSsid[33] = {0};
    char wifiPass[65] = {0};
    bool useStaticIp = false;
    char staticIp[16] = "192.168.1.53";
    char gateway[16] = "192.168.1.1";
    char subnet[16] = "255.255.255.0";

    char primaryDns[16] = "1.1.1.1";
    char secondaryDns[16] = "8.8.8.8";
    uint8_t blockMode = BLOCK_MODE_ZERO_IP;
    bool adblockEnabled = true;

    char blocklistUrl[MAX_URL_LEN] = {0};
    uint16_t updateIntervalHours = 24;
    uint32_t lastUpdateEpoch = 0;

    char ntpServer[64] = "pool.ntp.org";
    int16_t utcOffsetMinutes = 480; // UTC+8

    char allowlist[MAX_CUSTOM_RULES][MAX_DOMAIN_LEN] = {{0}};
    uint8_t allowCount = 0;
    char customBlocklist[MAX_CUSTOM_RULES][MAX_DOMAIN_LEN] = {{0}};
    uint8_t blockCount = 0;
};

// Safe fixed-buffer copy (always null-terminated)
inline void copyStr(char* dst, size_t dstSize, const char* src) {
    if (!dst || dstSize == 0) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    strncpy(dst, src, dstSize - 1);
    dst[dstSize - 1] = '\0';
}

class ConfigStore {
public:
    void begin();

    // Thread-safe snapshot copy or direct locked read (zero duplicate static copies)
    void copySnapshot(AppConfig& out) const;
    const AppConfig& lockRead() const;
    void unlockRead() const;

    // Fast lock-free/atomic reads for hot DNS path on Core 1
    bool isAdblockEnabled() const { return _adblockEnabled; }
    uint8_t getBlockMode() const { return _blockMode; }
    bool matchCustomRule(const char* domain, size_t len, bool isAllowlist) const;

    // Thread-safe mutations (from Core 0 AsyncWebServer / Net / Updater)
    void setAdblockEnabled(bool enabled);
    void setWifi(const char* ssid, const char* pass, bool updatePass,
                 bool useStatic, const char* ip, const char* gw, const char* sn);
    void setDns(const char* pri, const char* sec, uint8_t mode);
    void setFeed(const char* url, uint16_t intervalHours);
    void setNtp(const char* server, int16_t utcOffsetMin);
    void saveLastUpdate(uint32_t epoch);

    bool addAllowRule(const char* domain);
    bool removeAllowRule(const char* domain);
    bool addBlockRule(const char* domain);
    bool removeBlockRule(const char* domain);

    void loadPersistedStats(uint64_t& total, uint64_t& blocked, uint64_t& bytesSaved);
    void savePersistedStats(uint64_t total, uint64_t blocked, uint64_t bytesSaved);

    static bool normalizeDomain(const char* raw, char* out, size_t outSize);

private:
    void saveLocked();
    void saveRulesLocked();
    bool removeRuleLocked(char list[][MAX_DOMAIN_LEN], uint8_t& count, const char* normalized);
    static void serializeList(const char list[][MAX_DOMAIN_LEN], uint8_t count, char* buf, size_t bufSize);
    static void deserializeList(const char* raw, char list[][MAX_DOMAIN_LEN], uint8_t& count);

    AppConfig _cfg;
    mutable SemaphoreHandle_t _mutex = nullptr;
    volatile bool _adblockEnabled = true;
    volatile uint8_t _blockMode = BLOCK_MODE_ZERO_IP;
};

extern ConfigStore gConfig;
