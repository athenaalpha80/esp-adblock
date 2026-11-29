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
static constexpr size_t MAX_LOCAL_DNS = 16;
static constexpr size_t MAX_DEV_NAMES = 16;
static constexpr uint32_t AVG_BYTES_SAVED_PER_BLOCK = 38000;

enum BlockMode : uint8_t {
    BLOCK_MODE_ZERO_IP = 0,
    BLOCK_MODE_NXDOMAIN = 1
};

struct LocalDnsEntry {
    char host[40];
    char ip[16];
};

struct DeviceNameEntry {
    char ip[16];
    char name[20];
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

    bool ledEnabled = true;
    char authPin[24] = {0};         // Empty = dashboard unlocked
    char authSecret[17] = {0};      // 64-bit hex signing key in NVS
    uint16_t authExpireDays = 30;   // Session cookie expiry (1..90d)

    char allowlist[MAX_CUSTOM_RULES][MAX_DOMAIN_LEN] = {{0}};
    uint8_t allowCount = 0;
    char customBlocklist[MAX_CUSTOM_RULES][MAX_DOMAIN_LEN] = {{0}};
    uint8_t blockCount = 0;

    LocalDnsEntry localDns[MAX_LOCAL_DNS] = {};
    uint8_t localDnsCount = 0;

    DeviceNameEntry devNames[MAX_DEV_NAMES] = {};
    uint8_t devNameCount = 0;
};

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

    const AppConfig& lockRead() const;
    void unlockRead() const;

    // Fast lock-free reads for Core 1 DNS hot path & LED
    bool isAdblockEnabled() const { return _adblockEnabled; }
    uint8_t getBlockMode() const { return _blockMode; }
    bool isLedEnabled() const { return _ledEnabled; }
    uint32_t getCacheGen() const { return _cacheGen; }
    void bumpCacheGen() { _cacheGen = _cacheGen + 1; }

    // Timed pause helpers
    void setAdblockEnabled(bool enabled, uint32_t pauseSeconds = 0);
    uint32_t getPauseRemainingSec() const;
    void checkPauseExpiry(); // Called from net_task on Core 0

    // Hot-path lookups (short mutex)
    bool matchCustomRule(const char* domain, size_t len, bool isAllowlist) const;
    bool resolveLocalDns(const char* domain, uint8_t outIp[4]) const;

    // Settings mutations
    void setWifi(const char* ssid, const char* pass, bool updatePass,
                 bool useStatic, const char* ip, const char* gw, const char* sn);
    void setDns(const char* pri, const char* sec, uint8_t mode);
    void setFeed(const char* url, uint16_t intervalHours);
    void setNtp(const char* server, int16_t utcOffsetMin);
    void setLedEnabled(bool enabled);
    void setAuth(const char* newPin, bool changePin, uint16_t expireDays);
    void rotateAuthSecret();
    void saveLastUpdate(uint32_t epoch);

    // Custom Allow / Block lists
    bool addAllowRule(const char* domain);
    bool removeAllowRule(const char* domain);
    bool addBlockRule(const char* domain);
    bool removeBlockRule(const char* domain);

    // Local DNS records
    bool addLocalDns(const char* host, const char* ip);
    bool removeLocalDns(const char* host);

    // Device nicknames
    bool setDeviceName(const char* ip, const char* name);
    bool findDeviceName(const char* ip, char* outName, size_t outSize) const;

    void loadPersistedStats(uint64_t& total, uint64_t& blocked, uint64_t& bytesSaved);
    void savePersistedStats(uint64_t total, uint64_t blocked, uint64_t bytesSaved);

    static bool normalizeDomain(const char* raw, char* out, size_t outSize);

private:
    void saveLocked();
    void saveRulesLocked();
    void saveLocalDnsLocked();
    void saveDevNamesLocked();
    void ensureAuthSecretLocked();
    bool removeRuleLocked(char list[][MAX_DOMAIN_LEN], uint8_t& count, const char* normalized);
    static void serializeList(const char list[][MAX_DOMAIN_LEN], uint8_t count, char* buf, size_t bufSize);
    static void deserializeList(const char* raw, char list[][MAX_DOMAIN_LEN], uint8_t& count);

    AppConfig _cfg;
    mutable SemaphoreHandle_t _mutex = nullptr;
    volatile bool _adblockEnabled = true;
    volatile uint8_t _blockMode = BLOCK_MODE_ZERO_IP;
    volatile bool _ledEnabled = true;
    volatile uint32_t _cacheGen = 1;
    volatile bool _pauseTimed = false;
    volatile uint32_t _pauseEndMs = 0;
};

extern ConfigStore gConfig;
