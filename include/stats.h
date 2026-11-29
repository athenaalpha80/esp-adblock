#pragma once

#include <Arduino.h>
#include <freertos/FreeRTOS.h>
#include <freertos/semphr.h>
#include <stdint.h>

static constexpr size_t RECENT_LOG_SIZE = 28;
static constexpr size_t TOP_BLOCKED_SIZE = 32;
static constexpr size_t TOP_CLIENTS_SIZE = 16;

struct QueryLogEntry {
    char domain[64];
    uint32_t clientIp;
    uint32_t timestamp;
    uint16_t qtype;
    uint16_t latencyMs;
    uint8_t blocked; // 0 = allowed, 1 = domain blocked, 2 = IP blocked
    uint8_t cached;
};

struct TopDomainEntry {
    char domain[64];
    uint32_t count;
};

struct ClientStatEntry {
    uint32_t ip;
    uint32_t total;
    uint32_t blocked;
};

struct HourlyBucket {
    uint32_t total;
    uint32_t blocked;
    uint32_t hourKey;
};

struct StatsSnapshot {
    uint64_t totalQueries = 0;
    uint64_t blockedQueries = 0;
    uint64_t cachedQueries = 0;
    uint64_t ipBlockedQueries = 0;
    uint64_t bytesSaved = 0;
    HourlyBucket hours[24];
    TopDomainEntry top[12];
    size_t topCount = 0;
    ClientStatEntry clients[10];
    size_t clientCount = 0;
    QueryLogEntry recent[RECENT_LOG_SIZE];
    size_t recentCount = 0;
};

class StatsTracker {
public:
    void begin();
    void recordQuery(const char* domain, uint32_t clientIp, uint16_t qtype,
                     uint8_t blockReason, bool cached, uint16_t latencyMs);
    void snapshot(StatsSnapshot& out);
    void reset();
    void persistIfNeeded(bool force = false);

private:
    SemaphoreHandle_t _mutex = nullptr;
    uint64_t _totalQueries = 0;
    uint64_t _blockedQueries = 0;
    uint64_t _cachedQueries = 0;
    uint64_t _ipBlockedQueries = 0;
    uint64_t _bytesSaved = 0;

    HourlyBucket _hours[24] = {};
    TopDomainEntry _top[TOP_BLOCKED_SIZE] = {};
    ClientStatEntry _clients[TOP_CLIENTS_SIZE] = {};
    QueryLogEntry _recent[RECENT_LOG_SIZE] = {};
    size_t _recentHead = 0;
    size_t _recentCount = 0;

    uint32_t _lastPersistMs = 0;
    uint64_t _lastPersistedTotal = 0;

    void recordTopBlocked(const char* domain);
    void recordClient(uint32_t ip, bool blocked);
};

extern StatsTracker gStats;
