#include "stats.h"
#include "config.h"
#include <string.h>
#include <time.h>

StatsTracker gStats;

void StatsTracker::begin() {
    if (!_mutex) {
        _mutex = xSemaphoreCreateMutex();
    }
    gConfig.loadPersistedStats(_totalQueries, _blockedQueries, _bytesSaved);
    _lastPersistedTotal = _totalQueries;
    _lastPersistMs = millis();
}

void StatsTracker::recordTopBlocked(const char* domain) {
    // Update existing entry
    int emptyIdx = -1;
    int minIdx = 0;
    uint32_t minCount = UINT32_MAX;

    for (size_t i = 0; i < TOP_BLOCKED_SIZE; ++i) {
        if (_top[i].count == 0) {
            if (emptyIdx < 0) emptyIdx = (int)i;
            continue;
        }
        if (strcasecmp(_top[i].domain, domain) == 0) {
            _top[i].count++;
            return;
        }
        if (_top[i].count < minCount) {
            minCount = _top[i].count;
            minIdx = (int)i;
        }
    }

    int target = (emptyIdx >= 0) ? emptyIdx : minIdx;
    strncpy(_top[target].domain, domain, sizeof(_top[target].domain) - 1);
    _top[target].domain[sizeof(_top[target].domain) - 1] = '\0';
    _top[target].count = (emptyIdx >= 0) ? 1 : (minCount + 1);
}

void StatsTracker::recordQuery(const char* domain, uint32_t clientIp, uint16_t qtype,
                               uint8_t blockReason, bool cached, uint16_t latencyMs) {
    if (!_mutex) return;
    if (xSemaphoreTake(_mutex, pdMS_TO_TICKS(10)) != pdTRUE) return;

    _totalQueries++;
    if (cached) _cachedQueries++;
    if (blockReason > 0) {
        _blockedQueries++;
        _bytesSaved += AVG_BYTES_SAVED_PER_BLOCK;
        if (blockReason == 2) _ipBlockedQueries++;
        recordTopBlocked(domain);
    }

    time_t now = time(nullptr);
    uint32_t ts = (now > 1700000000) ? (uint32_t)now : (uint32_t)(millis() / 1000);
    uint32_t hourKey = ts / 3600u;
    size_t hIdx = hourKey % 24u;
    if (_hours[hIdx].hourKey != hourKey) {
        _hours[hIdx].hourKey = hourKey;
        _hours[hIdx].total = 0;
        _hours[hIdx].blocked = 0;
    }
    _hours[hIdx].total++;
    if (blockReason > 0) _hours[hIdx].blocked++;

    // Ring buffer log
    QueryLogEntry& e = _recent[_recentHead];
    strncpy(e.domain, domain, sizeof(e.domain) - 1);
    e.domain[sizeof(e.domain) - 1] = '\0';
    e.clientIp = clientIp;
    e.timestamp = ts;
    e.qtype = qtype;
    e.latencyMs = latencyMs;
    e.blocked = blockReason;
    e.cached = cached ? 1 : 0;

    _recentHead = (_recentHead + 1) % RECENT_LOG_SIZE;
    if (_recentCount < RECENT_LOG_SIZE) _recentCount++;

    xSemaphoreGive(_mutex);
}

void StatsTracker::snapshot(StatsSnapshot& out) {
    if (!_mutex) return;
    xSemaphoreTake(_mutex, portMAX_DELAY);

    out.totalQueries = _totalQueries;
    out.blockedQueries = _blockedQueries;
    out.cachedQueries = _cachedQueries;
    out.ipBlockedQueries = _ipBlockedQueries;
    out.bytesSaved = _bytesSaved;

    // Order hourly buckets chronologically ending at current hour
    time_t now = time(nullptr);
    uint32_t ts = (now > 1700000000) ? (uint32_t)now : (uint32_t)(millis() / 1000);
    uint32_t curHourKey = ts / 3600u;
    for (int i = 0; i < 24; ++i) {
        uint32_t targetKey = (curHourKey >= (uint32_t)(23 - i)) ? (curHourKey - (uint32_t)(23 - i)) : 0;
        size_t idx = targetKey % 24u;
        if (_hours[idx].hourKey == targetKey && targetKey > 0) {
            out.hours[i] = _hours[idx];
        } else {
            out.hours[i] = {0, 0, targetKey};
        }
    }

    // Copy & sort top blocked domains descending
    TopDomainEntry tmp[TOP_BLOCKED_SIZE];
    size_t n = 0;
    for (size_t i = 0; i < TOP_BLOCKED_SIZE; ++i) {
        if (_top[i].count > 0) tmp[n++] = _top[i];
    }
    for (size_t i = 0; i < n; ++i) {
        for (size_t j = i + 1; j < n; ++j) {
            if (tmp[j].count > tmp[i].count) {
                TopDomainEntry sw = tmp[i];
                tmp[i] = tmp[j];
                tmp[j] = sw;
            }
        }
    }
    out.topCount = (n > 12) ? 12 : n;
    for (size_t i = 0; i < out.topCount; ++i) {
        out.top[i] = tmp[i];
    }

    // Copy recent queries newest-first
    out.recentCount = _recentCount;
    for (size_t i = 0; i < _recentCount; ++i) {
        size_t idx = (_recentHead + RECENT_LOG_SIZE - 1 - i) % RECENT_LOG_SIZE;
        out.recent[i] = _recent[idx];
    }

    xSemaphoreGive(_mutex);
}

void StatsTracker::reset() {
    if (!_mutex) return;
    xSemaphoreTake(_mutex, portMAX_DELAY);
    _totalQueries = 0;
    _blockedQueries = 0;
    _cachedQueries = 0;
    _ipBlockedQueries = 0;
    _bytesSaved = 0;
    memset(_hours, 0, sizeof(_hours));
    memset(_top, 0, sizeof(_top));
    memset(_recent, 0, sizeof(_recent));
    _recentHead = 0;
    _recentCount = 0;
    _lastPersistedTotal = 0;
    xSemaphoreGive(_mutex);
    gConfig.savePersistedStats(0, 0, 0);
}

void StatsTracker::persistIfNeeded(bool force) {
    uint32_t now = millis();
    if (!force && (now - _lastPersistMs < 600000UL)) return; // Every 10 minutes
    _lastPersistMs = now;

    if (!_mutex) return;
    xSemaphoreTake(_mutex, portMAX_DELAY);
    uint64_t tot = _totalQueries;
    uint64_t blk = _blockedQueries;
    uint64_t sav = _bytesSaved;
    bool changed = (tot != _lastPersistedTotal);
    _lastPersistedTotal = tot;
    xSemaphoreGive(_mutex);

    if (changed || force) {
        gConfig.savePersistedStats(tot, blk, sav);
    }
}
