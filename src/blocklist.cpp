#include "blocklist.h"
#include "config.h"
#include <esp_rom_crc.h>
#include <string.h>

BlocklistEngine gBlocklist;

uint64_t hashDomain48(const char* domain, size_t len) {
    uint64_t h = 0xCBF29CE484222325ULL;
    for (size_t i = 0; i < len; ++i) {
        uint8_t c = (uint8_t)domain[i];
        if (c >= 'A' && c <= 'Z') c = (uint8_t)(c + 32);
        h ^= c;
        h *= 0x100000001B3ULL;
    }
    h ^= h >> 33;
    h *= 0xFF51AFD7ED558CCDULL;
    h ^= h >> 33;
    h *= 0xC4CEB9FE1A85EC53ULL;
    h ^= h >> 33;
    return h & 0xFFFFFFFFFFFFULL;
}

static inline uint64_t readU48LE(const uint8_t* p) {
    return (uint64_t)p[0]
         | ((uint64_t)p[1] << 8)
         | ((uint64_t)p[2] << 16)
         | ((uint64_t)p[3] << 24)
         | ((uint64_t)p[4] << 32)
         | ((uint64_t)p[5] << 40);
}

bool BlocklistEngine::begin() {
    if (!_mutex) {
        _mutex = xSemaphoreCreateMutex();
    }
    _part = esp_partition_find_first(ESP_PARTITION_TYPE_DATA, (esp_partition_subtype_t)0x99, "blocklist");
    if (!_part) {
        Serial.println("[BLOCKLIST] ERROR: 'blocklist' partition not found!");
        return false;
    }
    Serial.printf("[BLOCKLIST] Partition at 0x%X, size %u bytes\n", (unsigned)_part->address, (unsigned)_part->size);
    return reload();
}

bool BlocklistEngine::reload() {
    if (!_part) return false;
    if (_mutex) xSemaphoreTake(_mutex, portMAX_DELAY);

    _valid = false;
    memset(_cache, 0, sizeof(_cache));

    BlocklistHeader hdr{};
    if (esp_partition_read(_part, 0, &hdr, sizeof(hdr)) != ESP_OK) {
        if (_mutex) xSemaphoreGive(_mutex);
        return false;
    }

    if (memcmp(hdr.magic, "EADB", 4) != 0 ||
        hdr.version != EADB_VERSION ||
        hdr.bucketBits != EADB_BUCKET_BITS ||
        hdr.totalBytes < EADB_HEADER_SIZE + EADB_BUCKET_TABLE_BYTES ||
        hdr.totalBytes > _part->size) {
        Serial.println("[BLOCKLIST] No valid blocklist.bin in flash yet.");
        if (_mutex) xSemaphoreGive(_mutex);
        return false;
    }

    uint32_t expectedBytes = EADB_HEADER_SIZE + EADB_BUCKET_TABLE_BYTES + hdr.domainCount * 6u + hdr.ipCount * 4u;
    if (expectedBytes != hdr.totalBytes) {
        Serial.printf("[BLOCKLIST] Size mismatch: hdr=%u calc=%u\n", (unsigned)hdr.totalBytes, (unsigned)expectedBytes);
        if (_mutex) xSemaphoreGive(_mutex);
        return false;
    }

    if (esp_partition_read(_part, EADB_HEADER_SIZE, _buckets, EADB_BUCKET_TABLE_BYTES) != ESP_OK ||
        _buckets[EADB_NUM_BUCKETS] != hdr.domainCount) {
        Serial.println("[BLOCKLIST] Bucket table corrupted.");
        if (_mutex) xSemaphoreGive(_mutex);
        return false;
    }

    _hdr = hdr;
    _hdr.label[31] = '\0';
    _domainsOffset = EADB_HEADER_SIZE + EADB_BUCKET_TABLE_BYTES;
    _ipsOffset = _domainsOffset + hdr.domainCount * 6u;
    _valid = true;

    Serial.printf("[BLOCKLIST] Loaded '%s': %u domains, %u IPs (%u bytes)\n",
                  _hdr.label, (unsigned)_hdr.domainCount, (unsigned)_hdr.ipCount, (unsigned)_hdr.totalBytes);

    if (_mutex) xSemaphoreGive(_mutex);
    return true;
}

void BlocklistEngine::clearCache() {
    if (_mutex && xSemaphoreTake(_mutex, pdMS_TO_TICKS(50)) == pdTRUE) {
        memset(_cache, 0, sizeof(_cache));
        xSemaphoreGive(_mutex);
    }
}

BlocklistInfo BlocklistEngine::getInfo() const {
    BlocklistInfo info;
    info.valid = _valid;
    info.updating = _updating;
    info.partitionSize = _part ? _part->size : 0;
    if (_valid) {
        info.domainCount = _hdr.domainCount;
        info.ipCount = _hdr.ipCount;
        info.buildTimestamp = _hdr.buildTimestamp;
        info.totalBytes = _hdr.totalBytes;
        info.sourceCount = _hdr.sourceCount;
        copyStr(info.label, sizeof(info.label), _hdr.label);
    }
    return info;
}

bool BlocklistEngine::lookupHashInFlash(uint64_t h48) {
    uint32_t bucket = (uint32_t)(h48 >> (48 - EADB_BUCKET_BITS));
    uint32_t lo = _buckets[bucket];
    uint32_t hi = _buckets[bucket + 1];
    if (lo >= hi) return false;

    uint32_t count = hi - lo;
    static constexpr uint32_t MAX_BATCH_ENTRIES = 320;
    if (count <= MAX_BATCH_ENTRIES) {
        // Static buffer used only under _mutex (keeps dns_task stack small)
        static uint8_t sBatchBuf[MAX_BATCH_ENTRIES * 6];
        uint32_t off = _domainsOffset + lo * 6u;
        if (esp_partition_read(_part, off, sBatchBuf, count * 6u) != ESP_OK) return false;

        int32_t l = 0;
        int32_t r = (int32_t)count - 1;
        while (l <= r) {
            int32_t m = l + ((r - l) >> 1);
            uint64_t val = readU48LE(sBatchBuf + (uint32_t)m * 6u);
            if (val == h48) return true;
            if (val < h48) l = m + 1;
            else r = m - 1;
        }
        return false;
    }

    int32_t l = (int32_t)lo;
    int32_t r = (int32_t)hi - 1;
    uint8_t entry[6];
    while (l <= r) {
        int32_t m = l + ((r - l) >> 1);
        if (esp_partition_read(_part, _domainsOffset + (uint32_t)m * 6u, entry, 6) != ESP_OK) return false;
        uint64_t val = readU48LE(entry);
        if (val == h48) return true;
        if (val < h48) l = m + 1;
        else r = m - 1;
    }
    return false;
}

bool BlocklistEngine::isDomainBlocked(const char* domain, bool& outCached) {
    outCached = false;
    if (!domain || !domain[0]) return false;

    size_t len = strlen(domain);
    while (len > 0 && domain[len - 1] == '.') --len;
    if (len < 3) return false;

    if (gConfig.matchCustomRule(domain, len, true)) return false;
    if (gConfig.matchCustomRule(domain, len, false)) return true;

    if (!_valid || _updating) return false;

    uint64_t fullHash = hashDomain48(domain, len);
    size_t slot = (size_t)(fullHash & (CACHE_SIZE - 1));

    if (_mutex && xSemaphoreTake(_mutex, pdMS_TO_TICKS(15)) != pdTRUE) {
        return false;
    }

    if (!_valid || _updating) {
        if (_mutex) xSemaphoreGive(_mutex);
        return false;
    }

    if (_cache[slot].valid && _cache[slot].hash == fullHash) {
        bool res = _cache[slot].blocked != 0;
        outCached = true;
        if (_mutex) xSemaphoreGive(_mutex);
        return res;
    }

    bool blocked = false;
    const char* ptr = domain;
    size_t rem = len;

    while (true) {
        uint64_t h = (ptr == domain) ? fullHash : hashDomain48(ptr, rem);
        if (lookupHashInFlash(h)) {
            blocked = true;
            break;
        }
        const char* dot = (const char*)memchr(ptr, '.', rem);
        if (!dot) break;
        const char* next = dot + 1;
        size_t nextRem = (size_t)((domain + len) - next);
        if (!memchr(next, '.', nextRem)) break;
        ptr = next;
        rem = nextRem;
    }

    _cache[slot].hash = fullHash;
    _cache[slot].valid = 1;
    _cache[slot].blocked = blocked ? 1 : 0;

    if (_mutex) xSemaphoreGive(_mutex);
    return blocked;
}

bool BlocklistEngine::isIpBlocked(uint32_t ipv4HostOrder) {
    if (!_valid || _updating || _hdr.ipCount == 0) return false;
    if (_mutex && xSemaphoreTake(_mutex, pdMS_TO_TICKS(15)) != pdTRUE) return false;

    bool found = false;
    if (_valid && !_updating && _hdr.ipCount > 0) {
        int32_t l = 0;
        int32_t r = (int32_t)_hdr.ipCount - 1;
        uint32_t val = 0;
        while (l <= r) {
            int32_t m = l + ((r - l) >> 1);
            if (esp_partition_read(_part, _ipsOffset + (uint32_t)m * 4u, &val, 4) != ESP_OK) break;
            if (val == ipv4HostOrder) {
                found = true;
                break;
            }
            if (val < ipv4HostOrder) l = m + 1;
            else r = m - 1;
        }
    }

    if (_mutex) xSemaphoreGive(_mutex);
    return found;
}

bool BlocklistEngine::beginUpdate(const BlocklistHeader& hdr, char* errOut, size_t errCap) {
    if (!_part) {
        copyStr(errOut, errCap, "Missing partition");
        return false;
    }
    if (memcmp(hdr.magic, "EADB", 4) != 0) {
        copyStr(errOut, errCap, "Invalid .bin magic");
        return false;
    }
    if (hdr.version != EADB_VERSION || hdr.bucketBits != EADB_BUCKET_BITS) {
        copyStr(errOut, errCap, "Unsupported .bin version");
        return false;
    }
    if (hdr.totalBytes < EADB_HEADER_SIZE + EADB_BUCKET_TABLE_BYTES || hdr.totalBytes > _part->size) {
        copyStr(errOut, errCap, "File exceeds flash partition");
        return false;
    }
    uint32_t expectedBytes = EADB_HEADER_SIZE + EADB_BUCKET_TABLE_BYTES + hdr.domainCount * 6u + hdr.ipCount * 4u;
    if (expectedBytes != hdr.totalBytes) {
        copyStr(errOut, errCap, "Header size mismatch");
        return false;
    }

    if (_mutex) xSemaphoreTake(_mutex, portMAX_DELAY);
    _updating = true;
    _valid = false;
    memset(_cache, 0, sizeof(_cache));

    memset(_updSector0, 0xFF, EADB_SECTOR_SIZE);
    memcpy(_updSector0, &hdr, EADB_HEADER_SIZE);
    _updSector0Fill = EADB_HEADER_SIZE;

    memset(_updSectorBuf, 0xFF, EADB_SECTOR_SIZE);
    _updSectorBufFill = 0;

    if (esp_partition_erase_range(_part, 0, EADB_SECTOR_SIZE) != ESP_OK) {
        _updating = false;
        if (_mutex) xSemaphoreGive(_mutex);
        copyStr(errOut, errCap, "Flash erase failed");
        return false;
    }

    _updHdr = hdr;
    _updExpectedPayload = hdr.totalBytes - EADB_HEADER_SIZE;
    _updWrittenPayload = 0;
    _updCrc = 0;
    _updFlashPos = EADB_SECTOR_SIZE;

    if (_mutex) xSemaphoreGive(_mutex);
    return true;
}

bool BlocklistEngine::flushSectorBuffer(char* errOut, size_t errCap) {
    if (_updSectorBufFill == 0) return true;
    if (_updFlashPos + EADB_SECTOR_SIZE > _part->size) {
        copyStr(errOut, errCap, "Flash overflow");
        return false;
    }
    if (esp_partition_erase_range(_part, _updFlashPos, EADB_SECTOR_SIZE) != ESP_OK) {
        copyStr(errOut, errCap, "Sector erase failed");
        return false;
    }
    if (esp_partition_write(_part, _updFlashPos, _updSectorBuf, EADB_SECTOR_SIZE) != ESP_OK) {
        copyStr(errOut, errCap, "Sector write failed");
        return false;
    }
    _updFlashPos += EADB_SECTOR_SIZE;
    memset(_updSectorBuf, 0xFF, EADB_SECTOR_SIZE);
    _updSectorBufFill = 0;
    return true;
}

bool BlocklistEngine::writeUpdatePayload(const uint8_t* data, size_t len, char* errOut, size_t errCap) {
    if (!_updating) {
        copyStr(errOut, errCap, "Update not started");
        return false;
    }
    if (_updWrittenPayload + len > _updExpectedPayload) {
        len = _updExpectedPayload - _updWrittenPayload;
    }
    if (len == 0) return true;

    _updCrc = esp_rom_crc32_le(_updCrc, data, (uint32_t)len);
    _updWrittenPayload += (uint32_t)len;

    size_t idx = 0;
    if (_updSector0Fill < EADB_SECTOR_SIZE) {
        size_t take = min(len, EADB_SECTOR_SIZE - _updSector0Fill);
        memcpy(_updSector0 + _updSector0Fill, data, take);
        _updSector0Fill += take;
        idx += take;
    }

    while (idx < len) {
        size_t take = min(len - idx, EADB_SECTOR_SIZE - _updSectorBufFill);
        memcpy(_updSectorBuf + _updSectorBufFill, data + idx, take);
        _updSectorBufFill += take;
        idx += take;
        if (_updSectorBufFill == EADB_SECTOR_SIZE) {
            if (!flushSectorBuffer(errOut, errCap)) return false;
            vTaskDelay(1); // Feed WDT cleanly on Core 0
        }
    }
    return true;
}

bool BlocklistEngine::finishUpdate(char* errOut, size_t errCap) {
    if (!_updating) {
        copyStr(errOut, errCap, "Not updating");
        return false;
    }

    bool ok = false;
    do {
        if (_updWrittenPayload != _updExpectedPayload) {
            copyStr(errOut, errCap, "Incomplete download");
            break;
        }
        if (!flushSectorBuffer(errOut, errCap)) break;
        if (_updCrc != _updHdr.payloadCrc32) {
            copyStr(errOut, errCap, "CRC mismatch");
            break;
        }
        if (esp_partition_write(_part, 0, _updSector0, EADB_SECTOR_SIZE) != ESP_OK) {
            copyStr(errOut, errCap, "Header commit failed");
            break;
        }
        ok = true;
    } while (false);

    _updating = false;
    if (ok) {
        return reload();
    }
    return false;
}

void BlocklistEngine::abortUpdate() {
    _updating = false;
}
