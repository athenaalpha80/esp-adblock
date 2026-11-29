#pragma once

#include <Arduino.h>
#include <esp_partition.h>
#include <freertos/FreeRTOS.h>
#include <freertos/semphr.h>
#include <stddef.h>
#include <stdint.h>

static constexpr uint16_t EADB_VERSION = 1;
static constexpr uint16_t EADB_BUCKET_BITS = 11;
static constexpr uint32_t EADB_NUM_BUCKETS = (1u << EADB_BUCKET_BITS); // 2048
static constexpr size_t EADB_HEADER_SIZE = 64;
static constexpr size_t EADB_BUCKET_TABLE_BYTES = (EADB_NUM_BUCKETS + 1) * sizeof(uint32_t);
static constexpr size_t EADB_SECTOR_SIZE = 4096;

#pragma pack(push, 1)
struct BlocklistHeader {
    char magic[4];           // "EADB"
    uint16_t version;        // 1
    uint16_t bucketBits;     // 11
    uint32_t buildTimestamp; // UTC unix epoch
    uint32_t domainCount;    // 6-byte sorted hashes
    uint32_t ipCount;        // 4-byte sorted IPv4s
    uint32_t payloadCrc32;   // IEEE CRC32 of payload after header
    uint32_t totalBytes;     // Total file length including header
    uint32_t sourceCount;    // Upstream source count
    char label[32];          // Null-terminated label
};
#pragma pack(pop)

static_assert(sizeof(BlocklistHeader) == EADB_HEADER_SIZE, "BlocklistHeader must be 64 bytes");

struct BlocklistInfo {
    bool valid = false;
    bool updating = false;
    uint32_t domainCount = 0;
    uint32_t ipCount = 0;
    uint32_t buildTimestamp = 0;
    uint32_t totalBytes = 0;
    uint32_t partitionSize = 0;
    uint32_t sourceCount = 0;
    char label[32] = {0};
};

uint64_t hashDomain48(const char* domain, size_t len);

class BlocklistEngine {
public:
    bool begin();
    bool reload();

    bool isDomainBlocked(const char* domain, bool& outCached);
    bool isIpBlocked(uint32_t ipv4HostOrder);

    void clearCache();
    BlocklistInfo getInfo() const;

    // Zero-malloc atomic streaming flash writer
    bool beginUpdate(const BlocklistHeader& hdr, char* errOut, size_t errCap);
    bool writeUpdatePayload(const uint8_t* data, size_t len, char* errOut, size_t errCap);
    bool finishUpdate(char* errOut, size_t errCap);
    void abortUpdate();

private:
    static constexpr size_t CACHE_SIZE = 128;
    struct CacheEntry {
        uint64_t hash = 0;
        uint8_t valid = 0;
        uint8_t blocked = 0;
    };

    bool lookupHashInFlash(uint64_t h48);
    bool flushSectorBuffer(char* errOut, size_t errCap);

    const esp_partition_t* _part = nullptr;
    SemaphoreHandle_t _mutex = nullptr;

    BlocklistHeader _hdr{};
    volatile bool _valid = false;
    volatile bool _updating = false;

    uint32_t _domainsOffset = 0;
    uint32_t _ipsOffset = 0;

    // Fixed static BSS tables - zero heap allocation
    uint32_t _buckets[EADB_NUM_BUCKETS + 1] = {0};
    CacheEntry _cache[CACHE_SIZE];

    // Fixed streaming update buffers (8 KB total, zero malloc)
    BlocklistHeader _updHdr{};
    uint32_t _updExpectedPayload = 0;
    uint32_t _updWrittenPayload = 0;
    uint32_t _updCrc = 0;
    uint32_t _updFlashPos = 0;
    uint8_t _updSector0[EADB_SECTOR_SIZE];
    size_t _updSector0Fill = 0;
    uint8_t _updSectorBuf[EADB_SECTOR_SIZE];
    size_t _updSectorBufFill = 0;
};

extern BlocklistEngine gBlocklist;
