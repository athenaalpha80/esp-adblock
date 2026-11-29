#include "dns_server.h"
#include "blocklist.h"
#include "config.h"
#include "led.h"
#include "stats.h"

#include <freertos/FreeRTOS.h>
#include <freertos/task.h>
#include <lwip/inet.h>
#include <lwip/sockets.h>
#include <string.h>

AdblockDnsServer gDnsServer;

static constexpr size_t DNS_MAX_PKT = 512;
static constexpr size_t MAX_INFLIGHT = 16;
static constexpr size_t ANS_CACHE_SIZE = 128; // 128 * 32B = 4 KB fixed static DRAM
static constexpr uint32_t RETRY_MS = 1100;
static constexpr uint32_t TIMEOUT_MS = 2600;

struct InflightSlot {
    bool active = false;
    bool retried = false;
    uint16_t upTxId = 0;
    uint16_t clientTxId = 0;
    uint16_t qtype = 0;
    uint16_t qEndOff = 0;
    uint16_t reqLen = 0;
    uint32_t startMs = 0;
    uint64_t domainHash = 0;
    struct sockaddr_in clientAddr{};
    char domain[64] = {0};
    uint8_t reqCopy[256] = {0};
};

struct DnsAnswerCacheEntry {
    uint64_t hash;
    uint32_t expireMs;
    uint16_t qtype;
    uint8_t addrLen; // 4 (A) or 16 (AAAA)
    uint8_t valid;
    uint8_t addr[16];
};

// Fixed static tables exclusively owned by Core 1 dns_task (zero heap alloc, zero lock)
static InflightSlot sSlots[MAX_INFLIGHT];
static DnsAnswerCacheEntry sAnsCache[ANS_CACHE_SIZE];
static uint8_t sPktBuf[DNS_MAX_PKT];
static uint8_t sReplyBuf[DNS_MAX_PKT];
static uint8_t sRetryBuf[256];

static bool parseDnsQuestion(const uint8_t* pkt, size_t len,
                             char* outDomain, size_t outSize,
                             uint16_t& outQtype, uint16_t& outQEndOff) {
    if (len < 17) return false;
    if (pkt[2] & 0x80) return false;
    uint16_t qdcount = (uint16_t)((pkt[4] << 8) | pkt[5]);
    if (qdcount == 0) return false;

    size_t pos = 12;
    size_t dpos = 0;
    while (pos < len) {
        uint8_t labelLen = pkt[pos++];
        if (labelLen == 0) break;
        if ((labelLen & 0xC0) != 0) return false;
        if (pos + labelLen > len) return false;

        if (dpos > 0 && dpos + 1 < outSize) {
            outDomain[dpos++] = '.';
        }
        for (uint8_t i = 0; i < labelLen; ++i) {
            char c = (char)pkt[pos++];
            if (c >= 'A' && c <= 'Z') c = (char)(c + 32);
            if (dpos + 1 < outSize) {
                outDomain[dpos++] = c;
            }
        }
    }
    outDomain[dpos] = '\0';
    if (pos + 4 > len) return false;

    outQtype = (uint16_t)((pkt[pos] << 8) | pkt[pos + 1]);
    outQEndOff = (uint16_t)(pos + 4);
    return dpos > 0;
}

static size_t buildRecordReply(const uint8_t* req, uint16_t qEndOff,
                               uint16_t qtype, bool nxdomain,
                               const uint8_t* addrBytes, uint8_t addrLen,
                               uint32_t ttlSec,
                               uint8_t* outBuf, size_t outMax) {
    if (qEndOff > outMax - 32) return 0;
    memcpy(outBuf, req, qEndOff);

    uint8_t rd = req[2] & 0x01;
    outBuf[2] = (uint8_t)(0x80 | rd);
    outBuf[3] = nxdomain ? 0x83 : 0x80;
    outBuf[4] = 0; outBuf[5] = 1;
    outBuf[6] = 0; outBuf[7] = 0;
    outBuf[8] = 0; outBuf[9] = 0;
    outBuf[10] = 0; outBuf[11] = 0;

    size_t pos = qEndOff;
    if (nxdomain) return pos;

    if ((qtype == 1 && addrLen == 4) || (qtype == 28 && addrLen == 16)) {
        outBuf[7] = 1;
        outBuf[pos++] = 0xC0; outBuf[pos++] = 0x0C;
        outBuf[pos++] = (uint8_t)(qtype >> 8); outBuf[pos++] = (uint8_t)(qtype & 0xFF);
        outBuf[pos++] = 0x00; outBuf[pos++] = 0x01;
        outBuf[pos++] = (uint8_t)((ttlSec >> 24) & 0xFF);
        outBuf[pos++] = (uint8_t)((ttlSec >> 16) & 0xFF);
        outBuf[pos++] = (uint8_t)((ttlSec >> 8) & 0xFF);
        outBuf[pos++] = (uint8_t)(ttlSec & 0xFF);
        outBuf[pos++] = 0x00; outBuf[pos++] = addrLen;
        if (addrBytes) memcpy(outBuf + pos, addrBytes, addrLen);
        else memset(outBuf + pos, 0, addrLen);
        pos += addrLen;
    }
    return pos;
}

static size_t buildBlockedReply(const uint8_t* req, uint16_t qEndOff,
                                uint16_t qtype, bool nxdomain,
                                uint8_t* outBuf, size_t outMax) {
    uint8_t len = (qtype == 1) ? 4 : ((qtype == 28) ? 16 : 0);
    return buildRecordReply(req, qEndOff, qtype, nxdomain, nullptr, len, 5, outBuf, outMax);
}

static bool skipDnsName(const uint8_t* pkt, size_t len, size_t& pos) {
    int jumps = 0;
    while (pos < len && jumps < 128) {
        uint8_t b = pkt[pos];
        if (b == 0) {
            pos++;
            return true;
        }
        if ((b & 0xC0) == 0xC0) {
            if (pos + 2 > len) return false;
            pos += 2;
            return true;
        }
        if ((b & 0xC0) != 0) return false;
        pos += 1 + b;
        jumps++;
    }
    return false;
}

// Inspect upstream DNS answer: checks for blocked IPv4 AND extracts first A/AAAA for RAM cache
static bool inspectUpstreamAnswer(const uint8_t* pkt, size_t len, uint16_t wantQtype,
                                  bool& outHasCacheable, uint8_t outAddr[16],
                                  uint8_t& outAddrLen, uint32_t& outTtl) {
    outHasCacheable = false;
    outAddrLen = 0;
    outTtl = 0;
    if (len < 12) return false;

    uint8_t rcode = pkt[3] & 0x0F;
    uint16_t qdcount = (uint16_t)((pkt[4] << 8) | pkt[5]);
    uint16_t ancount = (uint16_t)((pkt[6] << 8) | pkt[7]);
    if (ancount == 0) return false;

    size_t pos = 12;
    for (uint16_t i = 0; i < qdcount; ++i) {
        if (!skipDnsName(pkt, len, pos)) return false;
        if (pos + 4 > len) return false;
        pos += 4;
    }

    for (uint16_t i = 0; i < ancount; ++i) {
        if (!skipDnsName(pkt, len, pos)) return false;
        if (pos + 10 > len) return false;
        uint16_t rtype = (uint16_t)((pkt[pos] << 8) | pkt[pos + 1]);
        uint32_t ttl = ((uint32_t)pkt[pos + 4] << 24)
                     | ((uint32_t)pkt[pos + 5] << 16)
                     | ((uint32_t)pkt[pos + 6] << 8)
                     | (uint32_t)pkt[pos + 7];
        uint16_t rdlen = (uint16_t)((pkt[pos + 8] << 8) | pkt[pos + 9]);
        pos += 10;
        if (pos + rdlen > len) return false;

        if (rtype == 1 && rdlen == 4) {
            uint32_t ipHost = ((uint32_t)pkt[pos] << 24)
                            | ((uint32_t)pkt[pos + 1] << 16)
                            | ((uint32_t)pkt[pos + 2] << 8)
                            | (uint32_t)pkt[pos + 3];
            if (gConfig.isAdblockEnabled() && gBlocklist.isIpBlocked(ipHost)) {
                return true; // IP blocked!
            }
            if (!outHasCacheable && rcode == 0 && wantQtype == 1) {
                memcpy(outAddr, pkt + pos, 4);
                outAddrLen = 4;
                outTtl = ttl;
                outHasCacheable = true;
            }
        } else if (rtype == 28 && rdlen == 16) {
            if (!outHasCacheable && rcode == 0 && wantQtype == 28) {
                memcpy(outAddr, pkt + pos, 16);
                outAddrLen = 16;
                outTtl = ttl;
                outHasCacheable = true;
            }
        }
        pos += rdlen;
    }
    return false;
}

void AdblockDnsServer::setCaptiveMode(bool enabled) {
    _captiveMode = enabled;
}

void AdblockDnsServer::setLocalIp(uint32_t ipNetworkOrder) {
    _localIpNet = ipNetworkOrder;
}

void AdblockDnsServer::updateUpstreams(const char* primary, const char* secondary) {
    struct in_addr a1{}, a2{};
    if (primary && inet_aton(primary, &a1)) {
        _primaryDnsNet = a1.s_addr;
    } else {
        inet_aton("1.1.1.1", &a1);
        _primaryDnsNet = a1.s_addr;
    }
    if (secondary && inet_aton(secondary, &a2)) {
        _secondaryDnsNet = a2.s_addr;
    } else {
        inet_aton("8.8.8.8", &a2);
        _secondaryDnsNet = a2.s_addr;
    }
}

bool AdblockDnsServer::begin() {
    char pri[16], sec[16];
    const AppConfig& cfg = gConfig.lockRead();
    copyStr(pri, sizeof(pri), cfg.primaryDns);
    copyStr(sec, sizeof(sec), cfg.secondaryDns);
    gConfig.unlockRead();
    updateUpstreams(pri, sec);

    BaseType_t ok = xTaskCreatePinnedToCore(
        taskEntry,
        "dns_task",
        6144,
        this,
        3,
        nullptr,
        1
    );
    return ok == pdPASS;
}

void AdblockDnsServer::taskEntry(void* arg) {
    static_cast<AdblockDnsServer*>(arg)->runLoop();
}

void AdblockDnsServer::runLoop() {
    int listenSock = -1;
    int upstreamSock = -1;

    while (listenSock < 0 || upstreamSock < 0) {
        if (listenSock < 0) {
            listenSock = lwip_socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
            if (listenSock >= 0) {
                int reuse = 1;
                lwip_setsockopt(listenSock, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
                struct sockaddr_in addr{};
                addr.sin_family = AF_INET;
                addr.sin_port = htons(53);
                addr.sin_addr.s_addr = htonl(INADDR_ANY);
                if (lwip_bind(listenSock, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
                    lwip_close(listenSock);
                    listenSock = -1;
                }
            }
        }
        if (upstreamSock < 0) {
            upstreamSock = lwip_socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
            if (upstreamSock >= 0) {
                struct sockaddr_in addr{};
                addr.sin_family = AF_INET;
                addr.sin_port = 0;
                addr.sin_addr.s_addr = htonl(INADDR_ANY);
                if (lwip_bind(upstreamSock, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
                    lwip_close(upstreamSock);
                    upstreamSock = -1;
                }
            }
        }
        if (listenSock < 0 || upstreamSock < 0) {
            vTaskDelay(pdMS_TO_TICKS(500));
        }
    }

    Serial.printf("[DNS] Core %d: Listening UDP :53 (%u-slot async, %u-entry answer cache)\n",
                  xPortGetCoreID(), (unsigned)MAX_INFLIGHT, (unsigned)ANS_CACHE_SIZE);

    memset(sAnsCache, 0, sizeof(sAnsCache));
    uint32_t lastCacheGen = gConfig.getCacheGen();
    uint16_t nextTxId = (uint16_t)(esp_random() & 0xFFFF);

    while (true) {
        // Lock-free cache invalidation whenever rules/toggles change on Core 0
        uint32_t curGen = gConfig.getCacheGen();
        if (curGen != lastCacheGen) {
            memset(sAnsCache, 0, sizeof(sAnsCache));
            lastCacheGen = curGen;
        }

        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(listenSock, &rfds);
        FD_SET(upstreamSock, &rfds);
        int maxFd = (listenSock > upstreamSock ? listenSock : upstreamSock) + 1;

        struct timeval tv{};
        tv.tv_sec = 0;
        tv.tv_usec = 30000;

        int ready = lwip_select(maxFd, &rfds, nullptr, nullptr, &tv);
        uint32_t nowMs = millis();

        if (ready > 0 && FD_ISSET(listenSock, &rfds)) {
            struct sockaddr_in clientAddr{};
            socklen_t addrLen = sizeof(clientAddr);
            int n = lwip_recvfrom(listenSock, sPktBuf, sizeof(sPktBuf), 0, (struct sockaddr*)&clientAddr, &addrLen);
            if (n >= 17) {
                char domain[128];
                uint16_t qtype = 0, qEndOff = 0;
                if (parseDnsQuestion(sPktBuf, (size_t)n, domain, sizeof(domain), qtype, qEndOff)) {
                    uint32_t clientIp = ntohl(clientAddr.sin_addr.s_addr);

                    // 1. AP Captive Portal mode -> 10.0.0.1
                    if (_captiveMode) {
                        uint8_t apIp[4] = {AP_IP_OCTETS[0], AP_IP_OCTETS[1], AP_IP_OCTETS[2], AP_IP_OCTETS[3]};
                        size_t rlen = buildRecordReply(sPktBuf, qEndOff, qtype, false, apIp, (qtype == 1) ? 4 : 0, 30, sReplyBuf, sizeof(sReplyBuf));
                        if (rlen > 0) lwip_sendto(listenSock, sReplyBuf, rlen, 0, (struct sockaddr*)&clientAddr, addrLen);
                        continue;
                    }

                    // 2. Built-in friendly hostnames (adblock.lan works everywhere without mDNS!)
                    if (strcasecmp(domain, "adblock.lan") == 0 ||
                        strcasecmp(domain, "esp-adblock.lan") == 0 ||
                        strcasecmp(domain, "esp-adblock.local") == 0 ||
                        strcasecmp(domain, "adblock.local") == 0) {
                        uint32_t localNet = _localIpNet;
                        uint8_t ipBytes[4];
                        memcpy(ipBytes, &localNet, 4);
                        size_t rlen = buildRecordReply(sPktBuf, qEndOff, qtype, false, ipBytes, (qtype == 1) ? 4 : 0, 30, sReplyBuf, sizeof(sReplyBuf));
                        if (rlen > 0) lwip_sendto(listenSock, sReplyBuf, rlen, 0, (struct sockaddr*)&clientAddr, addrLen);
                        continue;
                    }

                    // 3. User-defined Local DNS Records
                    uint8_t customIp[4];
                    if (gConfig.resolveLocalDns(domain, customIp)) {
                        size_t rlen = buildRecordReply(sPktBuf, qEndOff, qtype, false, customIp, (qtype == 1) ? 4 : 0, 30, sReplyBuf, sizeof(sReplyBuf));
                        if (rlen > 0) lwip_sendto(listenSock, sReplyBuf, rlen, 0, (struct sockaddr*)&clientAddr, addrLen);
                        gStats.recordQuery(domain, clientIp, qtype, 0, true, 0);
                        continue;
                    }

                    // 4. Blocklist check (Custom Allow/Block + 48-bit flash index)
                    bool blkCached = false;
                    if (gConfig.isAdblockEnabled()) {
                        uint32_t t0 = micros();
                        bool blocked = gBlocklist.isDomainBlocked(domain, blkCached);
                        uint16_t latMs = (uint16_t)((micros() - t0) / 1000u);
                        if (blocked) {
                            bool nx = (gConfig.getBlockMode() == BLOCK_MODE_NXDOMAIN);
                            size_t rlen = buildBlockedReply(sPktBuf, qEndOff, qtype, nx, sReplyBuf, sizeof(sReplyBuf));
                            if (rlen > 0) lwip_sendto(listenSock, sReplyBuf, rlen, 0, (struct sockaddr*)&clientAddr, addrLen);
                            gLed.pulseBlock();
                            gStats.recordQuery(domain, clientIp, qtype, 1, blkCached, latMs);
                            continue;
                        }
                    }

                    // 5. Upstream DNS Answer Cache (A / AAAA < 0.1 ms!)
                    uint64_t domHash = hashDomain48(domain, strlen(domain));
                    if (qtype == 1 || qtype == 28) {
                        size_t cIdx = (size_t)((domHash ^ (uint64_t)qtype) & (ANS_CACHE_SIZE - 1));
                        const DnsAnswerCacheEntry& ce = sAnsCache[cIdx];
                        if (ce.valid && ce.hash == domHash && ce.qtype == qtype) {
                            int32_t remMs = (int32_t)(ce.expireMs - nowMs);
                            if (remMs > 1000) {
                                uint32_t remSec = (uint32_t)(remMs / 1000);
                                size_t rlen = buildRecordReply(sPktBuf, qEndOff, qtype, false, ce.addr, ce.addrLen, remSec, sReplyBuf, sizeof(sReplyBuf));
                                if (rlen > 0) lwip_sendto(listenSock, sReplyBuf, rlen, 0, (struct sockaddr*)&clientAddr, addrLen);
                                gStats.recordQuery(domain, clientIp, qtype, 0, true, 0);
                                continue;
                            }
                        }
                    }

                    // 6. Forward asynchronously to upstream DNS
                    int freeSlot = -1;
                    int oldestSlot = 0;
                    uint32_t oldestAge = 0;
                    for (int i = 0; i < (int)MAX_INFLIGHT; ++i) {
                        if (!sSlots[i].active) {
                            freeSlot = i;
                            break;
                        }
                        uint32_t age = nowMs - sSlots[i].startMs;
                        if (age >= oldestAge) {
                            oldestAge = age;
                            oldestSlot = i;
                        }
                    }
                    int idx = (freeSlot >= 0) ? freeSlot : oldestSlot;
                    InflightSlot& s = sSlots[idx];
                    s.active = true;
                    s.retried = false;
                    s.clientTxId = (uint16_t)((sPktBuf[0] << 8) | sPktBuf[1]);
                    s.upTxId = ++nextTxId;
                    s.qtype = qtype;
                    s.qEndOff = qEndOff;
                    s.startMs = nowMs;
                    s.domainHash = domHash;
                    s.clientAddr = clientAddr;
                    copyStr(s.domain, sizeof(s.domain), domain);
                    s.reqLen = (uint16_t)((n <= (int)sizeof(s.reqCopy)) ? n : 0);
                    if (s.reqLen > 0) memcpy(s.reqCopy, sPktBuf, s.reqLen);

                    sPktBuf[0] = (uint8_t)(s.upTxId >> 8);
                    sPktBuf[1] = (uint8_t)(s.upTxId & 0xFF);

                    struct sockaddr_in upAddr{};
                    upAddr.sin_family = AF_INET;
                    upAddr.sin_port = htons(53);
                    upAddr.sin_addr.s_addr = _primaryDnsNet;
                    lwip_sendto(upstreamSock, sPktBuf, (size_t)n, 0, (struct sockaddr*)&upAddr, sizeof(upAddr));
                }
            }
        }

        if (ready > 0 && FD_ISSET(upstreamSock, &rfds)) {
            struct sockaddr_in fromAddr{};
            socklen_t fromLen = sizeof(fromAddr);
            int n = lwip_recvfrom(upstreamSock, sPktBuf, sizeof(sPktBuf), 0, (struct sockaddr*)&fromAddr, &fromLen);
            if (n >= 12) {
                uint16_t upTxId = (uint16_t)((sPktBuf[0] << 8) | sPktBuf[1]);
                for (int i = 0; i < (int)MAX_INFLIGHT; ++i) {
                    if (sSlots[i].active && sSlots[i].upTxId == upTxId) {
                        InflightSlot& s = sSlots[i];
                        uint16_t latMs = (uint16_t)(nowMs - s.startMs);
                        uint32_t clientIp = ntohl(s.clientAddr.sin_addr.s_addr);

                        bool hasCacheable = false;
                        uint8_t cAddr[16] = {0};
                        uint8_t cAddrLen = 0;
                        uint32_t cTtl = 0;
                        bool ipBlocked = inspectUpstreamAnswer(sPktBuf, (size_t)n, s.qtype,
                                                               hasCacheable, cAddr, cAddrLen, cTtl);

                        if (ipBlocked && s.reqLen > 0) {
                            bool nx = (gConfig.getBlockMode() == BLOCK_MODE_NXDOMAIN);
                            size_t rlen = buildBlockedReply(s.reqCopy, s.qEndOff, s.qtype, nx, sReplyBuf, sizeof(sReplyBuf));
                            if (rlen > 0) lwip_sendto(listenSock, sReplyBuf, rlen, 0, (struct sockaddr*)&s.clientAddr, sizeof(s.clientAddr));
                            gLed.pulseBlock();
                            gStats.recordQuery(s.domain, clientIp, s.qtype, 2, false, latMs);
                        } else {
                            // Store valid A/AAAA answer in RAM cache (TTL clamped 30s..1800s)
                            if (hasCacheable && (s.qtype == 1 || s.qtype == 28)) {
                                if (cTtl < 30) cTtl = 30;
                                if (cTtl > 1800) cTtl = 1800;
                                size_t cIdx = (size_t)((s.domainHash ^ (uint64_t)s.qtype) & (ANS_CACHE_SIZE - 1));
                                DnsAnswerCacheEntry& ce = sAnsCache[cIdx];
                                ce.hash = s.domainHash;
                                ce.qtype = s.qtype;
                                ce.addrLen = cAddrLen;
                                memcpy(ce.addr, cAddr, cAddrLen);
                                ce.expireMs = nowMs + cTtl * 1000UL;
                                ce.valid = 1;
                            }

                            sPktBuf[0] = (uint8_t)(s.clientTxId >> 8);
                            sPktBuf[1] = (uint8_t)(s.clientTxId & 0xFF);
                            lwip_sendto(listenSock, sPktBuf, (size_t)n, 0, (struct sockaddr*)&s.clientAddr, sizeof(s.clientAddr));
                            gStats.recordQuery(s.domain, clientIp, s.qtype, 0, false, latMs);
                        }
                        s.active = false;
                        break;
                    }
                }
            }
        }

        for (int i = 0; i < (int)MAX_INFLIGHT; ++i) {
            if (!sSlots[i].active) continue;
            uint32_t age = nowMs - sSlots[i].startMs;
            if (age >= TIMEOUT_MS) {
                sSlots[i].active = false;
            } else if (!sSlots[i].retried && age >= RETRY_MS && sSlots[i].reqLen > 0 && _secondaryDnsNet != 0) {
                sSlots[i].retried = true;
                memcpy(sRetryBuf, sSlots[i].reqCopy, sSlots[i].reqLen);
                sRetryBuf[0] = (uint8_t)(sSlots[i].upTxId >> 8);
                sRetryBuf[1] = (uint8_t)(sSlots[i].upTxId & 0xFF);
                struct sockaddr_in upAddr{};
                upAddr.sin_family = AF_INET;
                upAddr.sin_port = htons(53);
                upAddr.sin_addr.s_addr = _secondaryDnsNet;
                lwip_sendto(upstreamSock, sRetryBuf, sSlots[i].reqLen, 0, (struct sockaddr*)&upAddr, sizeof(upAddr));
            }
        }
    }
}
