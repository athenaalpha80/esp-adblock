#include "dns_server.h"
#include "blocklist.h"
#include "config.h"
#include "stats.h"

#include <freertos/FreeRTOS.h>
#include <freertos/task.h>
#include <lwip/inet.h>
#include <lwip/sockets.h>
#include <string.h>

AdblockDnsServer gDnsServer;

static constexpr size_t DNS_MAX_PKT = 512;
static constexpr size_t MAX_INFLIGHT = 16;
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
    struct sockaddr_in clientAddr{};
    char domain[64] = {0};
    uint8_t reqCopy[256] = {0};
};

// Fixed static packet & slot tables - zero heap allocation on DNS hot path
static InflightSlot sSlots[MAX_INFLIGHT];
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

static size_t buildLocalOrBlockedReply(const uint8_t* req, uint16_t qEndOff,
                                       uint16_t qtype, bool nxdomain,
                                       const uint8_t* ipv4Bytes,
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

    uint8_t ttl = ipv4Bytes ? 30 : 5; // 5s for blocked replies (fast unblock), 30s for local IP
    if (qtype == 1) {
        outBuf[7] = 1;
        outBuf[pos++] = 0xC0; outBuf[pos++] = 0x0C;
        outBuf[pos++] = 0x00; outBuf[pos++] = 0x01;
        outBuf[pos++] = 0x00; outBuf[pos++] = 0x01;
        outBuf[pos++] = 0x00; outBuf[pos++] = 0x00; outBuf[pos++] = 0x00; outBuf[pos++] = ttl;
        outBuf[pos++] = 0x00; outBuf[pos++] = 0x04;
        if (ipv4Bytes) memcpy(outBuf + pos, ipv4Bytes, 4);
        else memset(outBuf + pos, 0, 4);
        pos += 4;
    } else if (qtype == 28 && ipv4Bytes == nullptr) {
        outBuf[7] = 1;
        outBuf[pos++] = 0xC0; outBuf[pos++] = 0x0C;
        outBuf[pos++] = 0x00; outBuf[pos++] = 0x1C;
        outBuf[pos++] = 0x00; outBuf[pos++] = 0x01;
        outBuf[pos++] = 0x00; outBuf[pos++] = 0x00; outBuf[pos++] = 0x00; outBuf[pos++] = ttl;
        outBuf[pos++] = 0x00; outBuf[pos++] = 0x10;
        memset(outBuf + pos, 0, 16);
        pos += 16;
    }
    return pos;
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

static bool responseHasBlockedIp(const uint8_t* pkt, size_t len) {
    if (len < 12) return false;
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
        uint16_t rdlen = (uint16_t)((pkt[pos + 8] << 8) | pkt[pos + 9]);
        pos += 10;
        if (pos + rdlen > len) return false;

        if (rtype == 1 && rdlen == 4) {
            uint32_t ipHost = ((uint32_t)pkt[pos] << 24)
                            | ((uint32_t)pkt[pos + 1] << 16)
                            | ((uint32_t)pkt[pos + 2] << 8)
                            | (uint32_t)pkt[pos + 3];
            if (gBlocklist.isIpBlocked(ipHost)) {
                return true;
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

    // Pinned exclusively to Core 1 (APP_CPU) so Wi-Fi/AsyncWeb/Updater on Core 0 never stall DNS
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

    Serial.printf("[DNS] Core %d: Listening UDP :53 (%u-slot async, zero-alloc)\n",
                  xPortGetCoreID(), (unsigned)MAX_INFLIGHT);

    uint16_t nextTxId = (uint16_t)(esp_random() & 0xFFFF);

    while (true) {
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

                    if (_captiveMode) {
                        uint8_t apIp[4] = {AP_IP_OCTETS[0], AP_IP_OCTETS[1], AP_IP_OCTETS[2], AP_IP_OCTETS[3]};
                        size_t rlen = buildLocalOrBlockedReply(sPktBuf, qEndOff, qtype, false, apIp, sReplyBuf, sizeof(sReplyBuf));
                        if (rlen > 0) {
                            lwip_sendto(listenSock, sReplyBuf, rlen, 0, (struct sockaddr*)&clientAddr, addrLen);
                        }
                        continue;
                    }

                    if (strcasecmp(domain, "esp-adblock.local") == 0 || strcasecmp(domain, "adblock.local") == 0) {
                        uint32_t localNet = _localIpNet;
                        uint8_t ipBytes[4];
                        memcpy(ipBytes, &localNet, 4);
                        size_t rlen = buildLocalOrBlockedReply(sPktBuf, qEndOff, qtype, false, ipBytes, sReplyBuf, sizeof(sReplyBuf));
                        if (rlen > 0) {
                            lwip_sendto(listenSock, sReplyBuf, rlen, 0, (struct sockaddr*)&clientAddr, addrLen);
                        }
                        continue;
                    }

                    bool cached = false;
                    if (gConfig.isAdblockEnabled()) {
                        uint32_t t0 = micros();
                        bool blocked = gBlocklist.isDomainBlocked(domain, cached);
                        uint16_t latMs = (uint16_t)((micros() - t0) / 1000u);
                        if (blocked) {
                            bool nx = (gConfig.getBlockMode() == BLOCK_MODE_NXDOMAIN);
                            size_t rlen = buildLocalOrBlockedReply(sPktBuf, qEndOff, qtype, nx, nullptr, sReplyBuf, sizeof(sReplyBuf));
                            if (rlen > 0) {
                                lwip_sendto(listenSock, sReplyBuf, rlen, 0, (struct sockaddr*)&clientAddr, addrLen);
                            }
                            gStats.recordQuery(domain, clientIp, qtype, 1, cached, latMs);
                            continue;
                        }
                    }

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

                        bool ipBlocked = false;
                        if (gConfig.isAdblockEnabled() && s.reqLen > 0 && responseHasBlockedIp(sPktBuf, (size_t)n)) {
                            ipBlocked = true;
                        }

                        if (ipBlocked) {
                            bool nx = (gConfig.getBlockMode() == BLOCK_MODE_NXDOMAIN);
                            size_t rlen = buildLocalOrBlockedReply(s.reqCopy, s.qEndOff, s.qtype, nx, nullptr, sReplyBuf, sizeof(sReplyBuf));
                            if (rlen > 0) {
                                lwip_sendto(listenSock, sReplyBuf, rlen, 0, (struct sockaddr*)&s.clientAddr, sizeof(s.clientAddr));
                            }
                            gStats.recordQuery(s.domain, clientIp, s.qtype, 2, false, latMs);
                        } else {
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
