#pragma once

#include <Arduino.h>
#include <stdint.h>

class AdblockDnsServer {
public:
    bool begin();
    void setCaptiveMode(bool enabled);
    void setLocalIp(uint32_t ipNetworkOrder);
    void updateUpstreams(const char* primary, const char* secondary);

private:
    static void taskEntry(void* arg);
    void runLoop();

    volatile bool _captiveMode = false;
    volatile uint32_t _localIpNet = 0;
    volatile uint32_t _primaryDnsNet = 0;
    volatile uint32_t _secondaryDnsNet = 0;
};

extern AdblockDnsServer gDnsServer;
