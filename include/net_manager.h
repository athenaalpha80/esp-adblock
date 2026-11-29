#pragma once

#include <Arduino.h>
#include <stddef.h>
#include <stdint.h>

class NetManager {
public:
    void begin();
    void startTask(); // Pinned to Core 0

    bool isStaConnected() const;
    bool isApActive() const { return _apActive; }
    void getIpString(char* out, size_t outSize) const;
    void getSsidString(char* out, size_t outSize) const;
    int32_t getRssi() const;

    // Thread-safe deferred requests from AsyncWebServer callbacks
    void requestWifiApply();
    void requestNtpSync();
    void requestReboot();

    bool isTimeSynced() const;
    uint32_t getEpoch() const;
    void getTimeString(char* out, size_t outSize) const;
    void getDateTimeString(uint32_t epoch, char* out, size_t outSize) const;

private:
    static void taskEntry(void* arg);
    void runLoop();

    void startAp();
    void stopAp();
    void startStaConnect();
    void applyInternalDns();
    void syncNtpInternal();

    volatile bool _apActive = false;
    volatile bool _staConnecting = false;
    volatile bool _wasConnected = false;
    volatile bool _mdnsStarted = false;

    volatile bool _pendingWifiApply = false;
    volatile bool _pendingNtpSync = false;
    volatile bool _pendingReboot = false;
    uint32_t _rebootAtMs = 0;

    uint32_t _connectStartMs = 0;
    uint32_t _lastRetryMs = 0;
    uint32_t _lastNtpSyncMs = 0;
};

extern NetManager gNet;
