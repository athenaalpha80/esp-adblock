#pragma once

#include "config.h"
#include <Arduino.h>
#include <stdint.h>

enum UpdateState : uint8_t {
    UPD_IDLE = 0,
    UPD_RUNNING = 1,
    UPD_OK = 2,
    UPD_ERROR = 3
};

struct UpdateStatus {
    UpdateState state = UPD_IDLE;
    uint8_t percent = 0;
    uint32_t bytesDone = 0;
    uint32_t bytesTotal = 0;
    char message[64] = "Idle";
};

class BlocklistUpdater {
public:
    void begin();
    void checkSchedule(); // Called from net_task on Core 0
    bool triggerNow(const char* overrideUrl = nullptr);
    UpdateStatus getStatus() const;

private:
    static void taskEntry(void* arg);
    void runUpdateTask();
    void setStatus(UpdateState st, uint8_t pct, uint32_t done, uint32_t total, const char* msg);

    volatile bool _running = false;
    char _targetUrl[MAX_URL_LEN] = {0};
    UpdateStatus _status;
    uint32_t _lastScheduleCheckMs = 0;
};

extern BlocklistUpdater gUpdater;
