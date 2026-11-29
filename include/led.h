#pragma once

#include "config.h"
#include <Arduino.h>
#include <stdint.h>

static constexpr uint8_t STATUS_LED_PIN = 2;

class StatusLed {
public:
    void begin() {
        pinMode(STATUS_LED_PIN, OUTPUT);
        digitalWrite(STATUS_LED_PIN, LOW);
    }

    // Lock-free call from Core 1 DNS hot path on every blocked ad
    inline void pulseBlock() {
        if (!gConfig.isLedEnabled()) return;
        _pulseEndMs = millis() + 65;
    }

    // Called every ~50ms from Core 0 net_task
    void tick(bool staConnected, bool apActive, bool updating) {
        if (!gConfig.isLedEnabled()) {
            if (_state) {
                digitalWrite(STATUS_LED_PIN, LOW);
                _state = false;
            }
            return;
        }

        uint32_t now = millis();
        bool want = false;
        if (updating) {
            want = ((now / 100u) & 1u) == 0; // Rapid blink during .bin pull
        } else if (apActive && !staConnected) {
            want = ((now / 700u) & 1u) == 0; // Slow blink in AP fallback mode
        } else if (staConnected) {
            want = ((int32_t)(_pulseEndMs - now) > 0); // Crisp flash on blocked ad
        } else {
            want = ((now / 250u) & 1u) == 0; // Connecting blink
        }

        if (want != _state) {
            digitalWrite(STATUS_LED_PIN, want ? HIGH : LOW);
            _state = want;
        }
    }

private:
    volatile uint32_t _pulseEndMs = 0;
    bool _state = false;
};

extern StatusLed gLed;
