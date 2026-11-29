#include <Arduino.h>
#include <LittleFS.h>
#include <freertos/FreeRTOS.h>
#include <freertos/task.h>

#include "blocklist.h"
#include "config.h"
#include "dns_server.h"
#include "led.h"
#include "net_manager.h"
#include "stats.h"
#include "updater.h"
#include "web_server.h"

void setup() {
    Serial.begin(115200);
    delay(250);
    Serial.println("\n==========================================");
    Serial.println("  ESP-ADBLOCK  (Dual-Core FreeRTOS DNS)");
    Serial.println("==========================================");

    gLed.begin();

    if (!LittleFS.begin(true)) {
        Serial.println("[FS] LittleFS mount failed!");
    } else {
        Serial.printf("[FS] LittleFS mounted (%u/%u bytes used)\n",
                      (unsigned)LittleFS.usedBytes(), (unsigned)LittleFS.totalBytes());
    }

    gConfig.begin();
    gStats.begin();
    gBlocklist.begin();
    gNet.begin();
    gUpdater.begin();

    // Core 1: Dedicated real-time UDP :53 DNS engine
    gDnsServer.begin();
    // Core 0: AsyncWebServer (AsyncTCP pinned to Core 0) + Net/NTP/Scheduler task
    gWebServer.begin();
    gNet.startTask();

    Serial.printf("[SYS] Ready! Free heap: %u bytes | Min free: %u bytes\n",
                  (unsigned)ESP.getFreeHeap(), (unsigned)ESP.getMinFreeHeap());
}

void loop() {
    // Pure FreeRTOS architecture: free the Arduino loopTask stack completely
    vTaskDelete(nullptr);
}
