#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint32_t  scan_id;
    uint16_t  ap_found;        /* Total APs detected by Wi-Fi driver */
    uint16_t  ap_saved;        /* APs fetched and saved to RAM store */
    uint32_t  duration_ms;     /* Scan duration in milliseconds */
    uint32_t  timestamp_ms;    /* Uptime in ms when scan finished */
    esp_err_t err;             /* ESP_OK on success */
} wifi_scan_summary_t;

esp_err_t wifi_scanner_init(void);

esp_err_t wifi_scanner_scan_once(bool passive,
                                 uint8_t channel,
                                 wifi_scan_summary_t *out_summary);

#ifdef __cplusplus
}
#endif
