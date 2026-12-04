#include "wifi_scanner.h"
#include "ap_store.h"

#include <stdlib.h>
#include <string.h>
#include "sdkconfig.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_timer.h"
#include "esp_wifi.h"
#include "nvs_flash.h"

static const char *TAG = "wifi_scanner";

static wifi_ap_record_t *s_ap_buf = NULL;
static uint16_t          s_ap_buf_cap = 0;
static uint32_t          s_scan_seq = 0;
static SemaphoreHandle_t s_scan_mutex = NULL;

esp_err_t wifi_scanner_init(void)
{
    if (s_ap_buf != NULL) {
        return ESP_OK;
    }

    s_ap_buf_cap = CONFIG_SCANNER_MAX_AP_PER_SCAN;
    s_ap_buf = calloc(s_ap_buf_cap, sizeof(wifi_ap_record_t));
    if (s_ap_buf == NULL) {
        return ESP_ERR_NO_MEM;
    }

    s_scan_mutex = xSemaphoreCreateMutex();
    if (s_scan_mutex == NULL) {
        free(s_ap_buf);
        s_ap_buf = NULL;
        return ESP_ERR_NO_MEM;
    }

    esp_err_t err = nvs_flash_init();
    if (err == ESP_ERR_NVS_NO_FREE_PAGES || err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        err = nvs_flash_init();
    }
    if (err != ESP_OK) {
        return err;
    }

    err = esp_netif_init();
    if (err != ESP_OK) {
        return err;
    }

    err = esp_event_loop_create_default();
    if (err != ESP_OK && err != ESP_ERR_INVALID_STATE) {
        return err;
    }

    if (esp_netif_create_default_wifi_sta() == NULL) {
        return ESP_ERR_NO_MEM;
    }

    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    err = esp_wifi_init(&cfg);
    if (err != ESP_OK) {
        return err;
    }

    err = esp_wifi_set_storage(WIFI_STORAGE_RAM);
    if (err != ESP_OK) {
        return err;
    }

    err = esp_wifi_set_mode(WIFI_MODE_STA);
    if (err != ESP_OK) {
        return err;
    }

    return esp_wifi_start();
}

esp_err_t wifi_scanner_scan_once(bool passive,
                                 uint8_t channel,
                                 wifi_scan_summary_t *out_summary)
{
    if (s_ap_buf == NULL || s_scan_mutex == NULL) {
        return ESP_ERR_INVALID_STATE;
    }

    wifi_scan_summary_t summary = {0};

    xSemaphoreTake(s_scan_mutex, portMAX_DELAY);

    wifi_scan_config_t scan_cfg;
    memset(&scan_cfg, 0, sizeof(scan_cfg));
    scan_cfg.show_hidden = true;
    scan_cfg.channel = channel;
    scan_cfg.scan_type = passive ? WIFI_SCAN_TYPE_PASSIVE : WIFI_SCAN_TYPE_ACTIVE;
    if (passive) {
        scan_cfg.scan_time.passive = WIFI_PASSIVE_SCAN_DEFAULT_TIME;
    } else {
        scan_cfg.scan_time.active.min = WIFI_ACTIVE_SCAN_MIN_DEFAULT_TIME;
        scan_cfg.scan_time.active.max = WIFI_ACTIVE_SCAN_MAX_DEFAULT_TIME;
    }

    int64_t t_start_us = esp_timer_get_time();
    esp_err_t err = esp_wifi_scan_start(&scan_cfg, true);
    int64_t t_end_us = esp_timer_get_time();

    summary.err = err;
    summary.duration_ms = (uint32_t)((t_end_us - t_start_us) / 1000);
    summary.timestamp_ms = (uint32_t)(t_end_us / 1000);

    if (err == ESP_OK) {
        uint16_t ap_found = 0;
        esp_err_t num_err = esp_wifi_scan_get_ap_num(&ap_found);
        uint16_t ap_saved = s_ap_buf_cap;
        esp_err_t rec_err = esp_wifi_scan_get_ap_records(&ap_saved, s_ap_buf);

        if (num_err == ESP_OK && rec_err == ESP_OK) {
            uint32_t scan_id = ++s_scan_seq;
            for (uint16_t i = 0; i < ap_saved; ++i) {
                ap_store_append(scan_id, summary.timestamp_ms, &s_ap_buf[i]);
            }
            summary.scan_id = scan_id;
            summary.ap_found = ap_found;
            summary.ap_saved = ap_saved;
        } else {
            summary.err = (num_err != ESP_OK) ? num_err : rec_err;
            ESP_LOGW(TAG, "Failed to retrieve scan records: %s", esp_err_to_name(summary.err));
        }
    } else {
        ESP_LOGW(TAG, "Wi-Fi scan failed: %s", esp_err_to_name(err));
    }

    xSemaphoreGive(s_scan_mutex);

    if (out_summary != NULL) {
        *out_summary = summary;
    }
    return summary.err;
}
