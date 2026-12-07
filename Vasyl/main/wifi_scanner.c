#include "wifi_scanner.h"

#include <stdio.h>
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
static uint16_t s_ap_buf_cap = 0;
static uint32_t s_scan_seq = 0;
static SemaphoreHandle_t s_scan_mutex = NULL;

esp_err_t wifi_scanner_init(
	void
) {
	if (s_ap_buf != NULL)
		return ESP_OK;

	s_ap_buf_cap = CONFIG_SCANNER_MAX_AP_PER_SCAN;
	s_ap_buf = calloc(s_ap_buf_cap, sizeof(wifi_ap_record_t));
	if (s_ap_buf == NULL)
		return ESP_ERR_NO_MEM;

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
	if (err != ESP_OK)
		return err;

	err = esp_netif_init();
	if (err != ESP_OK)
		return err;

	err = esp_event_loop_create_default();
	if (err != ESP_OK && err != ESP_ERR_INVALID_STATE)
		return err;

	if (esp_netif_create_default_wifi_sta() == NULL)
		return ESP_ERR_NO_MEM;

	wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
	err = esp_wifi_init(&cfg);
	if (err != ESP_OK)
		return err;

	err = esp_wifi_set_storage(WIFI_STORAGE_RAM);
	if (err != ESP_OK)
		return err;

	err = esp_wifi_set_mode(WIFI_MODE_STA);
	if (err != ESP_OK)
		return err;

	return esp_wifi_start();
}

esp_err_t wifi_scanner_get_sta_mac(
	uint8_t out_mac[6]
) {
	if (out_mac == NULL)
		return ESP_ERR_INVALID_ARG;
	return esp_wifi_get_mac(WIFI_IF_STA, out_mac);
}

esp_err_t wifi_scanner_scan_all(
	const wifi_ap_record_t **out_records,
	uint16_t *out_count,
	uint32_t *out_scan_id,
	uint32_t *out_duration_ms
) {
	if (s_ap_buf == NULL || s_scan_mutex == NULL)
		return ESP_ERR_INVALID_STATE;
	if (out_records == NULL || out_count == NULL)
		return ESP_ERR_INVALID_ARG;

	xSemaphoreTake(s_scan_mutex, portMAX_DELAY);

	wifi_scan_config_t scan_cfg;
	memset(&scan_cfg, 0, sizeof(scan_cfg));
	scan_cfg.show_hidden = true;
	scan_cfg.scan_type = WIFI_SCAN_TYPE_ACTIVE;
	scan_cfg.scan_time.active.min = WIFI_ACTIVE_SCAN_MIN_DEFAULT_TIME;
	scan_cfg.scan_time.active.max = WIFI_ACTIVE_SCAN_MAX_DEFAULT_TIME;

	int64_t t_start_us = esp_timer_get_time();
	esp_err_t err = esp_wifi_scan_start(&scan_cfg, true);
	int64_t t_end_us = esp_timer_get_time();

	uint32_t duration_ms = (uint32_t)((t_end_us - t_start_us) / 1000);
	uint16_t count = 0;
	uint32_t scan_id = 0;

	if (err == ESP_OK) {
		count = s_ap_buf_cap;
		err = esp_wifi_scan_get_ap_records(&count, s_ap_buf);
		if (err == ESP_OK)
			scan_id = ++s_scan_seq;
		else {
			count = 0;
			ESP_LOGW(TAG, "esp_wifi_scan_get_ap_records failed: %s", esp_err_to_name(err));
		}
	} else
		ESP_LOGW(TAG, "esp_wifi_scan_start failed: %s", esp_err_to_name(err));

	*out_records = s_ap_buf;
	*out_count = count;
	if (out_scan_id != NULL)
		*out_scan_id = scan_id;
	if (out_duration_ms != NULL)
		*out_duration_ms = duration_ms;

	xSemaphoreGive(s_scan_mutex);
	return err;
}

esp_err_t wifi_scanner_discover_ap(
	const uint8_t target_bssid[6],
	uint8_t channel,
	wifi_ap_record_t *out_record,
	bool *out_responded,
	uint32_t *out_duration_ms
) {
	if (s_ap_buf == NULL || s_scan_mutex == NULL)
		return ESP_ERR_INVALID_STATE;
	if (target_bssid == NULL || out_record == NULL || out_responded == NULL)
		return ESP_ERR_INVALID_ARG;

	xSemaphoreTake(s_scan_mutex, portMAX_DELAY);

	uint8_t bssid_copy[6];
	memcpy(bssid_copy, target_bssid, sizeof(bssid_copy));

	wifi_scan_config_t scan_cfg;
	memset(&scan_cfg, 0, sizeof(scan_cfg));
	scan_cfg.bssid = bssid_copy;
	scan_cfg.channel = channel;
	scan_cfg.show_hidden = true;
	scan_cfg.scan_type = WIFI_SCAN_TYPE_ACTIVE;
	scan_cfg.scan_time.active.min = 60;
	scan_cfg.scan_time.active.max = 150;

	int64_t t_start_us = esp_timer_get_time();
	esp_err_t err = esp_wifi_scan_start(&scan_cfg, true);
	int64_t t_end_us = esp_timer_get_time();

	if (out_duration_ms != NULL)
		*out_duration_ms = (uint32_t)((t_end_us - t_start_us) / 1000);

	*out_responded = false;
	memset(out_record, 0, sizeof(*out_record));

	if (err == ESP_OK) {
		uint16_t count = 1;
		wifi_ap_record_t rec;
		memset(&rec, 0, sizeof(rec));
		err = esp_wifi_scan_get_ap_records(&count, &rec);
		if (err == ESP_OK && count > 0) {
			*out_record = rec;
			*out_responded = true;
		}
	} else
		ESP_LOGW(TAG, "Directed discovery failed: %s", esp_err_to_name(err));

	xSemaphoreGive(s_scan_mutex);
	return err;
}

const char *wifi_authmode_str(
	wifi_auth_mode_t auth
) {
	switch (auth) {
	case WIFI_AUTH_OPEN:                 return "OPEN";
	case WIFI_AUTH_WEP:                  return "WEP";
	case WIFI_AUTH_WPA_PSK:              return "WPA-PSK";
	case WIFI_AUTH_WPA2_PSK:             return "WPA2-PSK";
	case WIFI_AUTH_WPA_WPA2_PSK:         return "WPA/WPA2";
	case WIFI_AUTH_ENTERPRISE:           return "WPA2-ENT";
	case WIFI_AUTH_WPA3_PSK:             return "WPA3-PSK";
	case WIFI_AUTH_WPA2_WPA3_PSK:        return "WPA2/WPA3";
	case WIFI_AUTH_WAPI_PSK:             return "WAPI-PSK";
	case WIFI_AUTH_OWE:                  return "OWE";
	case WIFI_AUTH_WPA3_ENT_192:         return "WPA3-E192";
	case WIFI_AUTH_DPP:                  return "DPP";
	case WIFI_AUTH_WPA3_ENTERPRISE:      return "WPA3-ENT";
	case WIFI_AUTH_WPA2_WPA3_ENTERPRISE: return "WPA2/3-ENT";
	case WIFI_AUTH_WPA_ENTERPRISE:       return "WPA-ENT";
	default:                             return "UNKNOWN";
	}
}

const char *wifi_bandwidth_str(
	wifi_bandwidth_t bw,
	wifi_second_chan_t second
) {
	switch (bw) {
	case WIFI_BW20:      return "20";
	case WIFI_BW40:
		if (second == WIFI_SECOND_CHAN_ABOVE) return "40+";
		if (second == WIFI_SECOND_CHAN_BELOW) return "40-";
		return "40";
	case WIFI_BW80:      return "80";
	case WIFI_BW160:     return "160";
	case WIFI_BW80_BW80: return "80+80";
	default:             return "20";
	}
}

void wifi_mac_to_str(
	const uint8_t mac[6],
	char out[18]
) {
	snprintf(
		out, 18, "%02X:%02X:%02X:%02X:%02X:%02X",
		mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
	);
}

static int8_t hex_nibble(
	char c
) {
	if (c >= '0' && c <= '9') return (int8_t)(c - '0');
	if (c >= 'a' && c <= 'f') return (int8_t)(c - 'a' + 10);
	if (c >= 'A' && c <= 'F') return (int8_t)(c - 'A' + 10);
	return -1;
}

bool wifi_parse_mac(
	const char *str,
	uint8_t out_mac[6]
) {
	if (str == NULL || out_mac == NULL)
		return false;
	for (uint8_t i = 0; i < 6; ++i) {
		int8_t hi = hex_nibble(str[i * 3]);
		int8_t lo = hex_nibble(str[i * 3 + 1]);
		if (hi < 0 || lo < 0)
			return false;
		if (i < 5) {
			char sep = str[i * 3 + 2];
			if (sep != ':' && sep != '-')
				return false;
		}
		out_mac[i] = (uint8_t)((hi << 4) | lo);
	}
	char tail = str[17];
	return (tail == '\0' || tail == ' ' || tail == '\t');
}
