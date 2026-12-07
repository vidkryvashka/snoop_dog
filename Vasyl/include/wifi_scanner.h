#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "esp_err.h"
#include "esp_wifi_types.h"

#ifdef __cplusplus
extern "C" {
#endif

esp_err_t wifi_scanner_init(void);

esp_err_t wifi_scanner_get_sta_mac(uint8_t out_mac[6]);

esp_err_t wifi_scanner_scan_all(
	const wifi_ap_record_t **out_records,
	uint16_t *out_count,
	uint32_t *out_scan_id,
	uint32_t *out_duration_ms
);

esp_err_t wifi_scanner_discover_ap(
	const uint8_t target_bssid[6],
	uint8_t channel,
	wifi_ap_record_t *out_record,
	bool *out_responded,
	uint32_t *out_duration_ms
);

const char *wifi_authmode_str(wifi_auth_mode_t auth);

const char *wifi_bandwidth_str(
	wifi_bandwidth_t bw,
	wifi_second_chan_t second
);

void wifi_mac_to_str(
	const uint8_t mac[6],
	char out[18]
);

bool wifi_parse_mac(
	const char *str,
	uint8_t out_mac[6]
);

#ifdef __cplusplus
}
#endif
