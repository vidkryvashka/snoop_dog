#include <ctype.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "sdkconfig.h"
#include "esp_err.h"
#include "esp_log.h"

#include "usb_io.h"
#include "wifi_scanner.h"

static void print_json_str(
	const char *s
) {
	putchar('"');
	for (uint16_t i = 0; s[i] != '\0'; ++i) {
		uint8_t c = (uint8_t)s[i];
		switch (c) {
		case '"':  fputs("\\\"", stdout); break;
		case '\\': fputs("\\\\", stdout); break;
		case '\b': fputs("\\b", stdout);  break;
		case '\f': fputs("\\f", stdout);  break;
		case '\n': fputs("\\n", stdout);  break;
		case '\r': fputs("\\r", stdout);  break;
		case '\t': fputs("\\t", stdout);  break;
		default:
			if (c < 0x20 || c >= 0x7F)
				printf("\\u%04" PRIx8, c);
			else
				putchar((char)c);
			break;
		}
	}
	putchar('"');
}

static void extract_country_code(
	const wifi_country_t *country,
	char out[3]
) {
	if (country != NULL &&
		country->cc[0] >= 0x21 && country->cc[0] < 0x7F &&
		country->cc[1] >= 0x21 && country->cc[1] < 0x7F) {
		out[0] = country->cc[0];
		out[1] = country->cc[1];
		out[2] = '\0';
	} else {
		out[0] = '-';
		out[1] = '\0';
	}
}

static void emit_error(
	const char *msg
) {
	fputs("@{\"type\":\"error\",\"msg\":", stdout);
	print_json_str(msg);
	fputs("}\n", stdout);
	fflush(stdout);
}

static void handle_ping(
	void
) {
	uint8_t sta_mac[6] = {0};
	char sta_str[18] = "00:00:00:00:00:00";
	if (wifi_scanner_get_sta_mac(sta_mac) == ESP_OK)
		wifi_mac_to_str(sta_mac, sta_str);
	printf("@{\"type\":\"pong\",\"sta_mac\":\"%s\"}\n", sta_str);
	fflush(stdout);
}

static void handle_scan(
	void
) {
	const wifi_ap_record_t *records = NULL;
	uint16_t count = 0;
	uint32_t scan_id = 0;
	uint32_t duration_ms = 0;

	esp_err_t err = wifi_scanner_scan_all(&records, &count, &scan_id, &duration_ms);
	if (err != ESP_OK) {
		emit_error(esp_err_to_name(err));
		return;
	}

	printf(
		"@{\"type\":\"scan_begin\",\"scan_id\":%" PRIu32 ",\"count\":%" PRIu16 ",\"duration_ms\":%" PRIu32 "}\n",
		scan_id, count, duration_ms
	);

	for (uint16_t i = 0; i < count; ++i) {
		const wifi_ap_record_t *ap = &records[i];
		char bssid[18];
		char cc[3];
		char ssid[33];
		wifi_mac_to_str(ap->bssid, bssid);
		extract_country_code(&ap->country, cc);
		memcpy(ssid, ap->ssid, 32);
		ssid[32] = '\0';
		bool hidden = (ssid[0] == '\0');

		printf(
			"@{\"type\":\"ap\",\"idx\":%" PRIu16 ",\"bssid\":\"%s\",\"ch\":%" PRIu8 ",\"rssi\":%" PRId8 ",\"bw\":\"%s\",\"auth\":\"%s\",\"cc\":\"%s\",\"hidden\":%s,\"ssid\":",
			(uint16_t)(i + 1),
			bssid,
			ap->primary,
			ap->rssi,
			wifi_bandwidth_str(ap->bandwidth, ap->second),
			wifi_authmode_str(ap->authmode),
			cc,
			hidden ? "true" : "false"
		);
		print_json_str(ssid);
		fputs("}\n", stdout);
	}

	printf("@{\"type\":\"scan_end\",\"scan_id\":%" PRIu32 "}\n", scan_id);
	fflush(stdout);
}

static void handle_discover(
	const char *args
) {
	while (*args == ' ' || *args == '\t')
		args++;

	uint8_t target_bssid[6];
	if (!wifi_parse_mac(args, target_bssid)) {
		emit_error("Usage: DISCOVER <AA:BB:CC:DD:EE:FF> [channel]");
		return;
	}

	const char *p = args + 17;
	while (*p == ' ' || *p == '\t')
		p++;

	uint8_t req_ch = 0;
	if (*p != '\0') {
		uint8_t parsed = 0;
		const char *endptr = p;
		while (*endptr >= '0' && *endptr <= '9') {
			parsed = (uint8_t)(parsed * 10U + (uint8_t)(*endptr - '0'));
			if (parsed > 14U)
				break;
			endptr++;
		}
		if (endptr == p || parsed > 14U || (*endptr != '\0' && *endptr != ' ' && *endptr != '\t')) {
			emit_error("Invalid channel (expected 0..14)");
			return;
		}
		req_ch = parsed;
	}

	wifi_ap_record_t rec;
	bool responded = false;
	uint32_t duration_ms = 0;
	esp_err_t err = wifi_scanner_discover_ap(target_bssid, req_ch, &rec, &responded, &duration_ms);
	if (err != ESP_OK) {
		emit_error(esp_err_to_name(err));
		return;
	}

	char target_str[18];
	wifi_mac_to_str(target_bssid, target_str);

	uint8_t sta_mac[6] = {0};
	char sta_str[18] = "00:00:00:00:00:00";
	if (wifi_scanner_get_sta_mac(sta_mac) == ESP_OK)
		wifi_mac_to_str(sta_mac, sta_str);

	if (responded) {
		char cc[3];
		char ssid[33];
		extract_country_code(&rec.country, cc);
		memcpy(ssid, rec.ssid, 32);
		ssid[32] = '\0';
		bool hidden = (ssid[0] == '\0');

		printf(
			"@{\"type\":\"discover\",\"target_bssid\":\"%s\",\"sta_mac\":\"%s\",\"req_ch\":%" PRIu8 ",\"responded\":true,\"ch\":%" PRIu8 ",\"rssi\":%" PRId8 ",\"bw\":\"%s\",\"auth\":\"%s\",\"cc\":\"%s\",\"hidden\":%s,\"duration_ms\":%" PRIu32 ",\"ssid\":",
			target_str,
			sta_str,
			req_ch,
			rec.primary,
			rec.rssi,
			wifi_bandwidth_str(rec.bandwidth, rec.second),
			wifi_authmode_str(rec.authmode),
			cc,
			hidden ? "true" : "false",
			duration_ms
		);
		print_json_str(ssid);
		fputs("}\n", stdout);
	} else
		printf(
			"@{\"type\":\"discover\",\"target_bssid\":\"%s\",\"sta_mac\":\"%s\",\"req_ch\":%" PRIu8 ",\"responded\":false,\"duration_ms\":%" PRIu32 "}\n",
			target_str,
			sta_str,
			req_ch,
			duration_ms
		);
	fflush(stdout);
}

static void dispatch_command(
	char *line
) {
	while (*line == ' ' || *line == '\t')
		line++;
	uint16_t len = (uint16_t)strlen(line);
	while (len > 0 && (line[len - 1] == ' ' || line[len - 1] == '\t'))
		line[--len] = '\0';
	if (len == 0)
		return;

	if (strcasecmp(line, "SCAN") == 0)
		handle_scan();
	else if (strcasecmp(line, "PING") == 0)
		handle_ping();
	else if (strncasecmp(line, "DISCOVER", 8) == 0 &&
			(line[8] == ' ' || line[8] == '\t' || line[8] == '\0'))
		handle_discover(line + 8);
	else
		emit_error("Unknown command (expected SCAN, DISCOVER <BSSID> [CH], or PING)");
}

void app_main(
	void
) {
	esp_log_level_set("*", ESP_LOG_WARN);

	usb_io_init();
	ESP_ERROR_CHECK(wifi_scanner_init());

	uint8_t sta_mac[6] = {0};
	char sta_str[18] = "00:00:00:00:00:00";
	if (wifi_scanner_get_sta_mac(sta_mac) == ESP_OK)
		wifi_mac_to_str(sta_mac, sta_str);
	printf("@{\"type\":\"ready\",\"sta_mac\":\"%s\"}\n", sta_str);
	fflush(stdout);

#if CONFIG_SCANNER_SCAN_ON_BOOT
	handle_scan();
#endif

	char cmd_buf[128];
	while (usb_io_read_line(cmd_buf, (uint16_t)sizeof(cmd_buf)))
		dispatch_command(cmd_buf);
}
