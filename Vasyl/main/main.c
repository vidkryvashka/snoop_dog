#include <inttypes.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include "sdkconfig.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_err.h"
#include "esp_log.h"
#include "esp_system.h"

#include "ap_store.h"
#include "wifi_scanner.h"


#if CONFIG_SCANNER_OUTPUT_CSV
static void print_csv_escaped(const char *s)
{
    putchar('"');
    for (size_t i = 0; s[i] != '\0'; ++i) {
        unsigned char c = (unsigned char)s[i];
        if (c == '"') {
            fputs("\"\"", stdout);
        } else if (c >= 0x20 && c < 0x7F) {
            putchar((char)c);
        } else {
            printf("\\x%02X", c);
        }
    }
    putchar('"');
}
#elif CONFIG_SCANNER_OUTPUT_JSON
static void print_json_escaped(const char *s)
{
    putchar('"');
    for (size_t i = 0; s[i] != '\0'; ++i) {
        unsigned char c = (unsigned char)s[i];
        switch (c) {
        case '"':  fputs("\\\"", stdout); break;
        case '\\': fputs("\\\\", stdout); break;
        case '\b': fputs("\\b", stdout);  break;
        case '\f': fputs("\\f", stdout);  break;
        case '\n': fputs("\\n", stdout);  break;
        case '\r': fputs("\\r", stdout);  break;
        case '\t': fputs("\\t", stdout);  break;
        default:
            if (c < 0x20 || c >= 0x7F) {
                printf("\\u%04x", c);
            } else {
                putchar((char)c);
            }
            break;
        }
    }
    putchar('"');
}
#else
static void sanitize_ssid_table(const char *ssid, char *out, size_t out_len)
{
    if (ssid[0] == '\0') {
        snprintf(out, out_len, "<hidden>");
        return;
    }
    size_t j = 0;
    for (size_t i = 0; ssid[i] != '\0' && j + 1 < out_len; ++i) {
        unsigned char c = (unsigned char)ssid[i];
        out[j++] = (c >= 0x20 && c < 0x7F) ? (char)c : '?';
    }
    out[j] = '\0';
}
#endif


static void print_ap_entry(const ap_log_entry_t *e, void *arg)
{
    bool *header_printed = (bool *)arg;
    char bssid[18];
    char flags[48];
    ap_bssid_to_str(e->bssid, bssid, sizeof(bssid));
    ap_flags_to_str(e->flags, flags, sizeof(flags));

    const char *auth = ap_authmode_to_str((wifi_auth_mode_t)e->authmode);
    const char *pcip = ap_cipher_to_str((wifi_cipher_type_t)e->pairwise_cipher);
    const char *gcip = ap_cipher_to_str((wifi_cipher_type_t)e->group_cipher);
    const char *bw   = ap_bandwidth_to_str((wifi_bandwidth_t)e->bandwidth,
                                           (wifi_second_chan_t)e->second_chan);
    const char *cc   = (e->country[0] != '\0') ? e->country : "-";

#if CONFIG_SCANNER_OUTPUT_CSV
    if (!*header_printed) {
        printf("seq_id,scan_id,timestamp_ms,bssid,rssi_dbm,channel,bandwidth,auth,pairwise_cipher,group_cipher,country,flags,ssid\n");
        *header_printed = true;
    }
    printf("%" PRIu32 ",%" PRIu32 ",%" PRIu32 ",%s,%d,%u,%s,%s,%s,%s,%s,\"%s\",",
           e->seq_id, e->scan_id, e->timestamp_ms, bssid, (int)e->rssi,
           (unsigned)e->channel, bw, auth, pcip, gcip, e->country, flags);
    print_csv_escaped(e->ssid);
    putchar('\n');
#elif CONFIG_SCANNER_OUTPUT_JSON
    (void)header_printed;
    printf("{\"seq\":%" PRIu32 ",\"scan\":%" PRIu32 ",\"ts_ms\":%" PRIu32
           ",\"bssid\":\"%s\",\"rssi\":%d,\"ch\":%u,\"bw\":\"%s\""
           ",\"auth\":\"%s\",\"pairwise\":\"%s\",\"group\":\"%s\""
           ",\"cc\":\"%s\",\"flags\":\"%s\",\"hidden\":%s,\"ssid\":",
           e->seq_id,
           e->scan_id,
           e->timestamp_ms,
           bssid,
           (int)e->rssi,
           (unsigned)e->channel,
           bw,
           auth,
           pcip,
           gcip,
           e->country,
           flags,
           (e->flags & AP_FLAG_HIDDEN) ? "true" : "false");
    print_json_escaped(e->ssid);
    fputs("}\n", stdout);
#else
    if (!*header_printed) {
        printf("%-5s %-5s %-10s %-17s %5s %3s %-3s %-10s %-9s %-9s %-2s %-18s %s\n",
               "SEQ", "SCAN", "TIME(s)", "BSSID", "RSSI", "CH", "BW", "AUTH", "PAIRWISE", "GROUP", "CC", "FLAGS", "SSID");
        printf("----- ----- ---------- ----------------- ----- --- --- ---------- --------- --------- -- ------------------ --------------------------------\n");
        *header_printed = true;
    }
    char safe_ssid[36];
    sanitize_ssid_table(e->ssid, safe_ssid, sizeof(safe_ssid));
    printf("%-5" PRIu32 " %-5" PRIu32 " %7" PRIu32 ".%02" PRIu32 " %-17s %5d %3u %-3s %-10s %-9s %-9s %-2s %-18s %s\n",
           e->seq_id,
           e->scan_id,
           e->timestamp_ms / 1000U,
           (e->timestamp_ms % 1000U) / 10U,
           bssid,
           (int)e->rssi,
           (unsigned)e->channel,
           bw,
           auth,
           pcip,
           gcip,
           cc,
           flags,
           safe_ssid);
#endif
}


static void scan_loop() {
	const bool passive =
#ifdef CONFIG_SCANNER_PASSIVE_MODE
		true;
#else
		false;
#endif

#if CONFIG_SCANNER_OUTPUT_TABLE
    printf("\nESP32-C3 Wi-Fi Scanner started (mode: %s, interval: %d s, RAM buffer: %d records)\n",
           passive ? "passive" : "active",
           CONFIG_SCANNER_INTERVAL_SEC,
           CONFIG_SCANNER_RING_BUFFER_CAPACITY);
#else
    bool stream_header_printed = false;
#endif

	for (;;) {
        wifi_scan_summary_t summary = {0};
        esp_err_t err = wifi_scanner_scan_once(passive, 0, &summary);
        if (err != ESP_OK) {
            printf("Wi-Fi scan error: %s\n", esp_err_to_name(err));
        } else {
            ap_store_stats_t stats;
            ap_store_get_stats(&stats);

#if CONFIG_SCANNER_OUTPUT_TABLE
            printf("\n=== Scan #%" PRIu32 " | found: %u (saved: %u) | duration: %" PRIu32 " ms | RAM: %u/%u (unique BSSIDs: %u, RSSI: %d..%d dBm) | heap: %" PRIu32 " B ===\n",
                   summary.scan_id,
                   (unsigned)summary.ap_found,
                   (unsigned)summary.ap_saved,
                   summary.duration_ms,
                   (unsigned)stats.count,
                   (unsigned)stats.capacity,
                   (unsigned)stats.unique_bssids,
                   (int)stats.min_rssi,
                   (int)stats.max_rssi,
                   esp_get_free_heap_size());
            bool table_header_printed = false;
            ap_store_filter_t filter = { .scan_id = summary.scan_id };
            ap_store_iterate(&filter, print_ap_entry, &table_header_printed);
            if (summary.ap_saved == 0) {
                printf("(No access points found)\n");
            }
#else
            ap_store_filter_t filter = { .scan_id = summary.scan_id };
            ap_store_iterate(&filter, print_ap_entry, &stream_header_printed);
#endif
            fflush(stdout);
        }

        vTaskDelay(pdMS_TO_TICKS(CONFIG_SCANNER_INTERVAL_SEC * 1000U));
    }
}


void app_main(void) {
    esp_log_level_set("*", ESP_LOG_WARN);

    ESP_ERROR_CHECK(ap_store_init(CONFIG_SCANNER_RING_BUFFER_CAPACITY));
    ESP_ERROR_CHECK(wifi_scanner_init());

	scan_loop();
}
