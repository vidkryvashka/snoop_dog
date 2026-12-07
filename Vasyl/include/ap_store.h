#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "esp_err.h"
#include "esp_wifi_types.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Bitmask flags stored in ap_log_entry_t.flags */
#define AP_FLAG_11B            (1U << 0)
#define AP_FLAG_11G            (1U << 1)
#define AP_FLAG_11N            (1U << 2)
#define AP_FLAG_LR             (1U << 3)
#define AP_FLAG_11AX           (1U << 4)
#define AP_FLAG_WPS            (1U << 5)
#define AP_FLAG_FTM_RESPONDER  (1U << 6)
#define AP_FLAG_FTM_INITIATOR  (1U << 7)
#define AP_FLAG_DPP            (1U << 8)
#define AP_FLAG_HIDDEN         (1U << 9)

typedef struct {
    uint32_t seq_id;           /* Monotonic entry sequence ID (1..N) */
    uint32_t scan_id;          /* Scan cycle ID (1..M) */
    uint32_t timestamp_ms;     /* Uptime in milliseconds when scan completed */
    uint8_t  bssid[6];         /* AP MAC address */
    char     ssid[33];         /* Null-terminated SSID (empty if hidden) */
    int8_t   rssi;             /* Signal strength in dBm */
    uint8_t  channel;          /* Primary Wi-Fi channel */
    uint8_t  second_chan;      /* wifi_second_chan_t */
    uint8_t  bandwidth;        /* wifi_bandwidth_t */
    uint8_t  authmode;         /* wifi_auth_mode_t */
    uint8_t  pairwise_cipher;  /* wifi_cipher_type_t */
    uint8_t  group_cipher;     /* wifi_cipher_type_t */
    uint16_t flags;            /* AP_FLAG_* bitmask */
    char     country[3];       /* 2-char ISO country code if present, else "" */
} ap_log_entry_t;

typedef struct {
    size_t   count;            /* Current entries stored in ring buffer */
    size_t   capacity;         /* Ring buffer capacity */
    uint32_t total_logged;     /* Total entries ever appended since init/clear */
    uint32_t overwritten;      /* Entries evicted due to ring buffer wrap */
    size_t   unique_bssids;    /* Unique BSSIDs currently present in buffer */
    uint32_t latest_scan_id;   /* Most recent scan_id stored (0 if empty) */
    int8_t   min_rssi;         /* Weakest RSSI in buffer (0 if empty) */
    int8_t   max_rssi;         /* Strongest RSSI in buffer (0 if empty) */
} ap_store_stats_t;

typedef struct {
    uint32_t    scan_id;        /* If > 0, match only this scan_id */
    bool        latest_only;    /* If true, match only latest scan_id in store */
    size_t      last_n;         /* If > 0, emit only the last N matching entries */
    const char *ssid_substr;    /* Optional case-insensitive SSID substring */
} ap_store_filter_t;

typedef void (*ap_store_visit_fn_t)(const ap_log_entry_t *entry, void *ctx);

esp_err_t ap_store_init(size_t capacity);
esp_err_t ap_store_append(uint32_t scan_id, uint32_t timestamp_ms, const wifi_ap_record_t *rec);
void      ap_store_clear(void);
void      ap_store_get_stats(ap_store_stats_t *out_stats);
size_t    ap_store_iterate(const ap_store_filter_t *filter, ap_store_visit_fn_t cb, void *ctx);

/* Human-readable formatters */
const char *ap_authmode_to_str(wifi_auth_mode_t authmode);
const char *ap_cipher_to_str(wifi_cipher_type_t cipher);
const char *ap_bandwidth_to_str(wifi_bandwidth_t bw, wifi_second_chan_t second);
void        ap_bssid_to_str(const uint8_t bssid[6], char *buf, size_t len);
void        ap_flags_to_str(uint16_t flags, char *buf, size_t len);

#ifdef __cplusplus
}
#endif
