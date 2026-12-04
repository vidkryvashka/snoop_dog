#include "ap_store.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"

#define ITER_BATCH_SIZE 16

typedef struct {
    ap_log_entry_t   *entries;
    size_t            capacity;
    size_t            head;          /* Index of oldest entry */
    size_t            count;         /* Number of valid entries */
    uint32_t          next_seq_id;
    uint32_t          total_logged;
    uint32_t          overwritten;
    SemaphoreHandle_t lock;
} ap_store_ctx_t;

static ap_store_ctx_t s_store = {0};

static bool str_contains_icase(const char *haystack, const char *needle)
{
    if (!needle || needle[0] == '\0') {
        return true;
    }
    if (!haystack) {
        return false;
    }

    size_t needle_len = strlen(needle);
    for (const char *p = haystack; *p != '\0'; ++p) {
        size_t i = 0;
        while (i < needle_len && p[i] != '\0' &&
               tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i])) {
            ++i;
        }
        if (i == needle_len) {
            return true;
        }
    }
    return false;
}

static bool entry_matches(const ap_log_entry_t *e, uint32_t target_scan_id, const char *ssid_substr)
{
    if (target_scan_id > 0 && e->scan_id != target_scan_id) {
        return false;
    }
    if (ssid_substr && ssid_substr[0] != '\0') {
        if (!str_contains_icase(e->ssid, ssid_substr)) {
            return false;
        }
    }
    return true;
}

esp_err_t ap_store_init(size_t capacity)
{
    if (capacity == 0) {
        return ESP_ERR_INVALID_ARG;
    }
    if (s_store.entries != NULL) {
        return ESP_OK;
    }

    s_store.entries = calloc(capacity, sizeof(ap_log_entry_t));
    if (s_store.entries == NULL) {
        return ESP_ERR_NO_MEM;
    }

    s_store.lock = xSemaphoreCreateMutex();
    if (s_store.lock == NULL) {
        free(s_store.entries);
        s_store.entries = NULL;
        return ESP_ERR_NO_MEM;
    }

    s_store.capacity = capacity;
    s_store.head = 0;
    s_store.count = 0;
    s_store.next_seq_id = 1;
    s_store.total_logged = 0;
    s_store.overwritten = 0;

    return ESP_OK;
}

esp_err_t ap_store_append(uint32_t scan_id, uint32_t timestamp_ms, const wifi_ap_record_t *rec)
{
    if (rec == NULL || s_store.entries == NULL || s_store.lock == NULL) {
        return ESP_ERR_INVALID_STATE;
    }

    ap_log_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.scan_id = scan_id;
    entry.timestamp_ms = timestamp_ms;
    memcpy(entry.bssid, rec->bssid, sizeof(entry.bssid));

    /* Copy SSID safely and guarantee NUL termination */
    memcpy(entry.ssid, rec->ssid, 32);
    entry.ssid[32] = '\0';

    entry.rssi = rec->rssi;
    entry.channel = rec->primary;
    entry.second_chan = (uint8_t)rec->second;
    entry.bandwidth = (uint8_t)rec->bandwidth;
    entry.authmode = (uint8_t)rec->authmode;
    entry.pairwise_cipher = (uint8_t)rec->pairwise_cipher;
    entry.group_cipher = (uint8_t)rec->group_cipher;

    uint16_t flags = 0;
    if (rec->phy_11b)       flags |= AP_FLAG_11B;
    if (rec->phy_11g)       flags |= AP_FLAG_11G;
    if (rec->phy_11n)       flags |= AP_FLAG_11N;
    if (rec->phy_lr)        flags |= AP_FLAG_LR;
    if (rec->phy_11ax)      flags |= AP_FLAG_11AX;
    if (rec->wps)           flags |= AP_FLAG_WPS;
    if (rec->ftm_responder) flags |= AP_FLAG_FTM_RESPONDER;
    if (rec->ftm_initiator) flags |= AP_FLAG_FTM_INITIATOR;
    if (rec->akm_dpp)       flags |= AP_FLAG_DPP;
    if (entry.ssid[0] == '\0') flags |= AP_FLAG_HIDDEN;
    entry.flags = flags;

    if (isalpha((unsigned char)rec->country.cc[0]) && isalpha((unsigned char)rec->country.cc[1])) {
        entry.country[0] = rec->country.cc[0];
        entry.country[1] = rec->country.cc[1];
        entry.country[2] = '\0';
    } else {
        entry.country[0] = '\0';
    }

    xSemaphoreTake(s_store.lock, portMAX_DELAY);

    entry.seq_id = s_store.next_seq_id++;
    size_t write_idx;
    if (s_store.count < s_store.capacity) {
        write_idx = (s_store.head + s_store.count) % s_store.capacity;
        s_store.count++;
    } else {
        write_idx = s_store.head;
        s_store.head = (s_store.head + 1) % s_store.capacity;
        s_store.overwritten++;
    }
    s_store.entries[write_idx] = entry;
    s_store.total_logged++;

    xSemaphoreGive(s_store.lock);
    return ESP_OK;
}

void ap_store_clear(void)
{
    if (s_store.lock == NULL) {
        return;
    }

    xSemaphoreTake(s_store.lock, portMAX_DELAY);
    s_store.head = 0;
    s_store.count = 0;
    s_store.total_logged = 0;
    s_store.overwritten = 0;
    s_store.next_seq_id = 1;
    xSemaphoreGive(s_store.lock);
}

void ap_store_get_stats(ap_store_stats_t *out_stats)
{
    if (out_stats == NULL) {
        return;
    }
    memset(out_stats, 0, sizeof(*out_stats));

    if (s_store.lock == NULL) {
        return;
    }

    xSemaphoreTake(s_store.lock, portMAX_DELAY);

    out_stats->count = s_store.count;
    out_stats->capacity = s_store.capacity;
    out_stats->total_logged = s_store.total_logged;
    out_stats->overwritten = s_store.overwritten;

    if (s_store.count > 0) {
        size_t last_idx = (s_store.head + s_store.count - 1) % s_store.capacity;
        out_stats->latest_scan_id = s_store.entries[last_idx].scan_id;

        int8_t min_rssi = 127;
        int8_t max_rssi = -128;
        size_t unique = 0;

        for (size_t i = 0; i < s_store.count; ++i) {
            const ap_log_entry_t *ei = &s_store.entries[(s_store.head + i) % s_store.capacity];
            if (ei->rssi < min_rssi) min_rssi = ei->rssi;
            if (ei->rssi > max_rssi) max_rssi = ei->rssi;

            bool seen_before = false;
            for (size_t j = 0; j < i; ++j) {
                const ap_log_entry_t *ej = &s_store.entries[(s_store.head + j) % s_store.capacity];
                if (memcmp(ei->bssid, ej->bssid, 6) == 0) {
                    seen_before = true;
                    break;
                }
            }
            if (!seen_before) {
                unique++;
            }
        }

        out_stats->min_rssi = min_rssi;
        out_stats->max_rssi = max_rssi;
        out_stats->unique_bssids = unique;
    }

    xSemaphoreGive(s_store.lock);
}

size_t ap_store_iterate(const ap_store_filter_t *filter, ap_store_visit_fn_t cb, void *ctx)
{
    if (cb == NULL || s_store.lock == NULL) {
        return 0;
    }

    uint32_t target_scan_id = filter ? filter->scan_id : 0;
    const char *ssid_substr = filter ? filter->ssid_substr : NULL;
    size_t last_n = filter ? filter->last_n : 0;
    uint32_t start_seq_id = 0;
    uint32_t end_seq_id = 0;

    xSemaphoreTake(s_store.lock, portMAX_DELAY);

    if (s_store.count == 0) {
        xSemaphoreGive(s_store.lock);
        return 0;
    }

    if (filter && filter->latest_only && target_scan_id == 0) {
        size_t last_idx = (s_store.head + s_store.count - 1) % s_store.capacity;
        target_scan_id = s_store.entries[last_idx].scan_id;
    }

    size_t last_idx = (s_store.head + s_store.count - 1) % s_store.capacity;
    end_seq_id = s_store.entries[last_idx].seq_id;

    if (last_n > 0) {
        size_t matched = 0;
        for (size_t rev = 0; rev < s_store.count; ++rev) {
            size_t i = s_store.count - 1 - rev;
            const ap_log_entry_t *e = &s_store.entries[(s_store.head + i) % s_store.capacity];
            if (entry_matches(e, target_scan_id, ssid_substr)) {
                start_seq_id = e->seq_id;
                matched++;
                if (matched >= last_n) {
                    break;
                }
            }
        }
        if (matched == 0) {
            xSemaphoreGive(s_store.lock);
            return 0;
        }
    } else {
        start_seq_id = s_store.entries[s_store.head].seq_id;
    }

    xSemaphoreGive(s_store.lock);

    ap_log_entry_t batch[ITER_BATCH_SIZE];
    uint32_t cursor_seq = start_seq_id;
    size_t emitted = 0;

    while (cursor_seq <= end_seq_id) {
        size_t batch_len = 0;

        xSemaphoreTake(s_store.lock, portMAX_DELAY);
        for (size_t i = 0; i < s_store.count && batch_len < ITER_BATCH_SIZE; ++i) {
            const ap_log_entry_t *e = &s_store.entries[(s_store.head + i) % s_store.capacity];
            if (e->seq_id < cursor_seq) {
                continue;
            }
            if (e->seq_id > end_seq_id) {
                break;
            }
            if (entry_matches(e, target_scan_id, ssid_substr)) {
                batch[batch_len++] = *e;
            }
            cursor_seq = e->seq_id + 1;
        }
        if (batch_len == 0) {
            xSemaphoreGive(s_store.lock);
            break;
        }
        xSemaphoreGive(s_store.lock);

        for (size_t i = 0; i < batch_len; ++i) {
            cb(&batch[i], ctx);
            emitted++;
        }
    }

    return emitted;
}

const char *ap_authmode_to_str(wifi_auth_mode_t authmode)
{
    switch (authmode) {
    case WIFI_AUTH_OPEN:                 return "OPEN";
    case WIFI_AUTH_WEP:                  return "WEP";
    case WIFI_AUTH_WPA_PSK:              return "WPA-PSK";
    case WIFI_AUTH_WPA2_PSK:             return "WPA2-PSK";
    case WIFI_AUTH_WPA_WPA2_PSK:         return "WPA/WPA2";
    case WIFI_AUTH_WPA2_ENTERPRISE:      return "WPA2-ENT";
    case WIFI_AUTH_WPA3_PSK:             return "WPA3-SAE";
    case WIFI_AUTH_WPA2_WPA3_PSK:        return "WPA2/WPA3";
    case WIFI_AUTH_WAPI_PSK:             return "WAPI-PSK";
    case WIFI_AUTH_OWE:                  return "OWE";
    case WIFI_AUTH_WPA3_ENT_192:         return "WPA3-192";
    case WIFI_AUTH_DPP:                  return "DPP";
    case WIFI_AUTH_WPA3_ENTERPRISE:      return "WPA3-ENT";
    case WIFI_AUTH_WPA2_WPA3_ENTERPRISE: return "WPA2/3-ENT";
    case WIFI_AUTH_WPA_ENTERPRISE:       return "WPA-ENT";
    default:                             return "UNKNOWN";
    }
}

const char *ap_cipher_to_str(wifi_cipher_type_t cipher)
{
    switch (cipher) {
    case WIFI_CIPHER_TYPE_NONE:        return "NONE";
    case WIFI_CIPHER_TYPE_WEP40:       return "WEP40";
    case WIFI_CIPHER_TYPE_WEP104:      return "WEP104";
    case WIFI_CIPHER_TYPE_TKIP:        return "TKIP";
    case WIFI_CIPHER_TYPE_CCMP:        return "CCMP";
    case WIFI_CIPHER_TYPE_TKIP_CCMP:   return "TKIP+CCMP";
    case WIFI_CIPHER_TYPE_AES_CMAC128: return "CMAC128";
    case WIFI_CIPHER_TYPE_SMS4:        return "SMS4";
    case WIFI_CIPHER_TYPE_GCMP:        return "GCMP";
    case WIFI_CIPHER_TYPE_GCMP256:     return "GCMP256";
    case WIFI_CIPHER_TYPE_AES_GMAC128: return "GMAC128";
    case WIFI_CIPHER_TYPE_AES_GMAC256: return "GMAC256";
    default:                           return "UNKNOWN";
    }
}

const char *ap_bandwidth_to_str(wifi_bandwidth_t bw, wifi_second_chan_t second)
{
    if (bw == WIFI_BW40 || second != WIFI_SECOND_CHAN_NONE) {
        if (second == WIFI_SECOND_CHAN_ABOVE) return "40+";
        if (second == WIFI_SECOND_CHAN_BELOW) return "40-";
        return "40";
    }
    if (bw == WIFI_BW80)  return "80";
    if (bw == WIFI_BW160) return "160";
    return "20";
}

void ap_bssid_to_str(const uint8_t bssid[6], char *buf, size_t len)
{
    snprintf(buf, len, "%02X:%02X:%02X:%02X:%02X:%02X",
             bssid[0], bssid[1], bssid[2], bssid[3], bssid[4], bssid[5]);
}

void ap_flags_to_str(uint16_t flags, char *buf, size_t len)
{
    if (len == 0) {
        return;
    }
    buf[0] = '\0';

    size_t pos = 0;
    const struct {
        uint16_t    bit;
        const char *label;
    } items[] = {
        { AP_FLAG_11B,           "b"    },
        { AP_FLAG_11G,           "g"    },
        { AP_FLAG_11N,           "n"    },
        { AP_FLAG_11AX,          "ax"   },
        { AP_FLAG_LR,            "lr"   },
        { AP_FLAG_WPS,           "WPS"  },
        { AP_FLAG_FTM_RESPONDER, "FTMr" },
        { AP_FLAG_FTM_INITIATOR, "FTMi" },
        { AP_FLAG_DPP,           "DPP"  },
        { AP_FLAG_HIDDEN,        "HID"  },
    };

    for (size_t i = 0; i < sizeof(items) / sizeof(items[0]); ++i) {
        if (flags & items[i].bit) {
            int written = snprintf(buf + pos, len - pos, "%s%s",
                                   (pos > 0) ? "," : "", items[i].label);
            if (written < 0 || (size_t)written >= len - pos) {
                break;
            }
            pos += (size_t)written;
        }
    }
    if (pos == 0) {
        snprintf(buf, len, "-");
    }
}
