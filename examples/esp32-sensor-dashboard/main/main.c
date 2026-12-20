// ESP32-S3 sensor dashboard on an Ownscale tailnet.
//
// Joins the tailnet with MicroLink, samples on-chip sensors every few
// seconds and serves an HTML dashboard plus a JSON API on port 80 of the
// device's tailnet address.

#include <stdio.h>
#include <string.h>

#include "driver/temperature_sensor.h"
#include "esp_event.h"
#include "esp_heap_caps.h"
#include "esp_http_server.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_timer.h"
#include "esp_wifi.h"
#include "freertos/FreeRTOS.h"
#include "freertos/event_groups.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "lwip/sockets.h"
#include "nvs_flash.h"

#include "microlink.h"

#define SAMPLE_INTERVAL_MS 5000
#define HISTORY_LEN 120 // 10 minutes at 5 s
#define MAX_PEERS_SHOWN 16

static const char *TAG = "dashboard";

extern const char index_html_start[] asm("_binary_index_html_start");

typedef struct {
    uint32_t uptime_s;
    float temp_c;
    int8_t rssi;
    uint32_t heap_free;
    uint32_t psram_free;
} sample_t;

static sample_t history[HISTORY_LEN];
static int history_count;
static int history_next;
static SemaphoreHandle_t history_mu;

static microlink_t *ml;
static temperature_sensor_handle_t tsens;
static EventGroupHandle_t wifi_events;
#define WIFI_CONNECTED_BIT BIT0

static void wifi_event_handler(void *arg, esp_event_base_t base, int32_t id, void *data) {
    if (base == WIFI_EVENT && (id == WIFI_EVENT_STA_START || id == WIFI_EVENT_STA_DISCONNECTED)) {
        esp_wifi_connect();
    } else if (base == IP_EVENT && id == IP_EVENT_STA_GOT_IP) {
        ip_event_got_ip_t *ev = data;
        ESP_LOGI(TAG, "Wi-Fi connected, LAN IP " IPSTR, IP2STR(&ev->ip_info.ip));
        xEventGroupSetBits(wifi_events, WIFI_CONNECTED_BIT);
    }
}

static void wifi_init(void) {
    wifi_events = xEventGroupCreate();
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    esp_netif_create_default_wifi_sta();

    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&cfg));
    ESP_ERROR_CHECK(esp_event_handler_instance_register(WIFI_EVENT, ESP_EVENT_ANY_ID,
                                                        wifi_event_handler, NULL, NULL));
    ESP_ERROR_CHECK(esp_event_handler_instance_register(IP_EVENT, IP_EVENT_STA_GOT_IP,
                                                        wifi_event_handler, NULL, NULL));

    wifi_config_t wc = {.sta = {.threshold.authmode = WIFI_AUTH_WPA2_PSK}};
    strncpy((char *)wc.sta.ssid, CONFIG_ML_WIFI_SSID, sizeof(wc.sta.ssid) - 1);
    strncpy((char *)wc.sta.password, CONFIG_ML_WIFI_PASSWORD, sizeof(wc.sta.password) - 1);
    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));
    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_STA, &wc));
    ESP_ERROR_CHECK(esp_wifi_start());
    // Power save delays each packet by up to a DTIM interval, which makes
    // WireGuard handshakes and the dashboard sluggish.
    ESP_ERROR_CHECK(esp_wifi_set_ps(WIFI_PS_NONE));
}

static void on_state_change(microlink_t *h, microlink_state_t state, void *user_data) {
    static const char *names[] = {"IDLE", "WIFI_WAIT", "CONNECTING", "REGISTERING", "CONNECTED",
                                  "RECONNECTING", "ERROR", "AUTH_FAILED", "NEEDS_LOGIN"};
    const char *name = state < sizeof(names) / sizeof(names[0]) ? names[state] : "UNKNOWN";
    ESP_LOGI(TAG, "MicroLink state: %s", name);
    if (state == ML_STATE_CONNECTED) {
        char ip[16];
        microlink_ip_to_str(microlink_get_vpn_ip(h), ip);
        ESP_LOGI(TAG, "Dashboard: http://%s/", ip);
    }
}

static void sampler_task(void *arg) {
    for (;;) {
        sample_t s = {
            .uptime_s = (uint32_t)(esp_timer_get_time() / 1000000),
            .heap_free = heap_caps_get_free_size(MALLOC_CAP_INTERNAL),
            .psram_free = heap_caps_get_free_size(MALLOC_CAP_SPIRAM),
        };
        temperature_sensor_get_celsius(tsens, &s.temp_c);
        wifi_ap_record_t ap;
        if (esp_wifi_sta_get_ap_info(&ap) == ESP_OK) {
            s.rssi = ap.rssi;
        }

        xSemaphoreTake(history_mu, portMAX_DELAY);
        history[history_next] = s;
        history_next = (history_next + 1) % HISTORY_LEN;
        if (history_count < HISTORY_LEN) {
            history_count++;
        }
        xSemaphoreGive(history_mu);

        vTaskDelay(pdMS_TO_TICKS(SAMPLE_INTERVAL_MS));
    }
}

// local_ipv4 returns the address the request arrived on, in host byte
// order. The server listens on a dual-stack socket, so IPv4 shows up
// v4-mapped.
static uint32_t local_ipv4(httpd_req_t *req) {
    struct sockaddr_storage ss;
    socklen_t sl = sizeof(ss);
    if (getsockname(httpd_req_to_sockfd(req), (struct sockaddr *)&ss, &sl) != 0) {
        return 0;
    }
    if (ss.ss_family == AF_INET) {
        return ntohl(((struct sockaddr_in *)&ss)->sin_addr.s_addr);
    }
#if LWIP_IPV6
    if (ss.ss_family == AF_INET6) {
        const uint8_t *a = (const uint8_t *)&((struct sockaddr_in6 *)&ss)->sin6_addr;
        static const uint8_t mapped[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
        if (memcmp(a, mapped, sizeof(mapped)) == 0) {
            return (uint32_t)a[12] << 24 | (uint32_t)a[13] << 16 | (uint32_t)a[14] << 8 | a[15];
        }
    }
#endif
    return 0;
}

// from_tailnet reports whether the request came in over the tailnet rather
// than the LAN, so the tailnet's access control policy decides who sees it.
// Comparing against the device's own tailnet address, not 100.64.0.0/10,
// keeps out LAN hosts that happen to use CGNAT addresses.
static bool from_tailnet(httpd_req_t *req) {
    uint32_t vpn_ip = microlink_get_vpn_ip(ml);
    if (vpn_ip != 0 && local_ipv4(req) == vpn_ip) {
        return true;
    }
    httpd_resp_send_err(req, HTTPD_403_FORBIDDEN, "Only available over the tailnet");
    return false;
}

static esp_err_t index_handler(httpd_req_t *req) {
    if (!from_tailnet(req)) {
        return ESP_OK;
    }
    httpd_resp_set_type(req, "text/html; charset=utf-8");
    return httpd_resp_sendstr(req, index_html_start);
}

static esp_err_t metrics_handler(httpd_req_t *req) {
    if (!from_tailnet(req)) {
        return ESP_OK;
    }
    httpd_resp_set_type(req, "application/json");
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");

    char buf[160];
    char ip[16];
    microlink_ip_to_str(microlink_get_vpn_ip(ml), ip);
    snprintf(buf, sizeof(buf), "{\"device\":\"%s\",\"vpn_ip\":\"%s\",\"interval_s\":%d,\"peers\":[",
             CONFIG_ML_DEVICE_NAME, ip, SAMPLE_INTERVAL_MS / 1000);
    httpd_resp_sendstr_chunk(req, buf);

    int n = microlink_get_peer_count(ml);
    for (int i = 0; i < n && i < MAX_PEERS_SHOWN; i++) {
        microlink_peer_info_t p;
        if (microlink_get_peer_info(ml, i, &p) != ESP_OK) {
            continue;
        }
        microlink_ip_to_str(p.vpn_ip, ip);
        // Hostnames come from the control server and are DNS labels, so
        // they need no JSON escaping.
        snprintf(buf, sizeof(buf), "%s{\"name\":\"%.63s\",\"ip\":\"%s\",\"online\":%s,\"direct\":%s}",
                 i ? "," : "", p.hostname, ip, p.online ? "true" : "false",
                 p.direct_path ? "true" : "false");
        httpd_resp_sendstr_chunk(req, buf);
    }
    httpd_resp_sendstr_chunk(req, "],\"samples\":[");

    // Copy under the lock so slow clients don't block the sampler. One
    // static buffer is enough: the server runs handlers on a single task.
    static sample_t snap[HISTORY_LEN];
    xSemaphoreTake(history_mu, portMAX_DELAY);
    int count = history_count;
    int start = (history_next - count + HISTORY_LEN) % HISTORY_LEN;
    for (int i = 0; i < count; i++) {
        snap[i] = history[(start + i) % HISTORY_LEN];
    }
    xSemaphoreGive(history_mu);

    for (int i = 0; i < count; i++) {
        const sample_t *s = &snap[i];
        snprintf(buf, sizeof(buf),
                 "%s{\"t\":%lu,\"temp\":%.1f,\"rssi\":%d,\"heap\":%lu,\"psram\":%lu}", i ? "," : "",
                 (unsigned long)s->uptime_s, s->temp_c, s->rssi, (unsigned long)s->heap_free,
                 (unsigned long)s->psram_free);
        httpd_resp_sendstr_chunk(req, buf);
    }
    httpd_resp_sendstr_chunk(req, "]}");
    return httpd_resp_sendstr_chunk(req, NULL);
}

static void http_start(void) {
    httpd_config_t cfg = HTTPD_DEFAULT_CONFIG();
    cfg.lru_purge_enable = true;
    httpd_handle_t server;
    ESP_ERROR_CHECK(httpd_start(&server, &cfg));

    httpd_uri_t index = {.uri = "/", .method = HTTP_GET, .handler = index_handler};
    httpd_uri_t metrics = {.uri = "/api/metrics", .method = HTTP_GET, .handler = metrics_handler};
    httpd_register_uri_handler(server, &index);
    httpd_register_uri_handler(server, &metrics);
}

void app_main(void) {
    esp_err_t err = nvs_flash_init();
    if (err == ESP_ERR_NVS_NO_FREE_PAGES || err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        err = nvs_flash_init();
    }
    ESP_ERROR_CHECK(err);

    temperature_sensor_config_t tcfg = TEMPERATURE_SENSOR_CONFIG_DEFAULT(10, 80);
    ESP_ERROR_CHECK(temperature_sensor_install(&tcfg, &tsens));
    ESP_ERROR_CHECK(temperature_sensor_enable(tsens));

    history_mu = xSemaphoreCreateMutex();
    xTaskCreate(sampler_task, "sampler", 3072, NULL, 4, NULL);

    wifi_init();
    xEventGroupWaitBits(wifi_events, WIFI_CONNECTED_BIT, pdFALSE, pdTRUE, portMAX_DELAY);

    microlink_config_t mlcfg = {
        .auth_key = CONFIG_ML_TAILSCALE_AUTH_KEY,
        .device_name = CONFIG_ML_DEVICE_NAME,
        .max_peers = CONFIG_ML_MAX_PEERS,
    };
    ml = microlink_init(&mlcfg);
    if (!ml) {
        ESP_LOGE(TAG, "microlink_init failed");
        return;
    }
    microlink_set_state_callback(ml, on_state_change, NULL);
    ESP_ERROR_CHECK(microlink_start(ml));

    http_start();
}
