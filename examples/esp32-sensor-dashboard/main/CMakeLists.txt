idf_component_register(
    SRCS "main.c"
    INCLUDE_DIRS "."
    EMBED_TXTFILES "index.html"
    REQUIRES nvs_flash esp_wifi esp_netif esp_event esp_http_server
             esp_driver_tsens esp_timer
)
