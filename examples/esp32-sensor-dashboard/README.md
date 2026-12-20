# ESP32 sensor dashboard

ESP-IDF firmware that joins an Ownscale tailnet with
[MicroLink](https://github.com/CamM2325/microlink) and serves on-chip sensor
readings as an HTML dashboard and JSON (`/api/metrics`) on its tailnet
address.

Setup is described in the docs: [Connect an ESP32](../../docs/content/docs/use-cases/esp32.md).

```sh
cp sdkconfig.credentials.example sdkconfig.credentials   # then edit it
idf.py set-target esp32s3
idf.py build flash monitor
```
