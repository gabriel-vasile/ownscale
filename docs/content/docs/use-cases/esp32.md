---
title: Connect an ESP32
weight: 80
---

An ESP32 microcontroller can join your tailnet as a device of its own, with
its own tailnet IP address, and talk to your other devices over WireGuard.
This guide puts an ESP32-S3 on the tailnet with
[MicroLink](https://github.com/CamM2325/microlink), an open-source
Tailscale-compatible client for ESP-IDF, and has it serve a live sensor
dashboard that only your tailnet can reach.

## Why put a microcontroller on your tailnet

Small devices usually reach you through a cloud service: the device pushes
readings to a vendor's broker, and you read them back from its app. Others
need a port forward, which exposes them to the internet. On a tailnet,
neither is needed:

- **Reach it from anywhere.** Your phone or laptop connects straight to the
  board, at home or away, even behind NAT or carrier-grade NAT. If no direct
  path exists, traffic goes through a DERP relay.
- **No exposed ports and no third-party broker.** The device makes only
  outbound connections, and readings go straight from the board to you.
- **Access control.** The [access control policy](/console/access-control)
  decides who can reach the device, and the device can reach your servers
  just as easily, for example to push readings to a database at home.
- **One address, wherever the device is.** Its tailnet IP stays the same
  when it moves to another Wi-Fi network or site.

Typical uses: temperature or humidity monitors in a greenhouse, cellar or
freezer; a garage door or irrigation controller you can operate away from
home; meters and sensors at a remote site; field devices you need to debug
without a site visit.
For a microcontroller that cannot run a Tailscale client because of
hardware constraints, the alternative is to [connect the device through
a subnet router](/docs/use-cases/home-network).

## About MicroLink

MicroLink implements the Tailscale control protocol, WireGuard, DISCO NAT
traversal and DERP relaying on the ESP32. It is an independent project, in
beta, and not affiliated with Tailscale or Ownscale. Before using it, know
these limits, from its README:

- Tailnet addresses are IPv4 only, and there's no MagicDNS: reach the device
  by its IP address.
- The device can't use exit nodes or other devices' subnet routes.
- It tracks up to 16 peers by default (`CONFIG_ML_MAX_PEERS`, up to 64).
- It can't renew an expired node key itself. Use a tagged key, as below, so
  the key never expires.
- The auth key and Wi-Fi password are compiled into the firmware, and node
  keys are stored in flash without encryption unless you enable ESP-IDF
  flash and NVS encryption. Don't share built firmware.

See the [MicroLink README](https://github.com/CamM2325/microlink) for all
options and supported boards.

## Prerequisites

- An ESP32-S3 board with PSRAM, such as an ESP32-S3-DevKitC-1 N8R8.
  MicroLink also builds for the ESP32 and ESP32-C3, with smaller buffers.
- [ESP-IDF](https://docs.espressif.com/projects/esp-idf/en/stable/esp32s3/get-started/)
  5.3 or later.
- A 2.4 GHz Wi-Fi network with internet access.
- The example project,
  [`examples/esp32-sensor-dashboard`](https://github.com/gabriel-vasile/ownscale/tree/master/examples/esp32-sensor-dashboard)
  in the Ownscale repository. It pulls in MicroLink from the ESP Component
  Registry.

## What the example does

The firmware joins Wi-Fi, registers with your Ownscale organization and,
every 5 seconds, records the chip's internal temperature, the Wi-Fi signal
strength and free memory. It keeps the last 10 minutes and serves them on
port 80 of its tailnet address:

- `/` is a dashboard with current values, charts and the tailnet peers the
  device knows, showing whether each connection is direct or relayed;
- `/api/metrics` returns the same data as JSON, for scripts or a monitoring
  system.

Both answer only requests that arrive over the tailnet. Requests to the
board's LAN address get `403 Forbidden`, so the access control policy
decides who can see the dashboard.

The internal sensor measures the chip, not the room, so expect values well
above room temperature. To measure something real, read an external sensor
such as a BME280 or SHT31 in the sampler task.

## Set it up

{{% steps %}}

### Create a pre-auth key

On [Pre-auth Keys](/console/pre-auth-keys), choose **Create pre-auth key**
and select:

- **Reusable**, so you can reflash or replace the board with the same key;
- **Tag only**, with a tag such as `tag:iot`, so the device belongs to the
  tag rather than to you. Tagged devices' node keys don't expire.

Don't make it **Ephemeral**: an ephemeral device is removed when it goes
offline, so it would lose its address after every power cut.

### Get your control server's key

MicroLink needs your login server's host name and its Noise public key. The
login server is on [User Settings](/console/user-settings). Fetch the key:

```sh
curl https://<org>.<BASE_DOMAIN>/key?v=131
```

```json
{"legacyPublicKey":"mkey:000…","publicKey":"mkey:3f2a…c9d1"}
```

Use the hex after `mkey:` in `publicKey`.

### Configure the firmware

```sh
cd examples/esp32-sensor-dashboard
cp sdkconfig.credentials.example sdkconfig.credentials
```

Edit `sdkconfig.credentials`:

```ini
CONFIG_ML_WIFI_SSID="my-wifi"
CONFIG_ML_WIFI_PASSWORD="my-wifi-password"
CONFIG_ML_TAILSCALE_AUTH_KEY="<pre-auth key>"
CONFIG_ML_CTRL_HOST="<org>.<BASE_DOMAIN>"
CONFIG_ML_CTRL_NOISE_PUBKEY_HEX="3f2a…c9d1"
CONFIG_ML_DERP_REGION=900
```

`CONFIG_ML_DERP_REGION` is the relay region the device uses when there's no
direct path. MicroLink doesn't pick one by latency, so choose the region
nearest the device: run `tailscale netcheck` on a computer on the same
network and use the ID of its nearest DERP region. The region list is in
`tailscale debug derp-map`.

The project's `sdkconfig.defaults` already sets the options Ownscale needs:
`CONFIG_ML_CTRL_TLS=y`, because the control server listens on HTTPS only,
and `CONFIG_ML_CTRL_STREAMING_MAP_FETCH=y`, which Headscale-based servers
need.

### Build and flash

```sh
idf.py set-target esp32s3
idf.py build flash monitor
```

After a few seconds the serial log shows:

```text
I (9312) dashboard: MicroLink state: CONNECTED
I (9312) dashboard: Dashboard: http://100.64.0.9/
```

### Open the dashboard

The device appears on [Devices](/console/devices) as `esp32-sensor`, with
the `tag:iot` badge. From any device on the tailnet, open the address from
the log, or check it from the command line:

```sh
tailscale ping 100.64.0.9
curl http://100.64.0.9/api/metrics
```

{{% /steps %}}

## Access control

With the default policy, every device can reach the board. To limit who can,
allow only the dashboard port to the tag, in the `acls` of the [access
control policy](/console/access-control):

```jsonc
{
  "action": "accept",
  "src": ["autogroup:member"],
  "dst": ["tag:iot:80"],
}
```

MicroLink enforces the policy on the device itself, like other Tailscale
clients. To let the board push readings to a server, also allow traffic from
`tag:iot` to that server's port.

## Make it public with a funnel

To share the dashboard with people outside the tailnet, create a
[funnel]({{< relref "funnels.md" >}}) to the device on port 80. Ownscale
adds HTTPS. The example has no login, so everyone with the address sees the
readings.

## Troubleshooting

- **Changes to `sdkconfig.credentials` have no effect.** The file only
  applies when `sdkconfig` is created: delete `sdkconfig`, or run
  `idf.py fullclean`, then build again.
- **The device registered with another control server before.** MicroLink
  keeps its node key in flash. Erase it with `idf.py erase-flash` before
  flashing.
- **Stuck at `CONNECTING` or `REGISTERING`.** Check the host name and the
  Noise key; a wrong key fails the handshake.
- **`AUTH_FAILED`.** The pre-auth key is wrong, expired, or ephemeral and
  already used. Create a new one.
- **The dashboard is slow to load.** The connection is probably relayed:
  `tailscale status` shows `relay` for the device. Set
  `CONFIG_ML_DERP_REGION` to a nearer region. Use `tailscale netcheck`
  to find a DERP relay that is closer to your devices.
