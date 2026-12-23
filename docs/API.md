# NerdQAxe REST API

All endpoints require access from the local network (RFC 1918 private IPs, localhost, `.local` hostnames).
Endpoints that modify state require OTP authentication via `X-TOTP` or `X-OTP-Session` header when OTP is enabled.

Responses are `application/json` unless noted otherwise.

---

## V2 Endpoints

### Identify

#### `GET /api/v2/identify`

Lightweight endpoint for device identification. The header of the web UI asks it every 15 s for `headerInfo`.

```json
{
  "deviceModel": "NerdQAxe+",
  "defaultTheme": "default",
  "otp": true,
  "apActive": false,
  "coreDumpDownload": false,
  "headerInfo": false,
  "can": {
    "enabled": false
  }
}
```

`coreDumpDownload` is `true` only on diagnostic builds that include panic core dumps and `GET /api/system/coredump`. `headerInfo`: the web UI shows the miner's hostname, IP and active pools in its header (Misc settings; see `GET /api/v2/settings`).

---

### System

#### `GET /api/v2/system`

Device info, network status and memory. Used by the System page (polled every 5s).

```json
{
  "deviceModel": "NerdQAxe+",
  "asicModel": "BM1370",
  "version": "1.2.3",
  "uptimeSeconds": 86400,
  "miningState": "running",
  "lastResetReason": "RESET_POWERON",
  "network": {
    "hostname": "nerdqaxe",
    "ssid": "MyWiFi",
    "macAddr": "AA:BB:CC:DD:EE:FF",
    "ipAddr": "192.168.1.42",
    "wifiStatus": "SYSTEM.WIFI_CONNECTED",
    "wifiRSSI": -55,
    "ethernet": false,
    "ntpServer": "pool.ntp.org, 1.pool.ntp.org",
    "timeSynced": true
  },
  "stratum": {
    "activePools": ["solo.ckpool.org"]
  },
  "memory": {
    "freeHeap": 4000000,
    "freeHeapInt": 120000
  }
}
```

- `network.ethernet`: connected via Ethernet (W5500); WiFi is stopped then, so `ssid` is only the stored setting and `wifiRSSI` its placeholder -90.
- `network.ntpServer`: the NTP server in use: `pool.ntp.org, 1.pool.ntp.org`, or e.g. `192.168.0.1 (DHCP)` with `ntpDhcp` on (see `GET /api/v2/settings`); empty while SNTP is not started (access point mode).
- `network.timeSynced`: the time has been synchronized.
- `stratum.activePools`: the hosts of the pools mining now: the selected one in failover mode (primary or fallback), both in dual pool mode.

---

### WiFi

#### `GET /api/v2/wifi/scan`

Scans for WiFi networks. Only available while the access point is active (the station is disconnected during the scan); otherwise it answers `403` with `WiFi scan only available while AP is active`. A failed scan answers `500` with `WiFi scan failed`.

```json
{
  "networks": [
    { "ssid": "MyWiFi", "rssi": -55, "authmode": 3 },
    { "ssid": "Guest", "rssi": -71, "authmode": 0 }
  ]
}
```

`authmode` is the ESP-IDF `wifi_auth_mode_t` value of the network (`0` is an open network).

---

### Dashboard

#### `GET /api/v2/dashboard`

Real-time mining telemetry. Used by the Home page (polled every 2s).

**Query parameters** (all optional):

| Param | Type | Description |
|---|---|---|
| `ts` | uint64 | History start timestamp (ms since epoch). Presence enables `history` in response. |
| `cur` | uint64 | Client's current timestamp for clock-drift compensation. |
| `limit` | uint32 | Max history data points (capped at 1000). |
| `historySpan` | uint64 | History window in ms (default 1h, max 3h). |

```json
{
  "system": {
    "uptime": 86400,
    "shutdown": false,
    "miningState": "running",
    "boardError": 0,
    "overheatTemp": 75,
    "vrOverheatTemp": 80
  },
  "performance": {
    "hashRateTimestamp": 1716700000000,
    "hashRate": 1200.5,
    "hashRate1m": 1195.0,
    "hashRate10m": 1198.3,
    "hashRate1h": 1200.0,
    "hashRate1d": 1199.7,
    "bestDiff": 1234567.89,
    "bestSessionDiff": 234567.89,
    "sharesAccepted": 4200,
    "sharesRejected": 3,
    "frequency": 525,
    "asicCount": 4,
    "smallCoreCount": 672,
    "chips": [
      { "hashRate": 300.2, "errorHashRate": 0.8 },
      { "hashRate": 299.7, "errorHashRate": 1.1 },
      { "hashRate": 300.4, "errorHashRate": 0.6 },
      { "hashRate": 300.1, "errorHashRate": 0.9 }
    ]
  },
  "power": {
    "watts": 15.2,
    "min": 0,
    "max": 25,
    "voltage": 5.1,
    "voltageMin": 4.8,
    "voltageMax": 5.5,
    "currentA": 2.98,
    "currentAMin": 0,
    "currentAMax": 5.0,
    "coreVoltageActual": 1.15
  },
  "thermal": {
    "asicTemp": 58.5,
    "vrTemp": 45.2,
    "vrTempInt": 52.0,
    "asicTemps": [57.5, 58.0, 59.0, 58.5],
    "fans": [
      { "speed": 72, "rpm": 3200 },
      { "speed": 65, "rpm": 2800 }
    ]
  },
  "stratum": {
    "poolMode": 0,
    "activePoolMode": 0,
    "usingFallback": false,
    "totalBestDiff": 1234567.89,
    "poolBalance": 0,
    "pools": [
      {
        "active": true,
        "host": "solo.ckpool.org",
        "port": 3333,
        "user": "bc1q...",
        "connected": true,
        "activeProtocol": 0,
        "encrypted": false,
        "accepted": 4200,
        "rejected": 3,
        "bestDiff": 1234567.89,
        "pingRtt": 42,
        "pingLoss": 0,
        "poolDifficulty": 10000,
        "networkDifficulty": 88000000000000
      },
      {
        "active": false,
        "host": "fallback.pool.org",
        "port": 3333,
        "user": "bc1q...",
        "connected": false,
        "activeProtocol": 0,
        "encrypted": false,
        "pingRtt": 0,
        "pingLoss": 0
      }
    ]
  },
  "can": {
    "hasExtension": false,
    "enabled": false
  },
  "coinbase": {
    "blockHeaders": [
      {
        "pool": 0,
        "blockHeight": 850000,
        "networkDifficulty": 88000000000000,
        "scriptSig": "...",
        "coinbaseValueTotalSatoshis": 312500000,
        "coinbaseValueUserSatoshis": 303125000,
        "verificationOk": true,
        "verificationFailCount": 0,
        "verificationCheckCount": 42
      }
    ],
    "pools": [
      { "mode": 1, "maxFee": 3.0, "force": false },
      { "mode": 0, "maxFee": 5.0, "force": false }
    ]
  },
  "history": { }
}
```

The `history` object is only present when `ts` query parameter is provided. It contains arrays of hashrate and temperature samples for charting.

`performance.chips[]` has one entry per ASIC (`asicCount` entries) with the per-chip valid hashrate (`hashRate`) and the hashrate lost to hardware errors (`errorHashRate`), both in GH/s from the ASIC counters. The chip's total is `hashRate + errorHashRate`. Both are `0` while the device is shut down.

`stratum.pools[]` always contains both pool configs in config order: index 0 = primary, index 1 = fallback (failover mode) or secondary (dual pool mode). `active` marks the pool that is currently mining — in failover mode exactly one entry is active (also reflected by `usingFallback`), in dual pool mode both are. In failover mode the session stats (`accepted`, `rejected`, `bestDiff`, `poolDifficulty`, `networkDifficulty`) are shared between both pools and reported on the active entry only.

`lastBlock` is the last found block (`null` if none): `height` (0 if the coinbase was not decoded), `time` (Unix seconds, 0 without a synced clock), `pool`, `difficulty` and `seen`. `seen` becomes `true` when the block's banner was closed in any browser (see below) or a key was pressed on the display's found-block image; a new block sets it back to `false`.

#### `POST /api/v2/dashboard/last-block/seen`

Marks the last found block as seen: the banner closes in every browser and the display closes its found-block image. No OTP (like pause/resume).

**Response**: `{"ok": true}`

---

### Settings

#### `GET /api/v2/settings`

Full device configuration. Used by the Settings page.

```json
{
  "asicModel": "BM1370",
  "deviceModel": "NerdQAxe+",
  "version": "1.2.3",
  "otp": true,
  "apActive": false,
  "can": { "hasExtension": false, "enabled": false },

  "frequency": 525,
  "coreVoltage": 1150,
  "vrFrequency": 500,
  "defaultFrequency": 490,
  "defaultCoreVoltage": 1150,
  "defaultVrFrequency": 500,
  "ecoFrequency": 400,
  "ecoCoreVoltage": 1100,
  "absMinCoreVoltage": 1050,
  "absMaxCoreVoltage": 1400,
  "frequencyOptions": [400, 450, 490, 525, 550, 575, 600],
  "voltageOptions": [1000, 1050, 1100, 1150, 1200, 1250],

  "poolMode": 0,
  "poolBalance": 0,
  "stratumKeep": 1,
  "jobInterval": 3000,
  "stratumDifficulty": 1000,
  "pools": [
    {
      "url": "solo.ckpool.org",
      "port": 3333,
      "user": "bc1q...",
      "enonceSubscribe": false,
      "tls": false,
      "protocol": 0,
      "sv2AuthorityPubkey": "",
      "sv2ChannelType": 0,
      "sv2RequireAuth": false,
      "coinbaseVerifyMode": 1,
      "coinbaseMaxFee": 3.0,
      "coinbaseVerifyForce": false,
      "gbtBlockSize": 512
    },
    { }
  ],

  "fans": [
    {
      "label": "ASIC",
      "mode": 1,
      "manualSpeed": 75,
      "overheatTemp": 75,
      "pid": { "targetTemp": 55, "p": 5.0, "i": 0.1, "d": 1.0 }
    }
  ],
  "invertFanPolarity": 0,
  "pidUseMax": true,

  "hostname": "nerdqaxe",
  "ssid": "MyWiFi",

  "mempoolCustom": false,
  "mempoolUrl": "",
  "ntpDhcp": false,
  "headerInfo": false,

  "flipScreen": 0,
  "invertScreen": 0,
  "autoScreenOff": 0,
  "autoScreenOffTimeout": 30
}
```

Fields that are easy to miss:

- `apActive`: `true` while the device runs its own setup access point (same flag as in `GET /api/v2/identify`).
- `absMinCoreVoltage` / `absMaxCoreVoltage`: the board's hard limits for `coreVoltage`, in mV. The Settings page uses them to validate the voltage field.
- `pools[].sv2RequireAuth`: refuse to connect to the pool unless the server certificate is verified against `sv2AuthorityPubkey` (Stratum V2). With no key set, the miner does not connect.
- `pools[].gbtBlockSize`: solo mining (GBT) with this pool: the largest block in kB of transactions, the most valuable first; 0: empty blocks, 4000: the whole template (default 512). From the next block on.
- `pidUseMax`: the PID loop follows the highest of the ASIC and voltage regulator temperatures. Only present on boards that support it.
- `headerInfo`: show the miner's hostname, IP and active pools in the header of the web UI (off by default).
- `ntpDhcp`: use the NTP server the router announces via DHCP (option 42) instead of pool.ntp.org/1.pool.ntp.org; then no public time server is asked (the public pool only if the router announces none). Off by default. Read at boot (takes effect after a restart).
- `mempoolCustom` / `mempoolUrl`: use a custom mempool endpoint (`mempoolUrl`) instead of the default mempool.space.
- `autoScreenOffTimeout`: seconds until the screen turns off when `autoScreenOff` is enabled. Values from 5 to 3600 are accepted on `PATCH`, anything else is ignored.


#### `PATCH /api/v2/settings`

Update device configuration. Requires OTP. All fields are optional — only provided fields are updated.

Accepts the same structure as `GET /api/v2/settings`. Pool settings use the `pools[]` array format.

**Request body** (example with subset of fields):

```json
{
  "hostname": "nerdqaxe",
  "ssid": "MyWiFi",
  "wifiPass": "secret",

  "frequency": 525,
  "coreVoltage": 1150,
  "stratumDifficulty": 1000,

  "poolMode": 0,
  "stratumKeep": 1,
  "pools": [
    {
      "url": "solo.ckpool.org",
      "port": 3333,
      "user": "bc1q...",
      "password": "x",
      "tls": false,
      "protocol": 0,
      "coinbaseVerifyMode": 1,
      "coinbaseMaxFee": 3.0,
      "coinbaseVerifyForce": false
    },
    {
      "url": "backup.pool.org",
      "port": 3333,
      "user": "bc1q..."
    }
  ],

  "fans": [
    {
      "mode": 1,
      "manualSpeed": 75,
      "overheatTemp": 75,
      "pid": { "targetTemp": 55, "p": 5.0, "i": 0.1, "d": 1.0 }
    }
  ],
  "invertFanPolarity": false,

  "flipScreen": false,
  "autoScreenOff": false,
  "canMaster": false
}
```

**Response**: `200 OK` (empty body). Device subsystems are automatically reloaded after saving.

---

### Alerts (Webhook)

#### `GET /api/v2/alert`

Returns webhook alert configuration. The webhook URL is **not** returned for security.

```json
{
  "watchdogEnable": 1,
  "blockFoundEnable": 1,
  "bestDiffEnable": 0,
  "coinbaseVerifyEnable": 0,
  "hardwareFaultEnable": 0,
  "showBlockFoundScreen": 1
}
```

`hardwareFaultEnable`: an alert once when overheating or a voltage regulator fault (PSU, current or voltage protection) switches the ASICs off, with the fault and, for overheating, the chip and VR temperatures and their limits.

#### `PATCH /api/v2/alert`

Update alert configuration. Requires OTP.

**Request body** (all fields optional):

```json
{
  "webhookUrl": "https://example.com/webhook/alerts",
  "watchdogEnable": true,
  "blockFoundEnable": true,
  "bestDiffEnable": false,
  "coinbaseVerifyEnable": false,
  "hardwareFaultEnable": true,
  "showBlockFoundScreen": true
}
```

**Response**: `200 OK` (empty body)

#### `POST /api/v2/alert/test`

Send a test message to the configured webhook. Requires OTP.

**Request body**: empty

**Response**: `"ok"` (plain text) on success, `500` on failure.

---

### Profiles

Up to 5 named sets of ASIC and fan settings to switch between, e.g. from a home automation: faster with a solar surplus, quieter at night. A profile holds only the settings it lists; applying it changes those like `PATCH /api/v2/settings` and needs **no restart**. Pool settings are not part of a profile.

A device that never had profiles (new, or updated from a version without them) gets a profile `default` with its current settings on the first profiles request, marked active.

Settings a profile may hold (names as in `PATCH /api/v2/settings`; other members are dropped when saving):

| Field | Type | Values |
|---|---|---|
| `frequency` | number | ASIC frequency in MHz (> 0) |
| `coreVoltage` | number | core voltage in mV (> 0) |
| `fans` | array | up to 2 channels: `mode`, `manualSpeed`, `overheatTemp`, `pid` (`targetTemp`, `p`, `i`, `d`) |

#### `GET /api/v2/profiles`

```json
{
  "max": 5,
  "active": 1,
  "profiles": [
    { "id": 0, "name": "Normal", "settings": { "frequency": 600, "coreVoltage": 1120 } },
    { "id": 1, "name": "Quiet", "settings": { "frequency": 525, "coreVoltage": 1085, "fans": [{ "mode": 0, "manualSpeed": 40 }] } }
  ]
}
```

`active` is the profile applied last (`null`: none, or it was deleted). It stays set when settings are changed by hand afterwards.

#### `PATCH /api/v2/profiles`

Replaces **all** profiles. Requires OTP. The ids are the positions in the list.

```json
{
  "profiles": [
    { "name": "Normal", "settings": { "frequency": 600, "coreVoltage": 1120 } },
    { "name": "OC", "settings": { "frequency": 1000, "coreVoltage": 1350 } }
  ]
}
```

**Response**: the profiles as from `GET`. `400` with a message for invalid JSON, more than 5 profiles, a missing name (1–32 characters) or invalid settings.

#### `POST /api/v2/profiles/apply`

Applies a stored profile. **No OTP**: it only selects one of the stored profiles (like restart and shutdown, for home automations that cannot supply a TOTP code).

```json
{ "id": 1 }
```

**Response**: `{"id": 1, "name": "Quiet"}`; `400` for an unknown id.

---

### InfluxDB

#### `GET /api/v2/influx`

Returns InfluxDB configuration. The token is **not** returned for security.

```json
{
  "url": "http://influxdb.local",
  "port": 8086,
  "bucket": "mining",
  "org": "myorg",
  "prefix": "nerdqaxe",
  "enabled": 1
}
```

#### `PATCH /api/v2/influx`

Update InfluxDB configuration. Requires OTP. Device restart needed for changes to take effect.

**Request body** (all fields optional):

```json
{
  "enabled": true,
  "url": "http://influxdb.local",
  "port": 8086,
  "token": "my-secret-token",
  "bucket": "mining",
  "org": "myorg",
  "prefix": "nerdqaxe"
}
```

**Response**: `200 OK` (empty body)

---

### OTP / Security

#### `GET /api/v2/otp/status`

```json
{ "enabled": true }
```

#### `POST /api/v2/otp`

Start OTP enrollment. Displays a QR code on the device screen for scanning with an authenticator app. Only allowed when OTP is **not** yet enabled.

**Request body**: empty

**Response**: `200 OK` (empty body). Returns `405` if OTP is already enabled.

#### `PATCH /api/v2/otp`

Complete enrollment or disable OTP. Requires `X-TOTP` header with a valid 6-digit code.

**Request body**:

```json
{ "enabled": true }
```

**Response**: `200 OK` (empty body). Returns `401` if TOTP is invalid.

#### `POST /api/v2/otp/session`

Create a session token to avoid repeated OTP prompts. Requires `X-TOTP` header. Only works when OTP is enabled.

**Request headers**:
- `X-TOTP` (required): 6-digit TOTP code

**Response**:

```json
{
  "token": "LGQ7I2GZ6L2WRCJX...",
  "ttlMs": 86400000,
  "expiresAt": 1716789000000
}
```

Use the returned token in subsequent requests via `X-OTP-Session` header.

---

### CAN Swarm

CAN bus extension for multi-board setups. The master board exposes these endpoints to manage connected nodes.

#### `GET /api/v2/can/nodes`

Returns fleet totals and an array of all CAN nodes. The master board is always `nodes[0]` with `isMaster: true`. Each node's `hashRate` is its **own** hashrate, not the combined fleet total.

```json
{
  "fleet": {
    "hashRate": 1200.0,
    "power": 30.0
  },
  "nodes": [
  {
    "id": 0,
    "mac": "B4:3A:45:A2:3E:44",
    "active": true,
    "foreign": false,
    "isMaster": true,
    "deviceModel": "NerdQAxe+",
    "version": "1.2.3",
    "hashRate": 600.0,
    "temp": 55.0,
    "vrTemp": 42.0,
    "power": 7.5,
    "current": 1500,
    "coreVoltageActual": 1150,
    "fanRpm": 3200,
    "fanRpm2": 2800,
    "fanSpeed": 72,
    "fanSpeed2": 65,
    "shutdown": false,
    "boardError": 0,
    "freeHeapInt": 120000,
    "frequency": 525,
    "coreVoltage": 1150,
    "flipScreen": false,
    "autoScreenOff": false,
    "asicTemps": [57.5, 58.0, 59.0, 58.5],
    "fans": [
      { "mode": 1, "manualSpeed": 75, "overheatTemp": 75, "targetTemp": 55, "rpm": 3200, "speedPerc": 72 }
    ]
  },
  {
    "id": 1,
    "mac": "AA:BB:CC:DD:EE:FF",
    "active": true,
    "foreign": false,
    "deviceModel": "NerdQAxe++",
    "version": "1.2.3",
    "hashRate": 600.0,
    "..."
  }
  ]
}
```

#### `PATCH /api/v2/can/nodes/{id}`

Update node configuration (slaves only, `id >= 1`). Requires OTP.

**Request body** (all fields optional):

```json
{
  "frequency": 525,
  "coreVoltage": 1150,
  "fans": [
    { "mode": 1, "manualSpeed": 75, "targetTemp": 55, "overheatTemp": 75 },
    { "mode": 3, "manualSpeed": 100, "targetTemp": 65, "overheatTemp": 80 }
  ],
  "flipScreen": false,
  "autoScreenOff": false
}
```

**Response**: `{"ok": true}`

#### `POST /api/v2/can/nodes/{id}/restart`

Restart a node (slaves only, `id >= 1`). Requires OTP.

**Response**: `{"ok": true}`

#### `POST /api/v2/can/nodes/{id}/shutdown`

Shutdown a node (slaves only, `id >= 1`). Stops mining until restarted. Requires OTP.

**Response**: `{"ok": true}`

#### `POST /api/v2/can/nodes/{id}/identify`

Trigger identification sequence on a node (slaves only, `id >= 1`). Requires OTP.

**Response**: `{"ok": true}`

#### `DELETE /api/v2/can/nodes/{id}`

Remove a node from the registry (slaves only, `id >= 1`). Requires OTP.

**Response**: `{"ok": true}`

---

## Legacy V1 Endpoints

These endpoints remain on v1 for backwards compatibility (Swarm discovery across devices with different firmware versions) or because they handle binary data.

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/system/info` | Full system info (used by Swarm page for remote device discovery) |
| `GET` | `/api/system/asic` | ASIC and board limits and presets, see below |
| `PATCH` | `/api/system` | Update system settings |
| `POST` | `/api/system/restart` | Restart device (no OTP) |
| `POST` | `/api/system/shutdown` | Shutdown device (no OTP) |
| `POST` | `/api/system/pause` | Pause mining (no OTP), see below |
| `POST` | `/api/system/resume` | Resume mining (no OTP), see below |
| `POST` | `/api/system/reset-stats` | Reset session stats; `?allTime=1` also resets all-time stats (requires OTP), see below |
| `GET` | `/api/system/coredump` | Download the last panic core dump (diagnostic builds only, requires OTP) |
| `POST` | `/api/system/OTA` | Upload firmware binary |
| `POST` | `/api/system/OTAWWW` | Upload web UI binary |
| `POST` | `/api/system/OTA/github` | One-click GitHub OTA update |
| `GET` | `/api/system/OTA/github` | Get GitHub OTA update status |

#### `GET /api/system/asic`

The ASIC model and the frequency and voltage limits and presets of the board. Frequencies are in MHz and voltages in mV.

```json
{
  "ASICModel": "BM1370",
  "deviceModel": "NerdQAxe++",
  "asicCount": 4,
  "defaultFrequency": 600,
  "defaultVoltage": 1150,
  "absMaxFrequency": 800,
  "absMinVoltage": 1050,
  "absMaxVoltage": 1400,
  "ecoFrequency": 0,
  "ecoVoltage": 0,
  "swarmColor": "#e700d8",
  "frequencyOptions": [500, 515, 525, 550, 575, 590, 600],
  "voltageOptions": [1120, 1130, 1140, 1150, 1160, 1170, 1180, 1190, 1200]
}
```

The values are those of the NerdQAxe++ profile; other boards have their own.

#### `POST /api/system/pause`
#### `POST /api/system/resume`

Pause switches the ASICs off (as a shutdown does) and disconnects from the pools, while the firmware and the web UI keep running; there is no failover to the other pool for a pause. Resume reconnects to the pools and powers the ASICs on, initializing them again as at boot with the current voltage and frequency settings. It also clears the hardware errors (overheat, voltage regulator faults); a fault that is still there is reported again. **No OTP** (like restart and shutdown, for home automations). A pause does not survive a restart. The paths are the same as on the Bitaxe firmware.

The change happens within a few seconds: `miningState` in `GET /api/v2/dashboard` and `GET /api/v2/system` goes `running` → `pausing` → `paused` and `paused` → `resuming` → `running`. The ASICs stay off at least 5 s; an earlier resume waits for that. If the ASICs are not found on resume, they are switched off again and the state stays `paused`.

**Response**: `{"ok": true, "miningState": "running"}` with the state at the time of the request (also when the miner already is paused or running). `409` with `"ok": false` while the opposite change is in progress, and on devices that do not mine (no pool configured, CAN slave).

#### `POST /api/system/reset-stats`

Resets the session stats: shares, session best difficulty, pool errors and blocks found in this session. Returns `204 No Content`.

| Param | Type | Description |
|---|---|---|
| `allTime` | `1` / `true` | Optional. Also resets the persisted all-time stats (best difficulty, total found blocks). This cannot be undone and requires OTP when it is enabled. |

---

## Authentication

When OTP is enabled, write operations require one of:

- **`X-TOTP` header**: 6-digit TOTP code from authenticator app
- **`X-OTP-Session` header**: Session token obtained from `POST /api/v2/otp/session`

A code can only be checked once the miner has the time (NTP), so not while it has no network. With the setup access point on and the time not set yet, `PATCH /api/v2/settings` and `PATCH /api/system` take `ssid` and `wifiPass` without a code and ignore everything else.

Session tokens are valid for 24 hours by default. Rate limiting applies: 5 failed TOTP attempts within 60 seconds triggers a 5-minute lockout.
