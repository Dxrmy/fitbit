# Hacking the Fitbit Sense 2: from a locked retail watch to full Golden Gate CoAP control

This is the story of how we got a retail Sense 2 to talk to a laptop as if the laptop
were the phone app - no root, no custom firmware, and without unpairing the watch.
It is written so that anyone with a Sense 2, a PC with Bluetooth, and some patience
can reproduce it. Everything here was done on hardware we own, for interoperability
and research.

If you only read one paragraph: the watch and the phone app speak a DTLS-protected
CoAP protocol called Golden Gate. The watch will happily start a session with the
*public* bootstrap key baked into the app, and the "real" per-device key is still
downloadable from Fitbit's own API with a normal Google login. Grab that key and you
get the same CoAP access the phone app has.

For the current live route map, protocol tables, and targeted write-test
results, see [`LIVE_MAPPING.md`](LIVE_MAPPING.md).


## Overview & Honest Scope

### What we cracked

- A **full Golden Gate CoAP session** against the Sense 2 over BLE, authenticated
  with the watch's own rotating `MD-` PSK - i.e. *phone-equivalent* access to the
  watch's CoAP resource tree.
- **Without rooting the phone** and **without unpairing the watch**.
- Read access to live activity (steps, distance, calories), device info, sync
  config/status, clock, bond state, classic-BT state, app inbox/outbox status, and
  the encrypted sync megadump.
- The `MD-` key itself, extracted from the phone app's own `keys.json` API call
  running inside a rooted *emulator* - your real phone is untouched.

### What is still locked

- **This is not a Secure Boot unlock or a firmware dump.** The Sense 2 is an Ambiq
  Apollo4 Plus with secure boot, secure debug, and OTP keys. We did not break any of
  that, and this guide will not pretend otherwise.
- We did not recover the watch's private secrets from the silicon; we recovered the
  *shared* key that the phone and watch both hold, from the phone side.
- **Custom `.fba` / app install over `app/inbox` is the next thing to test.** The
  transport and the file-transfer protobufs are understood and the session now
  authenticates, but whether the watch firmware accepts a bundle we upload is not
  yet confirmed. Treat it as "promising, unconfirmed".

### Why we had to do any of this

Fitbit's official device SDK lived at `gam.fitbit.com`, and that developer portal
was retired on **28 November 2026** (it now redirects to Google Health). Without the
portal you cannot flag an account as an "SDK developer", and without that flag the
phone app hides its Developer menu - which is the only thing that turns on the
watch's Developer Bridge. And without Developer Bridge, the watch's USB port stays a
plain `CDC-ACM` serial device: it accepts bytes but never answers, because the
PULSE/FDB debug service simply is not running. So the official door (USB debug over
`CDC-FDB`) is shut for a normal account. We went in through the window instead.


## Architecture & the security gaps we used

The Sense 2's BLE stack is, roughly:

```
BLE GATT  ->  Gattlink (reliable framing)  ->  IPv4/UDP  ->  DTLS 1.2 (PSK)  ->  CoAP
```

- **Gattlink** is Fitbit's reliable byte stream. Control packets are `0x80` (reset
  request) and `0x81` (reset complete, followed by min/max version and window sizes);
  data packets carry a sequence number and an optional ack.
- **Golden Gate** tunnels IPv4/UDP over Gattlink. The watch is `169.254.0.3`, the host
  is `169.254.0.2`, UDP port 5684.
- **DTLS 1.2 with PSK** is the crypto. The watch is the DTLS *client*; whoever holds
  the matching PSK is the server.
- **CoAP** (RFC 7252) runs on top. `CoapGroupRequestFilter` decides which CoAP group
  (read: which key) is allowed to touch each resource.

Three weak spots made the bypass clean:

### 1. Unencrypted ConfirmationService + unbonded BOOTSTRAP downgrade

Any BLE central - bonded or not - can connect and read `ac2f0145`, which returns a
16-byte ephemeral UUID. Writing a single `0x00` to that ephemeral characteristic
"confirms" the GATT database and lets you start Gattlink (`0x80` -> `81 00 00 08 08`).
No BLE link encryption is required.

Then the fun part: the watch proposes its real identity, `MD-<keyid>-<expiry>`. If
the server rejects it (a DTLS `unknown_psk_identity` alert, `0x73`), the watch resets
Gattlink and retries with the **hardcoded bootstrap key**:

- identity: `BOOTSTRAP`
- key: `81 06 54 e3 36 ad ca b0 a0 3c 60 f7 4a a0 b6 fb`

That key is a shipping constant in the app (and it is public in Fitbit's own
open-source Golden Gate stack). It exists precisely so prototypes can talk before
real keys are provisioned. On the Sense 2 it still gets you an authenticated DTLS
session that exposes `device/info` and the encrypted `sync/dump`.

### 2. A missing auth filter: `PUT tiles/config` -> `2.01 Created`

Under BOOTSTRAP, `CoapGroupRequestFilter` correctly returns `4.01 Unauthorized` for
almost everything sensitive. One standout exception: a `PUT` to `tiles/config` was
accepted with `2.01 Created` (empty body) even on the bootstrap session. That is an
architectural observation worth noting - the tile-layout resource did not enforce the
same group check as its neighbours. It is documented here for completeness; this repo
does **not** ship a write or "griefing" script for it.

(`sync/response` is a different case: it is meant to carry a cloud-encrypted payload,
so it answers with `4.12`/`4.08` and a `gg.proto.errordetails` body rather than a
simple auth failure.)

### 3. Zero certificate pinning + a still-live `keys.json`

The phone app's `networkSecurityConfig` has **no certificate pinning** - just a
big list of local subnets allowed cleartext and system trust anchors. And the Bowie
API endpoint:

```
GET https://android-api.fitbit.com/1/user/-/devices/device/{encodedId}/keys.json
```

still returns the watch's key material for a Google-signed-in account, even on a
Bluetooth-less emulator. The response is a Moshi object:

```json
{"data":{"type":"keys","attributes":{
  "primaryKey":  {"expiration":<ms>,"type":"MOBILE_DATA","key":"<base64>","keyId":"<decimal>"},
  "secondaryKey":{"expiration":<ms>,"type":"MOBILE_DATA","key":"<base64>","keyId":"<decimal>"},
  "keyType":"MOBILE_DATA","updated":false}}}
```

The `MD-` identity is built from that data: `MD-` + uppercase hex of `keyId` +
`-` + uppercase hex of `expiration/1000`. The PSK is the Base64-decoded `key`. The
`secondaryKey` is the pre-provisioned next rotation, so a capture stays valid across
one rotation (~30 days).


## Step-by-step reproduction

### Prerequisites

- Sense 2 on firmware `60.20001.220.31` (older/newer builds may differ).
- A PC with Bluetooth and Python 3.11+ (with OpenSSL 3, so `libssl-3` is present),
  plus `bleak` and `frida`/`frida-tools`.
- For Path B: a rooted `google_apis` Android emulator (we used `android-36;
  google_apis; x86_64`), `adb`, and the Fitbit APK splits.
- **Temporarily turn off the paired phone's Bluetooth** before connecting from the
  PC. The watch only runs one Golden Gate session at a time, and the phone holds it.
  Turn it back on afterwards.

### Path A - BOOTSTRAP mode (2 minutes, no AVD, no account)

With the phone's Bluetooth off and the watch nearby:

```powershell
$env:SENSE2_ALLOW_BOOTSTRAP = "1"
python gg_live.py
```

`gg_live.py` scans for "Sense 2", connects, confirms the GATT database, starts
Gattlink, and runs the DTLS-PSK server. You will see the watch offer `MD-...`, get
rejected, reset, and reconnect with `BOOTSTRAP`; the handshake then completes and the
script GETs `device/info`, `sync/dump`, and the rest of the route list, printing the
CoAP codes.

Expected highlights under BOOTSTRAP: `device/info` = `2.05`, `sync/dump` = `2.05`,
most sensitive routes `4.01`.

### Path B - Full `MD-` key extraction (zero phone root, zero unpair)

1. **Set up the AVD** (rooted `google_apis`, not `playstore`):

   ```powershell
   # system image + tools already installed via the Android SDK
   avdmanager create avd -n sense2_avd -k "system-images;android-36;google_apis;x86_64" -d pixel_5
   emulator -avd sense2_avd -no-snapshot -gpu auto
   adb -s emulator-5554 root
   ```

2. **Install frida-server** (matching your Frida version, `android-x86_64`) into
   `/data/local/tmp/frida-server`, start it as root.

3. **Install the Fitbit app** from your phone's splits (`base.apk`,
   `split_config.arm64_v8a.apk`, `split_config.<dpi>.apk`, `split_config.<lang>.apk`):

   ```powershell
   adb -s emulator-5554 install-multiple -r base.apk split_config.arm64_v8a.apk split_config.xxhdpi.apk split_config.en.apk
   ```

4. **Sign in.** Add your Google account in Android Settings, then open Health and
   sign in. **Skip "Add Device" / pairing** - you only need the account session.

5. **Find your watch's encodedId.** It lives in the app's local database:

   ```powershell
   adb -s emulator-5554 pull /data/data/com.fitbit.FitbitMobile/databases
   # in device_database: SELECT encodedId FROM core_device WHERE deviceName='Sense 2';
   ```

6. **Dump the keys** with the Frida hook:

   ```powershell
   cd sense2/tools
   npm i frida-java-bridge frida-compile
   $pid = (adb -s emulator-5554 shell pidof com.fitbit.FitbitMobile).Trim()
   python avd_bowie_hook_runner.py <encodedId> --pid $pid
   ```

   The `[RAW_BODY ...]` line is the literal `keys.json` JSON.

7. **Turn it into a PSK** (local only):

   ```python
   import base64, json
   d = json.loads(raw)["data"]["attributes"]
   psk = base64.b64decode(d["primaryKey"]["key"]).hex()           # 16-byte hex
   ident = "MD-%08X-%08X" % (int(d["primaryKey"]["keyId"]),
                            d["primaryKey"]["expiration"]//1000)
   ```

8. **Export locally** (never commit):

   ```powershell
   $env:SENSE2_MD_ID  = $ident
   $env:SENSE2_MD_KEY = $psk
   $env:SENSE2_MD2_ID  = $ident2      # secondaryKey, optional
   $env:SENSE2_MD2_KEY = $psk2
   $env:SENSE2_ALLOW_BOOTSTRAP = "0"
   ```

9. **Run the authenticated probe** (phone Bluetooth off):

   ```powershell
   python md_probe.py
   ```

   You should see `[dtls] MD HANDSHAKE COMPLETE identities= [b'MD-...']` and the
   `2.05` responses below.

Keep in mind the ~30-day rotation: when the primary expires, swap in the secondary
(and re-fetch for the next pair).


## The complete Sense 2 CoAP surface & what you can build with it

### Route table (BOOTSTRAP vs MD-)

`n/p` = not probed in that mode.

| Route | BOOTSTRAP | MD- | Meaning |
|---|---|---|---|
| `device/info` | 2.05 | 2.05 | identity, firmware, battery, subsystem versions |
| `sync/dump` | 2.05 | n/p | 1024-byte blockwise encrypted sync megadump |
| `sync/config` | 4.01 | **2.05** | background sync enabled/interval |
| `sync/status` | 4.01 | **2.05** | sync status |
| `sync/request` | 4.04 | n/p | sync trigger (watch side) |
| `sync/response` | 4.05 (POST 4.12 / PUT 4.08) | n/p | cloud-encrypted payload upload |
| `liveactivity` | 4.01 | **2.05** | steps, distance, calories, HR, zone minutes |
| `time` | 4.01 | **2.05** | clock / timezone |
| `app/inbox/status` | 4.01 | **2.05** | inbox file map |
| `app/outbox` | 4.01 | **2.05** | outbox file map |
| `bt/classic/state` | 4.01 | **2.05** | classic-BT state |
| `bond/control` | 4.01 | **2.05** | bond state |
| `app/inbox` | 4.05 (POST 4.01) | 4.05 | file upload (POST) |
| `app/download/status` | 4.04 | 4.04 | install-progress poll |
| `sb/records` | 4.05 (POST 4.01) | 4.05 | switchboard records (POST) |
| `md/3d02` | 4.05 (POST 4.01) | 4.05 | vendor mobile-data mux |
| `md/1802` | 4.04 | 4.04 | interactive messages |
| `tiles/config` | 4.05 (**PUT 2.01**) | 4.05 | tile layout |
| `events` | 4.04 | 4.04 | watch -> host events (POST) |
| `eventsSecure` | 4.04 | 4.04 | watch -> host secure events |
| `settings` | 4.04 | 4.04 | not exposed on this firmware |
| `device/state`, `settings/capabilities`, `sb/reply`, `wifi/op/status`, `aspen/info`, `alarms`, `developer` | 4.04 | n/p | not registered on this firmware |
| `bt/classic/configure` | 4.05 (POST 4.01) | n/p | configure classic |
| `sb/delete-records` | 4.05 (POST 4.01) | n/p | destructive; not probed under MD |

The pattern is the whole point: `MD-` turns a pile of `4.01`s into `2.05`s. The `MD-`
key is exactly what `CoapGroupRequestFilter` checks.

### Unsolicited watch -> host requests

- `POST /events` - a varint event code (e.g. `0x72736574` = ASCII "rset").
- `POST /assistant/t2m` - vendor protobuf, e.g. `ca06 0608 00 1000 1800` (a nested
  `{1:0,2:0,3:0}` under field 105). This is the Assistant / voice bridge.
- `POST /md/3d02` - vendor mux carrying a 16-byte Fitbit UUID (the `...f17b` family),
  a timestamp, and small state fields.

### Decoded schemas

- **`device/info`**: field 11 = BLE MAC, 12 = battery mV, 13 = battery %, 14 = unix
  timestamp, 15 = asset string, 16 = repeated subsystem version submessages, 17 =
  model id (`60` = Sense 2); fields 3/4/5 encode the firmware version.
- **`liveactivity`** (`LiveActivity$Activity`): 1 timestamp, 2 steps, 3 distance,
  4 calories, 5 elevation, 6 active minutes, 7 heart rate, 8 HR confidence,
  9 daily zone minutes, 10 weekly zone minutes.
- **`time`**: 1 unix timestamp, 2 and 3 additional varints (likely zone/DST state;
  not yet named).
- **`sync/config`** (`SyncConfig$Config`): nested `background { individual { enabled, interval } }`
  - observed `enabled=1, interval=900` seconds.
- **`sync/status`** (`SyncStatus$Status`): nested status varint (observed `0`).
- **`bt/classic/state`**: 1 = state, 3 = 6-byte classic address.
- **`bond/control`** (`BondControl$Control`): 1 = bond state (observed `0`).
- **`tiles/config`** (`Tiles$Configuration`): repeated `Tile { id, provider { id,
  source { FitbitSource { id } } } }`.
- **`app/inbox`** `FileMetadata`: `appUuid`, `appBuildId`, `fileId`, `fileName`,
  `fileSize`, `fileCrc`. The CRC is integrity only; the phone app has no visible
  cryptographic bundle-signature check (the watch firmware does the real validation).

### The power of it

With a phone-equivalent CoAP session you can:

- Build a **local, offline telemetry monitor**: poll `liveactivity` for steps,
  calories and heart rate over BLE without the cloud.
- Make **raw encrypted sync-dump backups** (`sync/dump`), block by block.
- **Sync the clock and timezone** (`time`).
- Read and reason about **tile layouts** (`tiles/config`).
- Experiment with **notifications and the switchboard** (`sb/records`).
- Explore **companion file transfer / app install** (`app/inbox` + `app/download/status`).
- Observe **Assistant / vendor RPC** traffic (`/assistant/t2m`, `/md/3d02`).

It is a genuinely powerful foothold. It is just not a firmware jailbreak.


*Keep every key and identifier local. Nothing in this repository contains your PSKs,
your watch's address, or your account details - and it should stay that way.*
