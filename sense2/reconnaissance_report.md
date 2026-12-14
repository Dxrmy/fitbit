# Fitbit Sense 2 (`rhea`) - Reconnaissance & Dump Report

**Date:** December 12, 2026  
**Target Device:** Fitbit Sense 2 (Codename: `rhea`)  
**Goal:** Software/protocol reconnaissance from Windows PC (USB, Serial, BLE)

**Live update:** see [`LIVE_MAPPING.md`](LIVE_MAPPING.md) for the full Golden Gate
route sweep, protocol tables, and targeted write tests.


## 1. Device Identification

| Field | Value | Source |
|---|---|---|
| **Device Name** | `Sense 2` | USB Bus Reported Desc / BLE GAP (`2a00`) |
| **Manufacturer** | `Fitbit` | BLE DIS (`2a29`) |
| **Model Number** | `60` | BLE DIS (`2a24`) |
| **Serial Number** | `<SERIAL>` | BLE DIS (`2a25`) |
| **USB Serial Prefix** | `<USB_SERIAL>` | USB InstanceId |
| **Firmware Revision** | `60.20001.220.31` | BLE DIS (`2a26`) |
| **Hardware Revision** | *(empty)* | BLE DIS (`2a27`) |
| **Software Revision** | *(empty)* | BLE DIS (`2a28`) |
| **BLE MAC Address** | `<WATCH_BLE_MAC>` | BLE Scanner |
| **Advertised BLE UUID** | `0000fd62-0000-1000-8000-00805f9b34fb` | BLE Advertisement |


## 2. USB Enumeration & Probing

### Parent Composite Device
* **InstanceId:** `USB\VID_2687&PID_FD13\<USB_SERIAL>`
* **Hardware IDs:** `USB\VID_2687&PID_FD13&REV_1010`, `USB\VID_2687&PID_FD13`
* **Compatible IDs:** `USB\COMPAT_VID_2687&DevClass_00&SubClass_00&Prot00`, `USB\DevClass_00&SubClass_00&Prot_00`
* **Bus Reported Description:** `Sense 2`
* **Driver / Service:** `USB Composite Device` (`usbccgp`)
* **Location Info:** `Port_#<PORT>.Hub_#<HUB>`

### Interface 0 (`MI_00`) - CDC-ACM Serial Port
* **InstanceId:** `USB\VID_2687&PID_FD13&MI_00\<INSTANCE_ID>`
* **Hardware IDs:** `USB\VID_2687&PID_FD13&REV_1010&MI_00`, `USB\VID_2687&PID_FD13&MI_00`
* **Compatible IDs:** `USB\COMPAT_VID_2687&Class_02&SubClass_02&Prot_00` (USB CDC-ACM)
* **Bus Reported Description:** `CDC-ACM`
* **Friendly Name:** `USB Serial Device (<COM_PORT>)`
* **Driver / Service:** `USB Serial Device` (`usbser`)

### USB & Serial Test Results
* **Interactive Serial Probe (`<COM_PORT>`, 115200 8N1, DTR/RTS enabled):** Sent `\r\nhelp\r\n` - **no response** (silent).
* **Connect-Time Burst Capture (`<COM_PORT>`, 15s window on reconnect):** **No output** printed during early boot or enumeration.
* **Normal Hard Reboot (hold side button ~10s):** Dropped at `21:44:03`, re-enumerated ~29s later (`21:44:32`) as the exact same `VID_2687&PID_FD13`. No intermediate bootloader/DFU PID observed.
* **Button-Held Charger Attach:** Unplugged, held side button, snapped charger on (`21:47:01`), rebooted (`21:47:05`), re-enumerated ~29s later (`21:47:34`) as `VID_2687&PID_FD13`. No bootloader/DFU PID observed.

### USB Descriptor Capture (bus-level, PyUSB + USBPcap 1.5.4)
Full config descriptor = **75 bytes** (46 standard + 29 CDC functional). **Single configuration, single mode, alt setting 0 only.**
* **IAD** `08 0b 00 02 02 02 00 00` → CDC/ACM function across 2 interfaces.
* **CDC Header** `05 24 00 10 01` → CDC 1.10.
* **ACM** `04 24 02 06` → capabilities `0x06` (line coding/serial state + send break).
* **Union** `05 24 06 00 01` → master intf 0 → data intf 1.
* **Call Mgmt** `05 24 01 03 01` → handles call mgmt, data intf 1.
* Interface 0 (Comm) `02/02/01` = **CDC-ACM, protocol 0x01 (AT/v.25ter)**, interrupt IN `0x82` (64 B).
* Interface 1 (Data) `0A/00/00`, bulk OUT `0x01` / bulk IN `0x81` (64 B each). Interface string: `"CDC-ACM"`.
* **No** vendor-specific descriptors, **no** alt-mode switch to DFU/bootloader, **no** second configuration.

### USB Bulk Traffic Test (bus-level, USBPcap live on `\\.\USBPcap1`)
Real replug enumeration (not injected): GET_DESCRIPTOR device+config, `SET_CONFIGURATION(1)`, `SET_INTERFACE(1)`, then host sets **`SET_LINE_CODING` = 115200 8N1** (`00 c2 01 00 00 00 08`) and `SET_CONTROL_LINE_STATE` (DTR/RTS).
Bidirectional probe while writing a 64-byte `DE AD BE EF …` payload to `<COM_PORT>`:
* **Bulk OUT EP `0x01`:** **completed ×3, status 0** → the watch ACKs and consumes host data.
* **Bulk IN EP `0x81`:** no data, status `0xC0010000` (device NAKs until valid frame).
* **Interrupt IN EP `0x82` (serial state):** no data (NAKs).
* Note: idle port sits in **USB selective-suspend**, which is why passive probes earlier showed `0 URBs`; a real enumeration wakes it. Early "0 URBs" observations are a suspend artifact, not proof of a dead bus.

**Interpretation:** The CDC-ACM pipe is **live and reads host data**, but is a request/response device gated behind Fitbit's proprietary USB framing (same session/auth model as BLE `goldengate`). It does not answer generic serial/AT/NUL/0xFF input and exposes no shell, ADB, or DFU.

### USB PULSE / Developer-Bridge Framing Test
* The `@fitbit` SDK `USBSerialDevice` transport only activates when the CDC interface string is **`CDC-FDB`** (Fitbit Debug Bridge). This device advertises **`CDC-ACM`**, so the FDB/PULSE responder is not enabled in normal firmware.
* Regardless, correctly framed **PULSE** packets were sent over `<COM_PORT>` using Google's `@fitbit/pulse` framing - `0x00 + COBS(PPP[proto 0xC021] + CRC32-LE) + 0x00` - including LCP **Configure-Request**, **Echo-Request**, and **Terminate-Request**.
* **Result:** zero bytes returned on bulk IN `0x81` for every probe. Combined with the bus-level NAKs, this confirms there is **no PULSE/FDB, shell, AT, or DFU responder** in normal `CDC-ACM` operation.


## 3. Official SDK & Developer Bridge Status

* **Developer Portal (`gam.fitbit.com`):** Retired on **November 28, 2026** (redirects to Google Health). Accounts cannot be newly flagged to enable the hidden Developer Bridge menu on the phone app or watch.
* **Fitbit CLI (`@fitbit/sdk-cli@1.8.0-pre.10` with `FITBIT_QA_COMMANDS=1`):** Blocked at login. Legacy Fitbit Web API and OAuth 2.0 flows were retired on **October 30, 2026**, preventing CLI authentication.


## 4. BLE GATT Service & Characteristic Map

**Target:** `<WATCH_BLE_MAC>` (`Sense 2`)

| Service UUID | Service Name / Role | Characteristic UUID | Properties |
|---|---|---|---|
| `00001800-0000-1000-8000-00805f9b34fb` | Generic Access Profile | `00002a00-...` | `read` |
| | | `00002a01-...` | `read` |
| | | `00002a04-...` | `read` |
| | | `00002aa6-...` | `read` |
| `00001801-0000-1000-8000-00805f9b34fb` | Generic Attribute Profile | `00002a05-...` | `indicate` |
| `0000180a-0000-1000-8000-00805f9b34fb` | Device Information | `00002a29-...` (Manufacturer) | `read` |
| | | `00002a24-...` (Model) | `read` |
| | | `00002a25-...` (Serial) | `read` |
| | | `00002a27-...` (HW Rev) | `read` |
| | | `00002a26-...` (FW Rev) | `read` |
| | | `00002a28-...` (SW Rev) | `read` |
| | | `00002a23-...` (System ID) | `read` |
| | | `00002a2a-...` (Regulatory) | `read` |
| | | `00002a50-...` (PnP ID) | `read` |
| `abbafd00-e56a-484c-b832-8b17cf6cbfe8` | Golden Gate Link Config / Status | `abbafd01-...` | `read`, `notify` |
| | | `abbafd02-...` | `read`, `notify` |
| | | `abbafd03-...` | `read` |
| `abbaff00-e56a-484c-b832-8b17cf6cbfe8` | Golden Gate Gattlink (CoAP/DTLS) | `abbaff01-...` (RX) | `write-without-response` |
| | | `abbaff02-...` (TX) | `notify` |
| `ac2f0045-8182-4be5-91e0-2992e6b40ebb` | Fitbit Proprietary / Airlink | `ac2f0145-...` | `read` |
| | | `ac2f2745-...` | `write` |
| `9f819e56-2684-4793-89a8-c7102b4f5314` | Unknown Vendor Service | `9f819e56-...-c7102b4f5315` | `write-without-response` |
| `5444070e-51f1-4ec4-bc17-c27eb7b60400` | Unknown Vendor Service | `5444070e-...-c27eb7b60401` | `notify` |
| `4eee1c00-4133-479b-8663-02c84bdc14be` | Unknown Fitbit Service | `4eee1c01-...` | `indicate`, `notify` |
| | | `4eee1c02-...` | `write`, `write-without-response` |
| | | `4eee1c03-...` | `read` |
| | | `4eee1c04-...` | `indicate` |
| | | `4eee1c05-...` | `notify` |
| | | `4eee1c06-...` | `write`, `read`, `notify` |
| | | `4eee1c07-...` | `write`, `read`, `indicate` |

### Golden Gate Gattlink transport (from phone HCI snoop `btsnooz_hci.log`)

Android's `btsnooz` rollover file is a standard **btsnoop** log (magic `btsnoop\0`, version 1, datalink 1002). Parsing a live phone↔watch session maps the transport:

* **ATT handles:** phone→watch writes land on **`0x0052`** = `abbaff01` (RX, `write-without-response`); watch→phone notifies on **`0x0054`** = `abbaff02` (TX, `notify`), with 1:1 counts (161 writes / 162 notifies).
* **Gattlink framing (confirmed against Fitbit's open-source `goldengate` stack):**
  * `0x80` / `0x81 00 00` - link **reset / window negotiation**.
  * `0x4X` (single byte) - **ACK** (high nibble `0x4` = ACK, low nibble = sequence).
  * `NN 45 00` - a **data packet**: `seq=NN` followed by payload `0x45 0x00`, the **first two bytes of an IPv4 header**.
* **Golden Gate tunnels IPv4/UDP/DTLS over Gattlink.** The frames only *appear* to be 3 bytes because **Android's `btsnooz` log intentionally truncates ACL/ATT payloads**, hiding the rest of the IPv4/UDP/DTLS bytes.
* **Crypto:** the tunnel carries **DTLS on top of an `LE:SC` (Secure Connections) bond** (`keySize=16`). Because DTLS sits *inside* the SC-assured tunnel, a BLE man-in-the-middle cannot read or forge application traffic → **BLE MITM is a dead end.**
* **Not captured:** only link/keepalive traffic was present (truncated), so the actual Golden Gate app/auth handshake was not visible. Forcing `bluetooth_hci_snoop_log=2` on the retail Pixel 10 (Android 17, user build) **still produced only the filtered `btsnooz` writer** (no `btsnoop_hci.log`); the full/untruncated HCI path is clamped on non-debuggable builds, so complete protocol capture is not reachable without a `userdebug`/`eng` build or root.


## 5. Unauthenticated BLE Read Dump

| Characteristic UUID | Raw HEX | Decoded / Status | Notes |
|---|---|---|---|
| `00002a00-...` | `53656e73652032` | `'Sense 2'` | Device Name |
| `00002a01-...` | `0000` | `\x00\x00` | Appearance |
| `00002a04-...` | `ffffffff0000c800` | - | Preferred Connection Parameters |
| `00002aa6-...` | `00` | `\x00` | Central Address Resolution |
| `00002a29-...` | `466974626974` | `'Fitbit'` | Manufacturer Name |
| `00002a24-...` | `3630` | `'60'` | Model Number (`rhea`) |
| `00002a25-...` | `<SERIAL_HEX>` | `'<SERIAL>'` | Serial Number |
| `00002a27-...` | *(empty)* | `''` | Hardware Revision |
| `00002a26-...` | `36302e32303030312e3232302e3331` | `'60.20001.220.31'` | Firmware Revision |
| `00002a28-...` | *(empty)* | `''` | Software Revision |
| `00002a23-...` | `0000000000000000` | - | System ID |
| `00002a2a-...` | `00` | - | Regulatory Certification Data |
| `00002a50-...` | `00000000000000` | - | PnP ID |
| `abbafd01-...` | `0c000000c0030f0200` | - | Golden Gate Link Config (interval/latency/timeout/MTU) |
| `abbafd02-...` | `00000000000000` | - | Golden Gate Link Status (idle/unbonded) |
| `abbafd03-...` | *ERR* | `GATT Error 5: Insufficient Authentication` | Requires encrypted BLE bond |
| `ac2f0145-...` | `ac2f274581824be591e02992e6b40ebb` | - | Static 16-byte UUID pointing to `ac2f2745-...` |
| `4eee1c03-...` | *ERR* | `GATT Error 0x85 (133)` | Application-specific error (unauthenticated/out-of-state) |
| `4eee1c06-...` | *(empty)* | `''` | Empty until session active |
| `4eee1c07-...` | *(empty)* | `''` | Empty until session active |


## 6. Live Golden Gate Session over BLE (BOOTSTRAP PSK)

> A full **MD-** authenticated session was later established from the PC - see [`GUIDE.md`](GUIDE.md). The BOOTSTRAP details below remain accurate.

A DTLS 1.2 PSK **server** was implemented on the PC (Python `ctypes` over OpenSSL 3: `DTLS_server_method` + `SSL_CTX_set_psk_server_callback`) and driven over the watch's Gattlink service from an **unbonded, unencrypted** BLE connection (`abbaff01`/`abbaff02`, ConfirmationService `ac2f2745` <- `0x00`). Phone Bluetooth was turned off only to free the single Golden Gate slot; the watch's bond to the phone was never touched.

### Bootstrap key (hardcoded in app)
* `BootstrapTlsKeyResolverKt` (smali): PSK identity `"BOOTSTRAP"` (9 bytes); PSK key `81 06 54 e3 36 ad ca b0 a0 3c 60 f7 4a a0 b6 fb` (matches the public `golden-gate` bootstrap mechanism and `raphaelhauser/fitbit-air-mac`).

### PSK identity / fallback
* First ClientKeyExchange identity presented by the watch: **`MD-<keyId>-<expiry>`** (20 chars = `DTLS_PSK_IDENTITY_SIZE` 0x14 with `'-'` separator, per `MobileDataTlsKeyIdExtKt`).
* On rejection (`unknown_psk_identity`, 0x73) the watch resets Gattlink and retries with **`BOOTSTRAP`**, which is accepted -> handshake completes (`PSK-AES128-CCM`, DTLS 1.2).
* The `MD-` key is server-provisioned: `BowieApi` exposes `user/-/devices/device/{encoded-id}/keys.json`; `TlsKeyResolverRegistry` chains `HelloTlsKeyResolver` -> `BootstrapTlsKeyResolver`.

### Gattlink wire format (`xp/gattlink/gg_gattlink.c`)
* Control: `0x80` = RESET_REQUEST; `0x81` = RESET_COMPLETE followed by `[min_ver][max_ver][max_rx_window][max_tx_window]` (live: `81 00 00 08 08`).
* Data: bit7=0; bit6=WITH_ACK; bits[4:0]=ACK PSN (or PSN when no ACK); if WITH_ACK a PSN byte follows, then payload. 32-packet window.
* Golden Gate tunnels IPv4/UDP/DTLS: watch `169.254.0.3` <-> host `169.254.0.2`, UDP 5684.

### CoAP surface under BOOTSTRAP
GET unless noted:

| path | code | path | code |
|---|---|---|---|
| `.well-known/core` | `4.04` | `sb/records` | `4.05` (POST `4.01`) |
| `device/info` | **`2.05`** | `sb/delete-records` | `4.05` (POST `4.01`) |
| `device/state` | `4.04` | `md/3d02` | `4.05` (POST `4.01`) |
| `settings` | `4.04` | `md/1802` | `4.04` |
| `settings/capabilities` | `4.04` | `bond/control` | `4.01` |
| `sync/config` | `4.01` | `bt/classic/state` | `4.01` |
| `sync/status` | `4.01` | `bt/classic/configure` | `4.05` (POST `4.01`) |
| `sync/dump` | **`2.05`** | `tiles/config` | `4.05` (PUT **`2.01`**) |
| `sync/request` | `4.04` | `wifi/op/status` | `4.04` |
| `sync/response` | `4.05` (POST `4.12`, PUT `4.08`) | `liveactivity` | `4.01` |
| `app/inbox` | `4.05` (POST `4.01`) | `events` / `eventsSecure` | `4.04` |
| `app/inbox/status` | `4.01` | `aspen/info` | `4.04` |
| `app/outbox` | `4.01` | `alarms` | `4.04` |
| `app/download/status` | `4.04` | `time` | `4.01` |
| `sb/reply` | `4.04` | `developer`/`devbridge`/`fdb`/`debug`/`features`/`config`/`apps`/`system`/`logs` | `4.04` |

* `PUT tiles/config` returns **`2.01 Created`** (empty payload) under BOOTSTRAP.
* `POST` on `app/inbox`, `sb/records`, `sb/delete-records`, `md/3d02`, `bt/classic/configure` returns **`4.01`** (so the GET `4.05` is method-checked before `CoapGroupRequestFilter`).
* `sync/response` error payloads: POST `4.12` -> `ff 0a15 "gg.proto.errordetails" 10 d801`; PUT `4.08` -> `... 10 f401`.

### 2.05 payloads
* **device/info** (`64 45 1001 ... ff` + protobuf): field 11 = MAC `<WATCH_BLE_MAC>`, field 12 = battery mV (~4.39 V), field 13 = `100` (%), field 14 = unix timestamp, field 15 = asset string, field 16 = repeated subsystem version submessages, field 17 = `60` (model ID = Sense 2); fields 3/4/5 encode firmware `60.20001.220.31`.
* **sync/dump**: 1024-byte blockwise megadump; header contains serial `<SERIAL>`, remainder is high-entropy cloud-encrypted sync ciphertext (same architecture as the Fitbit Air).


## 7. Summary & Remaining Research Paths

* **MD- authenticated Golden Gate session achieved (see `GUIDE.md`):** a DTLS 1.2 PSK server on the PC, driven over Gattlink from an unbonded BLE connection, completes a handshake with the watch's rotating `MD-` PSK. Under `MD-`, routes that returned `4.01` with BOOTSTRAP return `2.05`: `liveactivity`, `time`, `sync/config`, `sync/status`, `app/inbox/status`, `app/outbox`, `bt/classic/state`, `bond/control`.
* **The `MD-` key is still served by the cloud:** `GET https://android-api.fitbit.com/1/user/-/devices/device/{encodedId}/keys.json` returns the watch's primary/secondary keys for a Google-signed-in account (verified on a Bluetooth-less emulator). The phone app stores them Keystore-wrapped; we extracted them from the app inside a rooted emulator, without touching the paired phone.
* **USB is closed in normal mode:** bulk OUT `0x01` completes but bulk IN `0x81` / interrupt `0x82` NAK, PULSE LCP gets no response, and the SDK requires the interface string `CDC-FDB` while the device reports `CDC-ACM`. USB access requires the watch-side Developer Bridge to be ON.
* **Bootloader unlock / custom ROM is not a software path on retail Sense 2:** the device only enumerates `PID_FD13` (no DFU/bootloader PID), exposes no vendor commands, and runs a secure-boot-enforced Ambiq-class SoC with signed firmware and secure debug. This work is protocol-level CoAP control, not a firmware jailbreak.
* **Passive HCI capture is still truncated on retail:** the production phone clamps the snoop log to filtered `btsnooz`, but this no longer blocks the work - we drove the protocol live from the PC instead.
* **Firmware extraction:** requires physical teardown (SWD/JTAG/UART) or reading SPI/QSPI flash (subject to readout protection and secure boot).
* **`app/inbox` over `MD-` was tested:** a blockwise upload reached the watch and was rejected with `5.00` and `Invalid app id`. The framing is understood, but the watch validates `appUuid` and `appBuildId` firmware side and refuses unknown bundles, so custom `.fba` sideloading is a dead end on retail hardware. See `LIVE_MAPPING.md` for the transport and the install dead ends.
