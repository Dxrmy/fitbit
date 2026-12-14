# Sense 2 (`rhea`) - Golden Gate / USB / BLE toolkit

Everything for the Sense 2 in one place. **Start with [`GUIDE.md`](GUIDE.md)** - it
explains what is and isn't possible and walks through reproduction end to end. The
target is the Sense 2, product/model 60, firmware **60.20001.220.31**.

## TL;DR

- **BLE Golden Gate works.** A DTLS 1.2 PSK server on the PC completes a session
  with the watch and speaks CoAP. Under the public `BOOTSTRAP` key you can read
  `device/info` and `sync/dump`; with the watch's rotating `MD-` key you get
  phone-equivalent read access (`liveactivity`, `time`, `sync/config`,
  `sync/status`, `app/inbox/status`, `app/outbox`, `bt/classic/state`,
  `bond/control`, and more). Reads are only part of it: `POST sb/records`
  (`2.04 Changed`) sends custom notifications that render and vibrate, provided every
  swbid is fixed32 and the record carries a `PopupExpression`. `hapticPattern` 0 is
  silent, 1/2/4/6/7/8 buzz, 3/5 are accepted without a buzz, 9/10/11 are rejected, and
  12 is accepted but silent. `POST sb/delete-records` returns 2.04 and clears the
  record. App install over `app/inbox` is blocked: the watch answers the upload with
  `5.00` and `Invalid app id`.
- **Remote actions work.** `POST assistant/m2t` returns 2.04. A `SET_ALERT` timer fired
  on the wrist, `LAUNCH_APP` triggered the app lifecycle, and `dialog_request_id` is not
  required. `DefaultDisplayCard` returned 2.04 silently.
- **The live route list is verified.** Under `MD-`, `nfc/result` returns 2.05 and
  `nfc/command` returns 4.05 (POST only); `md/3e00` returns 2.05, `md/50602` is POST
  only (4.05 on GET), and `assistant/m2t` / `voice/m2t` accept POST with 2.04.
  Confirmed 4.04 negatives: DirectSettings `/settings` and `/settings/capabilities`,
  `aspen/*`, the WiFi family `md/3401` through `md/3705`, `md/4700`, and GET
  `md/1802`. `md/4700` AudioDevices is dead code in the APK and `md/1802` is watch to
  phone AIS. The full table is in [`LIVE_MAPPING.md`](LIVE_MAPPING.md).
- **Custom `.fba` sideloading is a dead end on retail.** Developer Bridge needs USB
  CDC-FDB but the retail watch exposes only a silent CDC-ACM, and the OAuth relay is
  gone. The BLE `app/inbox` path is rejected firmware-side with `5.00 Invalid app id`,
  and `md/4500` is read-only inventory.
- **USB is closed unless Developer Bridge is on.** In normal mode the watch is a
  stock `CDC-ACM` that consumes bulk-OUT but never replies (no PULSE/FDB service).
  With **Settings -> Developer Bridge -> USB debugging** it becomes `CDC-FDB` and
  `../usb/fbusb.js` works.

## Files

- [`GUIDE.md`](GUIDE.md) - the writeup: scope, security gaps used, reproduction
  (BOOTSTRAP and full `MD-` extraction), route table, decoded schemas, ideas.
- `reconnaissance_report.md` - raw device/transport report (identity, USB
  descriptors, bus captures, BLE GATT map, BOOTSTRAP session).
- [`LIVE_MAPPING.md`](LIVE_MAPPING.md) - live Golden Gate route sweep, mobile-data
  protocol tables, assistant/Switchboard schemas, and targeted write-test results.
- [`BREAKTHROUGH.md`](BREAKTHROUGH.md) - app/inbox TLV format, assistant/m2t and
  sb/records write results, voice routes, and the firmware floor summary.
- `visual_replay.py` - interactive replay of the working visual demos (display
  card, app launch, popup, caption) with Enter between each step.
- `dtls_psk.py` - ctypes OpenSSL 3 DTLS 1.2 PSK server. Keys come from the
  environment (`SENSE2_MD_ID`/`SENSE2_MD_KEY`, optional `SENSE2_MD2_*`,
  `SENSE2_ALLOW_BOOTSTRAP`); nothing is hardcoded except the public BOOTSTRAP key.
- `gg_live.py` - Gattlink -> IPv4/UDP -> DTLS -> CoAP driver and route prober.
- `md_probe.py` - read-only authenticated GET probe over the full verified route list
  (27 or more routes), including `nfc/result`, `nfc/command`, `md/3e00`, `md/4500`,
  `md/4700`, `md/1802`, `assistant/m2t`, `voice/m2t`, `settings`, `aspen/*`, and the
  WiFi `md/3401` to `md/3705` family. Decodes `liveactivity`, `time`, `sync/config`, and
  ACKs unsolicited watch requests; 4.04 and 4.05 on gaps are expected.
- `notify_send.py` - sends a custom vibrating notification with fixed32 ids, then cleans
  up with fixed32 `sb/delete-records` (2.04); keys come only from environment variables.
  `--icon` takes a numeric id or a named preset from the `oww.smali` app-icon map (table
  values 133 to 226, fallbacks 128 to 131, presets such as `fitbit`, `gmail`, `discord`,
  `whatsapp`, `mail`, `call`, `calendar`). `--keep-sec N` holds the record N seconds
  before deleting. The `--haptic` ladder is 0 silent, 1/2/4/6/7/8 buzz, 3/5 no buzz,
  9/10/11 rejected.
- `ble_dump.py` / `ble_read.py` - GATT enumeration and unauthenticated reads.
- `parse_btsnoop.py` / `dump_goldengate.py` - decode `btsnooz_hci.log` and dump
  Golden Gate frames.
- `extract_routes.py` - recover CoAP URI-Path strings from APK smali.
- `tools/avd_bowie_hook.js` + `tools/avd_bowie_hook_runner.py` - Frida hook that
  dumps `keys.json` from a rooted `google_apis` AVD (see GUIDE path B).
- `tools/parse_usbpcap.py` / `tools/capture_usb_probe.py` - USB bus-level helpers.

## Quick start

BOOTSTRAP mode (no account, no AVD):

```powershell
$env:SENSE2_ALLOW_BOOTSTRAP = "1"
python gg_live.py
```

Full `MD-` session: follow Path B in [`GUIDE.md`](GUIDE.md), then:

```powershell
$env:SENSE2_MD_ID = "MD-<keyid_hex>-<expiry_hex>"
$env:SENSE2_MD_KEY = "<16-byte hex>"
$env:SENSE2_ALLOW_BOOTSTRAP = "0"
python md_probe.py
```

Keep keys local. Nothing in this repo contains a real PSK, address, or account id.

## Hardware

Ambiq Apollo4 Plus (Cortex-M4F, MRAM, secure boot / secure debug / OTP). The
Golden Gate access here is protocol-level; firmware extraction would need physical
access (SWD/SPI or fault injection). See `../usb/README.md` for the USB side.
