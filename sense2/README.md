# Sense 2 (`rhea`) - Golden Gate / USB / BLE toolkit

Everything for the Sense 2 in one place. **Start with [`GUIDE.md`](GUIDE.md)** - it
explains what is and isn't possible and walks through reproduction end to end.

## TL;DR

- **BLE Golden Gate works.** A DTLS 1.2 PSK server on the PC completes a session
  with the watch and speaks CoAP. Under the public `BOOTSTRAP` key you can read
  `device/info` and `sync/dump`; with the watch's rotating `MD-` key you get
  phone-equivalent read access (`liveactivity`, `time`, `sync/config`,
  `sync/status`, `app/inbox/status`, `app/outbox`, `bt/classic/state`,
  `bond/control`, and more).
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
- `md_probe.py` - read-only authenticated probe (decodes `liveactivity`, `time`,
  `sync/config`, ... and ACKs unsolicited watch requests).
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
