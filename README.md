# Fitbit Sense 2 / Versa 4 - reverse engineering notes

Reverse-engineering notes and clients for the **Fitbit Sense 2** (and the closely
related **Versa 4**), focused on getting real access to the watch without relying on
Fitbit's retired cloud services. The target device here is the **Fitbit Sense 2**,
model id 60, running firmware **60.20001.220.31**.

> **Status:** the official Fitbit Web API / OAuth was decommissioned on
> **2026-10-30**, and the developer portal (`gam.fitbit.com`) was retired on
> **2026-11-28**. Cloud Developer Bridge logins no longer work. But the watch is
> not out of reach: over BLE we now run a **full Golden Gate CoAP session**
> authenticated with the watch's own `MD-` key. Start with
> [`sense2/GUIDE.md`](sense2/GUIDE.md).

## What's here

| Path | Transport | Status |
|---|---|---|
| [`sense2/GUIDE.md`](sense2/GUIDE.md) | BLE Golden Gate (Gattlink -> IPv4/UDP -> DTLS 1.2 PSK -> CoAP) | **Full CoAP session**, no phone root, no unpair |
| [`sense2/notify_send.py`](sense2/notify_send.py) | BLE Golden Gate `sb/records` | **Custom vibrating notifications** (fixed32 swbids, PopupExpression, hapticPattern 0 to 8) |
| [`usb/`](usb/) | USB `CDC-FDB` over the charging cable -> PULSE -> FDB JSON-RPC | Works **only** with Developer Bridge / USB debugging on |
| [`legacy/`](legacy/) | Fitbit cloud developer relay (OAuth) | Dead - kept for protocol reference |

Sending is now proven: `POST sb/records` returns `2.04`, and the popup renders and
vibrates on the watch. The `app/inbox` install path is not reachable: the watch rejects
the blockwise upload with CoAP `5.00` and `Invalid app id`.

## The short version

The Sense 2 speaks a DTLS-protected CoAP protocol called **Golden Gate** over BLE.
Two things make it reachable:

1. The watch will negotiate a session using the **public BOOTSTRAP PSK** that ships
   in the app, which is enough to read `device/info` and the encrypted `sync/dump`.
2. The watch's real per-device `MD-` PSK is still served by
   `android-api.fitbit.com/.../keys.json` for a normal Google-signed-in account. With
   that key you get phone-equivalent CoAP access.

Beyond reading routes, `POST sb/records` drives real custom notifications that render
and vibrate on the watch (`2.04 Changed`). Every switchboard id must be written as
fixed32, the record needs a `PopupExpression` for both the visual and the buzz, and
`hapticPattern` 0 through 8 covers the useful range, with known buzzing values. App
install over `app/inbox` is blocked at the watch, which answers the upload with `5.00`
and `Invalid app id`.

The detailed writeup, the route table, and step-by-step reproduction are in
[`sense2/GUIDE.md`](sense2/GUIDE.md). The full live route table (27 or more routes,
BOOTSTRAP vs MD-), the notification record layout, the NFC tables, and the icon map are
in [`sense2/LIVE_MAPPING.md`](sense2/LIVE_MAPPING.md).

## USB developer bridge

The USB path still works *only* when the watch is in `CDC-FDB` mode, i.e.
**Settings -> Developer Bridge -> USB debugging** enabled. `usb/fbusb.js` then gives
you FDB JSON-RPC (eval/REPL, screenshots, heap snapshots, app contents).

```sh
git clone https://github.com/Dxrmy/fitbit-sense2-re
cd fitbit-sense2-re/usb
npm install --ignore-scripts
node fbusb.js list
```

Linux needs a udev rule for `2687:fd13`; Windows needs a WinUSB/libusb driver bound
to the `CDC-FDB` interface. See [`usb/README.md`](usb/README.md).

## Hardware reality check

- The Sense 2 is an **Ambiq Apollo4 Plus** (Cortex-M4F, on-chip MRAM) running a
  proprietary Fitbit RTOS - not Android or Wear OS.
- It has **Secure Boot**, secure debug, secure OTA/wired update, and OTP key
  storage. There is no public bootloader unlock.
- The Golden Gate work in `sense2/` is a *protocol-level* win, not a firmware
  jailbreak. Bootloader/firmware extraction would still need physical access.

## Disclaimer

For research and interoperability on hardware you own. Firmware work can
permanently brick a device, voids the warranty, and may be restricted by
anti-circumvention law in your jurisdiction. It is a health device - do not rely on
a modified unit for medical measurements.
