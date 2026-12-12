# Fitbit Sense 2 / Versa 4 — Developer Bridge tools

Reverse-engineering notes and clients for the **Fitbit Sense 2** (and the closely
related **Versa 4**). The goal is to get as much access to the watch as possible
without relying on Fitbit's retired cloud services.

> **Status:** the official Fitbit Web API / OAuth was decommissioned on
> **2026-10-30**. Cloud-based Developer Bridge logins no longer work. The watch's
> **USB developer bridge still works**, and that is what this repo focuses on.

## What's here

| Path | Transport | Status |
|---|---|---|
| [`usb/`](usb/) | USB `CDC-FDB` over the stock charging cable → PULSE → FDB JSON-RPC | **Works**, no account needed |
| [`legacy/`](legacy/) | Fitbit cloud developer relay (OAuth) | **Dead** — kept for protocol reference |

The `usb/` tool (`fbusb.js`) talks directly to the watch over USB and gives you:

- device enumeration and FDB capability info
- JavaScript **eval** and an interactive **REPL** in the watch app sandbox
- **screenshots** and JS **heap snapshots**
- installed app-bundle **contents**
- arbitrary **FDB JSON-RPC** calls
- `--dump` of the full JSON-RPC conversation for traffic analysis

It does **not** unlock the bootloader, dump firmware, or bypass secure boot.

## Quick start (PC)

You need a PC with a USB port, the watch's stock charging cable, and developer
mode enabled on the watch (**Settings → Developer Bridge → USB debugging**).

```sh
git clone https://github.com/Dxrmy/fitbit
cd fitbit/usb
npm install --ignore-scripts
node fbusb.js list
```

Then:

```sh
node fbusb.js info
node fbusb.js repl
node fbusb.js screenshot shot.png
```

Linux also needs a udev rule for `2687:fd13`; Windows needs a WinUSB/libusb
driver bound to the `CDC-FDB` interface. See [`usb/README.md`](usb/README.md) for
cable details, per-platform setup, usage, and troubleshooting.

## Hardware reality check

- The Sense 2 is an **Ambiq Apollo4 Plus** (Cortex-M4F, on-chip MRAM), running a
  proprietary Fitbit RTOS — not Android or Wear OS.
- It has **Secure Boot**, **secure debug**, secure OTA/wired updates, and OTP key
  storage. There is no public bootloader unlock.
- "Custom ROM" therefore means writing board firmware from scratch
  (Zephyr / Ambiq SDK), including display, sensors, PMIC, and BLE support.
- The practical path is USB/PULSE/DFU exploration first, then a teardown with
  SWD and, if debug is locked, fault injection.

More detail and an RE roadmap: [`usb/README.md`](usb/README.md).

## Background

The official SDK CLI login is dead: `POST https://api.fitbit.com/oauth2/token`
returns **HTTP 410** ("legacy Fitbit Web API and OAuth 2.0 endpoints were
decommissioned on October 30, 2026"). The relay is technically still reachable,
but no new tokens can be issued.

The newest prerelease SDK CLI (`@fitbit/sdk-cli@1.8.0-pre.11`) added a direct USB
transport for the watch's `CDC-FDB` interface. `fbusb.js` reuses that transport
without any login, account, or cloud dependency.

## Sense 2 USB/BLE recon

See [`sense2/`](sense2/) for bus-level USB descriptor and traffic captures
(CDC-ACM in normal mode) plus the BLE GATT map. Key result: with Developer
Bridge **off** the watch is a stock CDC-ACM that consumes bulk-OUT but never
replies (the PULSE/FDB service is not running); with it **on**, use `usb/`.

## Disclaimer

For research and interoperability on hardware you own. Bootloader/firmware work
can permanently brick the device, voids the warranty, and may be restricted by
anti-circumvention law in your jurisdiction. It is a health device — do not rely
on a modified unit for medical measurements.
