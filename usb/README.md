# Fitbit Sense 2 - direct USB debug notes

## TL;DR

- **The official Fitbit cloud route is dead.** `api.fitbit.com/oauth2/token` returns
  **HTTP 410**: *"The legacy Fitbit Web API and OAuth 2.0 endpoints were
  decommissioned on October 30, 2026."* So the Fitbit SDK CLI can no longer log in,
  and the cloud developer relay cannot be used for a new session.
- **The watch's USB developer bridge still works.** It exposes a USB CDC interface
  named `CDC-FDB` (vendor `2687`, product `fd13`). The newest prerelease SDK CLI
  (`@fitbit/sdk-cli@1.8.0-pre.11`) includes a direct USB transport:
  USB bulk endpoints → **PULSE** framing → PULSE port `0x3e20` → **FDB JSON-RPC**.
- `fbusb.js` in this folder talks to that interface **without any Fitbit account,
  login, or cloud service**.
- This gives an **app-level** foothold: JS eval/REPL, screenshots, JS heap
  snapshots, app-bundle contents, and arbitrary FDB RPC. It does **not** unlock
  the bootloader or dump firmware.
- The Sense 2 is an **Ambiq Apollo4 Plus** (Cortex-M4F, on-chip MRAM, secure boot,
  secure debug). There is no public bootloader unlock. "Custom ROM" here means
  writing firmware from scratch; realistically a teardown + SWD/fault-injection
  project.

## What was verified

| Request | Result |
|---|---|
| `POST https://api.fitbit.com/oauth2/token` | `410 Gone` - legacy OAuth decommissioned 2026-10-30 |
| `GET https://api.fitbit.com/1/user/-/developer-relay/hosts.json` | `401` (relay alive, needs token) |
| `wss://027-v3-api-soa.fitbit.com:443/dbridge/` | `426 Upgrade Required` (relay alive) |

The relay endpoint is alive, but no new OAuth token can be minted, so the official
CLI login is a dead end.

## Hardware / security

- **SoC:** Ambiq Apollo4 Plus (per TechInsights teardown / arkivo spec data).
- **Security:** Secure Boot, secure OTA/wired update, secure debug, OTP key storage.
- **USB:** The Apollo4 Plus datasheet says USB is "only supported for firmware
  updates" - so the wired update/recovery path is worth investigating.
- **OS:** Fitbit OS (proprietary RTOS), not Android/Wear OS. No public source,
  no known unlock, no third-party native app support on Sense 2.

## PC setup

Use a PC with a USB port and the charging cable. The watch must be on its
charger with **Settings → Developer Bridge → USB debugging** enabled.

### Which cable?

The Sense 2 has no exposed USB port. Its only external connection is the
magnetic 4-pin charging connector on the back - and that connector is also the
USB port. The stock Fitbit cable (e.g. model 79-FB174RCC) is a normal USB cable
on the other end: USB-A (or USB-C) at the PC, magnetic pogo connector at the
watch. Two pins carry power and two carry USB `D+`/`D-`, which is how the watch
enumerates as `2687:fd13` when developer mode is on.

So: unplug the stock cable from the wall charger and plug it into the PC. No
special dock is needed.

Caveats:

- Many third-party/aftermarket magnetic cables are **charge-only** (only the two
  power pins are wired). Those will charge but never enumerate.
- Some USB hubs, charge-only ports, or bad cables will also fail. Plug straight
  into the PC if possible.
- Quick test: with the watch connected and USB debugging on, run
  `lsusb | grep 2687` (Linux) - you want `2687:fd13`. On Windows, Device Manager
  should show a new USB device (possibly "unknown" until a WinUSB/libusb driver
  is bound).
- The watch normally only enables the USB device interface while it is powered
  from the cable, so keep it attached.

### Linux (easiest)

```sh
sudo apt install -y nodejs npm libusb-1.0-0-dev build-essential
sudo tee /etc/udev/rules.d/99-fitbit-sdk.rules >/dev/null <<'EOF'
SUBSYSTEM=="usb", ATTRS{idVendor}=="2687", ATTRS{idProduct}=="fd13", GROUP="plugdev", TAG+="uaccess"
EOF
sudo udevadm control --reload-rules
# unplug/replug the watch

git clone https://github.com/Dxrmy/fitbit-sense2-re
cd fitbit-sense2-re/usb
npm install --ignore-scripts
node fbusb.js list
```

### macOS

```sh
brew install node libusb
git clone https://github.com/Dxrmy/fitbit-sense2-re
cd fitbit-sense2-re/usb
npm install --ignore-scripts
node fbusb.js list
```

### Windows

- Install Node.js (18/20/22 recommended).
- Install a WinUSB/libusb driver for the watch's `CDC-FDB` interface (Zadig is
  commonly used; select the Fitbit device and bind WinUSB/libusbK).
- Then:
  ```powershell
  git clone https://github.com/Dxrmy/fitbit-sense2-re
  cd fitbit-sense2-re\usb
  npm install --ignore-scripts
  node fbusb.js list
  ```
- WSL is not recommended for USB passthrough.

## Usage

```sh
node fbusb.js list                 # enumerate USB Fitbit devices
node fbusb.js info                 # FDB capabilities + device string
node fbusb.js eval '1 + 1'         # eval JS in the watch app context
node fbusb.js repl                 # interactive eval prompt
node fbusb.js screenshot shot.png  # capture the display
node fbusb.js heap heap.bin        # JS heap snapshot (if advertised)
node fbusb.js raw <method> '<json>'# arbitrary FDB JSON-RPC method
node fbusb.js contents <uuid> app  # list installed app bundle contents
```

Global options: `--name <substring>`, `--dump` (writes every FDB JSON message to
`fdb-*.log`).

### Useful first eval probes

```js
typeof require
Object.keys(globalThis)
typeof fetch
typeof fs
```

The evals run in the watch app's JS sandbox. Even if `fs` exists, it is restricted
to the app's private storage; it is not a firmware filesystem.

## If `list` finds nothing

- Watch on charger, **Developer Bridge → USB debugging** ON.
- Data cable (some charge-only cables don't work).
- Linux: `lsusb` should show `2687:fd13`; `lsusb -v -d 2687:fd13` should show an
  interface string `CDC-FDB`.
- Linux permissions: install the udev rule or run as root.
- Windows: bind the WinUSB/libusb driver to the CDC-FDB interface.
- `info` shows whether the device advertises `appHost.debug.app.evalToString`;
  if not, eval/REPL is unavailable on that firmware.
- If Node complains about a missing `usb` native binding, run
  `npm rebuild usb --build-from-source` (needs libusb headers + build tools).

## RE roadmap for bootloader/custom firmware

1. **Map the USB device.** Capture `lsusb -v` descriptors and USB traffic
   (Wireshark + USBPcap/libusb) in developer mode. Identify all interfaces,
   endpoints, and alternate settings.
2. **Look for recovery/DFU modes.** Try button-hold while plugging in, low battery,
   or failed-update states. Watch for new USB PIDs and Ambiq bootloader strings.
3. **Probe PULSE.** Only `0x3e20` (dev bridge) is known. Other ports may expose
   logs, filesystem, or update services. Use a custom client with `@fitbit/pulse`
   to open sockets and send/receive raw frames.
4. **Capture FDB.** `--dump` records the JSON-RPC conversation; this documents
   exactly what the app-side debug tools can do.
5. **Firmware acquisition.** OTA via the Fitbit app over BLE (needs the phone),
   USB wired update capture, or a physical flash dump.
6. **Hardware.** Teardown, identify SWD/test pads, check whether Apollo4 secure
   debug is locked. If it is, plan for glitching/fault injection; that is a
   research project, not a one-afternoon job.
7. **Custom firmware.** The Apollo4 Plus is supported by Zephyr and the Ambiq SDK,
   but you would be writing board support for the Sense 2's display, sensors,
   PMIC, and BLE from scratch.

## Risks

- Bootloader/firmware work can permanently brick the watch.
- Voids warranty; Google/Fitbit will not help.
- Anti-circumvention law varies by jurisdiction.
- It is a health device; don't rely on a modified unit for medical measurements.
