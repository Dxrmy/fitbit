# Fitbit Sense 2 (`rhea`) — USB / BLE reconnaissance

Supplementary recon for the **Sense 2** captured while the watch is attached to a
PC. This complements `../usb/` (which drives the `CDC-FDB` → PULSE → FDB JSON-RPC
developer bridge).

## Key point: two USB personalities

The same `2687:fd13` device looks different depending on watch state:

| Watch state | Enumeration | Behaviour |
|---|---|---|
| Developer Bridge / USB-debugging **OFF** (normal) | stock **CDC-ACM** (`02/02/01` + CDC Data `0A`) | host bulk-OUT is ACKed/consumed; bulk-IN `0x81` + interrupt `0x82` **NAK**; silent to all input |
| Developer Bridge / USB-debugging **ON** | `CDC-FDB` (see `../usb/`) | PULSE framing on port `0x3e20` → FDB JSON-RPC (eval/REPL/screenshots) |

So "silent USB" means **the FDB/PULSE service isn't running** (dev mode off), not
that the pipe is dead. The bulk OUT endpoint still completes/ACKs host writes.

## Files

- `reconnaissance_report.md` — full device/transport report (identity, USB
  descriptors, bus-level captures, BLE GATT map).
- `ble_dump.py` / `ble_read.py` — BLE GATT enumeration and unauthenticated reads
  via `bleak`.
- `parse_btsnoop.py` / `dump_goldengate.py` — decode `btsnooz_hci.log` (standard btsnoop,
  H4→ACL→L2CAP→ATT) and dump Goldengate frames chronologically
  (`abbaff01`/`abbaff02`).
- `extract_routes.py` — register-aware lookback over `OutgoingRequestBuilder` /
  `addResourceHandler` call sites to recover CoAP URI-Path strings.
- `dtls_psk.py` / `gg_live.py` — ctypes OpenSSL 3 DTLS 1.2 PSK server plus a
  Gattlink → IPv4/UDP → DTLS → CoAP driver; completes the `BOOTSTRAP` handshake
  over BLE and probes the watch's CoAP surface.
- `tools/parse_usbpcap.py` — minimal USBPcap `.pcap` parser (device descriptors,
  per-endpoint URB counts, payload samples).
- `tools/capture_usb_probe.py` — captures `\\.\USBPcap1` while writing a
  distinctive 64-byte payload to `COM5`; shows bulk-OUT completions vs IN NAKs.

## Bus-level evidence (USBPcap 1.5.4, `\\.\USBPcap1`)

- Descriptor: single config, 75 bytes (46 standard + 29 CDC functional: IAD,
  Header 1.10, ACM `0x06`, Union, Call Mgmt). No vendor / DFU / alt-mode.
- Host applies `SET_LINE_CODING` = **115200 8N1**, `SET_CONTROL_LINE_STATE` (DTR/RTS).
- Bulk OUT `0x01`: **completes, device consumes host bytes**.
- Bulk IN `0x81` + interrupt `0x82`: **NAK** (no data) until a valid frame.
- Idle port sits in **USB selective-suspend** (why passive probes show `0 URBs`);
  a real replug wakes it.

## Hardware

Ambiq Apollo4 Plus (Cortex-M4F, MRAM, secure boot / secure debug / OTP). No
public bootloader unlock; wired USB update + SWD/fault-injection are the
realistic firmware paths. See `../usb/README.md` for the RE roadmap.
