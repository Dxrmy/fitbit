# Breakthrough tests: inbox TLV, assistant writes, Switchboard popups, firmware floor

These are live MD- session results from a Sense 2, plus static analysis of the
phone app. No phone root, no bond, no unpairing. Device identifiers are omitted.

## app/inbox upload wire format

`InboxPayloadEncoder` concatenates two TLV entries:

```
TLV entry = 4-byte tag || 4-byte BIG_ENDIAN length || value
INFO    tag "pbuf"  value = InboxPayloadInfo protobuf
CONTENT tag "binr"  value = raw file chunk
```

`InboxPayloadInfo`: 1 appUuid, 2 appBuildId, 3 fileVersion, 4 fileName,
5 totalSizeBytes, 6 totalCrc, 7 startAddress.

A single-chunk POST with a pseudo app id returned **4.02 Bad Option** from the
watch, with `app/inbox/status` still empty, `app/download/status` 4.04, and
`md/4500` empty. A later attempt with the full blockwise TLV upload (Block1
option 27, block size exp `0x06`, `pbuf`/`binr` entries plus an inverted CRC32)
was rejected with **5.00** and `Invalid app id`, again with an empty inbox. The
watch validates `appUuid` and `appBuildId` firmware side, so a bundle has to pass
that check before anything lands.

A `.fba` is an outer ZIP plus an inner per-family component ZIP. The inner
manifest carries `uuid` and `buildId`, and device bytecode is JerryScript, not the
phone-side QuickJS. The JS toolchain has zero cryptographic signatures or
certificates: integrity is SHA-256 for partial-install diffing and PULSE CRC-32,
and a hypothetical signature member is never opened or sent. Developer Bridge needs
USB `CDC-FDB`, but a retail Sense 2 only exposes a silent `CDC-ACM`, and the Fitbit
OAuth2 relay is dead. Over BLE the phone selects `GoldenGateCommandHandler` and
POSTs `app/inbox` through the `pxw.b()` GattlinkService `ABBAFF00` check; it never
uses the legacy `md/50611` path, which is tier 1 fallback only. `DeviceBundleService`
is companion only, `acli.d(SIDE_LOADED)` only writes a phone-local DB record, and
`md/4500` (`SideloadedAppsTranslatorV2`) is a read-only inventory. The remaining
step is not a signature bypass; it is getting the watch to accept an app id it does
not already know, and that gate is watch side.

## assistant/m2t writes

- GET `voice/m2t` and GET `assistant/m2t` return 4.05; GET `audio/file` returns 4.04.
- `POST assistant/m2t` returns **2.04**. `dialog_request_id` is not required.
- `SET_ALERT` timer is confirmed live on the wrist: the watch posted `/assistant/t2m`
  back with alert IDs `bypass1` and `bypass2`.
- `LAUNCH_APP` (`Action` field 200, `LaunchApp{1 uuid, 200 general_args, 201
  exercise_args}`) triggered `/md/3d02` lifecycle `1` to `3`.
- A `DefaultDisplayCard` (title/subtitle/body) posted as `MobileToTracker{1
  dialog_request_id, 2 ux_content{101 card}}` returned 2.04 silently, with no UI.
- Schema: `MobileToTracker` field 1 `dialog_request_id`, 2 `ux_content`, 3 repeated
  `actions`, 4 `error_code`. Action oneof payloads: 100 `SetAlertPayload`, 101
  `DeleteAlertsPayload`, 102 `DeleteAlertPayload`, 103 `SetDoNotDisturb`, 104
  `SetNotificationIndicator`, 105 `StopCapture`, 200 `LaunchApp`. `Alert` fields: 1
  `alert_id`, 2 `type`, 3 `scheduled_time` uint32, 4 `label`, 5 `recurrence` uint32;
  `AlertType` UNKNOWN 0, REMINDER 1, TIMER 2, ALARM 3.

## Switchboard popups (sb/records)

`Switchboard.Record{1 recordId, 2 version, 3 configurations, 4 expressions}` with
`Configuration{1 cfgId, 32 SchedulerConfiguration{trigger, events}}`,
`Expression{1 expression id, 34 popup, 36 notificationCommon, 37 notificationCenter}`,
`PopupExpression{1 showEvent, 3 genericTemplate}` and
`PopupTemplateGeneric{1 icon, 2 title, 3 titleColor, 4 body, 5 importance, 6 actions}`.
The CoAP body is the raw Record protobuf.

Every swbid-typed id field is **FIXED32 (wire type 5)**: `Record` field 1
`recordId`, `Configuration` field 1 `cfgId`, `Expression` field 1 expression id,
`Event.context` field 2, and `DeleteRecordsCommand.record_ids`. `Event.swbid` field
1 is the exception and stays a varint: `0x30` activate, `0x31` and `0x32` dismiss.
The earlier `4.00` failures with `gg.proto.errordetails` code 764 came from encoding
switchboard ids as varint; a varint delete instead returns `4.15` with errordetails
`0x8006`. With fixed32 ids the record is accepted: `POST sb/records` returns **2.04
Changed** and `POST sb/delete-records` returns 2.04.

A `PopupExpression` (field 34) is required for both the popup and the haptic. A
haptic-only record with no `PopupExpression` returns `2.04` silently, and a record
with a popup but no `NotificationCommonExpression` (field 36) also stays silent. The
working record carries `NotificationCommonExpression` field 36,
`NotificationCenterExpression` field 37, and `PopupExpression` field 34. `hideEvent`
and `dismissEvent` use swbid `0x32`; the notification-center dismiss event is
`NotificationCenterExpression` field 3, which clears Notification Center cleanly.

`hapticPattern` is field 10. `0` silent; `1/2/4/6/7/8` buzz outside Sleep Mode with
roughly a 15 s cooldown; `3` and `5` are accepted with no perceived buzz; `9/10/11`
are rejected `5.00` with errordetails 766; `12` is accepted with `2.04` but silent.
Working sender: `notify_send.py`; full tables in `LIVE_MAPPING.md`.

## Voice routes

`voice/t2m` carries mic audio up (`rts`), `assistant/t2m` carries assistant events
up (`rtq`), `voice/m2t` and `assistant/m2t` carry `AssistantMobileToTracker`
messages down (`rtx`), and `audio/file` serves TTS blocks down (`rtp`,
`AudioFileRequest{filename, blockNumber}` -> `AudioFileResponse{frames,
timestampRange, lastBlock, error}`). `AudioResponse` is `{1 closedCaption,
2 token, 3 audioSource}`.

## md/e02 and the device command path

`md/e02` is `DeviceCommands`. `REMOVE_APP` is `0x0d` with a 16-byte UUID payload.
`0x12` is gated to `wxu.b == 0x4a`, which is product 74 (Fitbit Edge), not Sense 2
product 60. The stock app sends `0x12` from the System/details screen after a 10 s
wait, not at connect time. `md/3e00` has no smali reference at all; it is watch-side
and answers `08 00` = `{1:0}`.

## Firmware floor

- `btxy` is the `fitbit-pa.googleapis.com` gRPC client for
  `PrototypesHubServiceV4` (health, sleep and medical features), not firmware.
- libxp.so and libquickjs_jni.so contain no apollo, sbl, secure-boot or firmware
  strings. OTA is the AES-encrypted megadump path (authType AES, deviceCipher AES,
  hasMegadumpFwUpdate true). No plain firmware download exists at the software layer.
- GATT services `9f819e56`, `5444070e`, `4eee1c00` have no matches in the app or in
  either native library. They are watch-side vendor services. Their CCCDs start at
  `0000` (opt-in); `0100` and `0200` commit after subscribe, with zero events on
  notifications or an idle voice button.

Hardware floor summary: Apollo4 Plus with Secure Boot, secure debug and OTP keys.
A spare or cracked unit would need SWD/test-pad recon, and possibly SPI flash
probing, before any glitching. The Golden Gate work here is protocol-level only.
