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

A single-chunk POST with a random non-system app UUID and a 16-byte payload got
**4.02 Bad Option** from the watch, with `app/inbox/status` still empty,
`app/download/status` 4.04, and `md/4500` empty. The route accepted the shape but
the payload was not a valid signed app bundle. `@fitbit/app-package` can pack a
real minimal bundle for a future run.

## assistant/m2t writes

- GET `voice/m2t` and GET `assistant/m2t` return 4.05; GET `audio/file` returns 4.04.
- `LAUNCH_APP` (`Action` field 200, `AssistantCommon.LaunchApp{1 uuid, 200 generalArgs,
  201 exerciseArgs}`) posted with either a UTF-8 UUID string or 16 raw UUID bytes
  returned **2.04 Changed**. No `/md/3d02` lifecycle 1 -> 3 followed, so remote
  launch is accepted but not proven.
- A `DefaultDisplayCard` (title/subtitle/body) posted as `MobileToTracker{1 dialogId,
  2 UXContent{101 card}}` returned 2.04.

## Switchboard popups (sb/records)

`Switchboard.Record{1 swbid, 2 version, 3 configurations, 4 expressions}` with
`Configuration{1 swbid, 32 SchedulerConfiguration{trigger, events}}`,
`Expression{1 swbid, 34 popup, 36 notificationCenter}`,
`PopupExpression{1 showEvent, 3 genericTemplate}` and
`PopupTemplateGeneric{1 icon, 2 title, 3 titleColor, 4 body, 5 importance, 6 actions}`.
The CoAP body is the raw Record protobuf.

A popup record with both popup and notificationCenter expressions still returned
**4.00** with `gg.proto.errordetails` code 764. Deleting its id returned 2.04.
The record parses but fails watch-side validation; the required field combination
is still unknown.

## Voice routes

`voice/t2m` carries mic audio up (`rts`), `assistant/t2m` carries assistant events
up (`rtq`), `voice/m2t` and `assistant/m2t` carry `AssistantMobileToTracker`
messages down (`rtx`), and `audio/file` serves TTS blocks down (`rtp`,
`AudioFileRequest{filename, blockNumber}` -> `AudioFileResponse{frames,
timestampRange, lastBlock, error}`). `AudioResponse` is `{1 closedCaption,
2 token, 3 audioSource}`.

## md/e02 and the device command path

`adua.b(Wxu device descriptor, Golden Gate peripheral)` waits on a computed delay
and then `adtv` posts `DeviceCommands.Commands{Command{code 0x12}}` (no payload)
to `md/e02`. There is no code enum on the phone and no other DeviceCommands code
in smali. `md/3e00` has no smali reference at all; it is watch-side.

## Firmware floor

- `btxy` is the `fitbit-pa.googleapis.com` gRPC client for
  `PrototypesHubServiceV4` (health, sleep and medical features), not firmware.
- libxp.so and libquickjs_jni.so contain no apollo, sbl, secure-boot or firmware
  strings. OTA is the AES-encrypted megadump path (authType AES, deviceCipher AES,
  hasMegadumpFwUpdate true). No plain firmware download exists at the software layer.
- GATT services `9f819e56`, `5444070e`, `4eee1c00` have no matches in the app or in
  either native library. They are watch-side vendor services.

Hardware floor summary: Apollo4 Plus with Secure Boot, secure debug and OTP keys.
A spare or cracked unit would need SWD/test-pad recon, and possibly SPI flash
probing, before any glitching. The Golden Gate work here is protocol-level only.
