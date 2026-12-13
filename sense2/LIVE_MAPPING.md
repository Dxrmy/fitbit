# Live Golden Gate mapping and targeted write tests

Everything below was observed over a live `MD-` authenticated DTLS session with a
Sense 2 from a Windows PC: no bond, no phone root, no unpairing. The phone's
Bluetooth was disabled over adb only to free the single Golden Gate connection
slot, and restored immediately after each run.

Stack: BLE GATT -> Gattlink -> IPv4/UDP (port 5684) -> DTLS 1.2 PSK (AES-128-CCM)
-> CoAP. The watch is the DTLS client, the PC is the server.

## Full route sweep (1,598 candidate paths)

Paths probed: every registered route string, all 42 advertised mobile-data
protocol IDs as `md/<hex>` (zero-padded and unpadded), plus a generated
route dictionary. Requests were paced at 4 in flight with continuous DTLS
draining, and every unsolicited watch CON request was ACKed. 1,598 of 1,598
paths were probed.

Non-4.04 answers (24 distinct routes):

| Route | Code | Content |
|---|---|---|
| `app/outbox`, `app/outbox/` | 2.05 | queued file list (FileMetadata) |
| `app/inbox` | 4.05 | GET refused, POST only |
| `app/inbox/status` | 2.05 | empty queue |
| `bond/control` | 2.05 | `{1:0}` |
| `bt/classic/configure` | 4.05 | GET refused, POST only |
| `bt/classic/state` | 2.05 | `{1:0, 3:<6-byte classic addr>}` |
| `device/info` | 2.05 | model 60, firmware 60.20001.220.31, serial, BLE addr |
| `liveactivity` | 2.05 | ts, steps, dist, cal, elev, hr, hrConf, dailyAZM, weeklyAZM |
| `location/hint` | 2.05 | 25-byte location blob (redacted here) |
| `md/3d02` | 4.05 | GET refused, POST only (app lifecycle) |
| `md/3e00` | 2.05 | `{1:0}` |
| `md/4500` | 2.05 | empty (sideloaded app inventory) |
| `md/606` | 2.05 | 114-byte device info (same shape as device/info) |
| `md/e02` | 4.05 | GET refused, POST only (device commands) |
| `pair/display` | 4.05 | PUT only |
| `sb/records`, `sb/delete-records` | 4.05 | GET refused, POST only |
| `sync/config` | 2.05 | `{1:{1:1, 2:900}}` |
| `sync/dump` | 2.05 | 1024-byte dump (header carries the watch wire id, redacted) |
| `sync/response` | 4.05 | PUT/POST only |
| `sync/status` | 2.05 | `{1:{1:1}}` |
| `tiles/config` | 4.05 | GET refused, PUT only |
| `time` | 2.05 | `{1:unix, 2:tz offset seconds, 3:tz id}` |
| `voice/settings` | 4.05 | GET refused |

Methods confirmed: GET for the 2.05 routes; POST for `app/inbox`, `sb/records`,
`sb/delete-records`, `bt/classic/configure`, `md/3d02`, `md/e02`; PUT for
`bond/control`, `tiles/config`, `pair/display`, `sync/response`, `sync/config`,
`location/hint`; DELETE for `app/outbox/`.

A `PUT tiles/config` with an empty body returned 2.01 Created under the public
BOOTSTRAP key. This is recorded as an observation only; no write script is
shipped here.

## Observe:0 verdict

RFC 7641 Observe with a zero-length value was sent to `liveactivity`,
`sync/status`, `app/inbox/status` and `device/info`. Every response was 2.05
with no Observe option. The watch does not accept observe subscriptions on these
resources, so polling GET `liveactivity` is the way to read live HR/steps.

## Interactive capture

Five guided 35-second stages (wrist/HR, voice assistant, apps, exercise, tiles)
with `liveactivity` polled every 10 seconds:

- Live HR moved between 67 and 74 bpm, hrConf 2 -> 3, while steps/dist/cal/elev
  stayed stable. This confirms on-wrist HR is readable over CoAP.
- The watch pushes `md/3d02` POSTs for each running app, with message states
  1/3/2/5 in field 3. Field 1 is the app UUID, field 2 an app-specific hash,
  field 4 zero. Nine app UUIDs were seen:
  `0000185e`, `000013f7`, `000013ec`, `000013fe`, `9ccccaca`, `0000187c`,
  `000013f2`, `000013f1`, `000013ee` (all with the `-0000-4000-8000-000000f17b17`
  suffix).
- `0000187c` is the FitbitMobile app UUID: the app calls
  `AppInstallService.apps(packageName)` with it.
- The watch also pushes `sync/request` `{1:"DEVICE_BGSYNC", 2:<hash>, 3:22|23}`,
  `events` (event ids seen decoded as "rset" and "aofl"), and `assistant/t2m`
  `{105:<bytes>}`.
- `app/outbox` held one 52-byte FileMetadata entry: app UUID `00001854`, fileId 4,
  fileName `wakeup.dat`. The file itself had been drained by the time of a later
  pull.

## Mobile-data protocol tables

`ProtobufTranslatorsRegistry` maps exactly 10 IDs:

| ID | Translator |
|---|---|
| 0x3401 | WifiStatusResponseTranslator |
| 0x3402 | WifiInfoResponseTranslator |
| 0x3501 | WifiScanTranslator |
| 0x3601 | WifiConfiguredListTranslator |
| 0x4700 | AudioDevicesTranslator |
| 0x4500 | SideloadedAppsTranslatorV2 |
| 0x3d02 | AppLifecycleEventResponseTranslatorV2 |
| 0x1802 | SmallDataTranslator |
| 0x0606 | DeviceInfoTranslator |
| 0x3b00 | NfcResultTranslator |

`md/4500` carries `AppSideloadedList.SideloadedApps { 1: repeated AppInfoEntry
{ 1: appUuid, 2: appBuildId, 3: appName } }`, translated to a `sideloaded` list
plus `count`. `md/e02` carries `DeviceCommands.Commands { 1: repeated Command
{ 1: code int32, 2: payload bytes } }`; the phone only sends code 0x12 (no
payload). There is no code enum on the phone side.

## Assistant bridge

Resources: `voice/t2m` and `assistant/t2m` (watch to phone), `voice/m2t` and
`assistant/m2t` (phone to watch). The phone sends `AssistantMobileToTracker`
messages with POST, raw protobuf body, no content-format option.

`Action` oneof fields: 100 SET_ALERT, 101 DELETE_ALERTS, 102 DELETE_ALERT,
103 SET_DND, 104 SET_NOTIFICATION_INDICATOR, 105 STOP_CAPTURE, 200 LAUNCH_APP
(`AssistantCommon.LaunchApp`).

`MobileToTracker` fields: 1 dialog_request_id (string), 2 UXContent, 3 actions,
4 error_code. `UXContent` fields include 1 audio_responses, 2 voice continuation,
3 standard view, 101 default display card, 102 list display card, 103 weather
card. `DefaultDisplayCard` is `{1 title, 2 subtitle, 3 body}`. `AudioResponse` is
`{1 closed_caption, 2 token, 3 audioSource}`.

Test A: POST `assistant/m2t` with a `MobileToTracker` carrying a
`DefaultDisplayCard` (title "PC Connected", subtitle "Golden Gate", body
"Direct CoAP test") returned **2.04 Changed**. The watch pushed an `/events`
POST during the exchange.

## Switchboard records (sb/records)

`Switchboard.Record` fields: 1 swbid, 2 version, 3 configurations,
4 expressions. `Configuration` is `{1 swbid, 32 SchedulerConfiguration,
33 TimeToLiveConfiguration}`. `SchedulerConfiguration` is `{1 trigger, 2 events,
...}`, with trigger values IMMEDIATE=0, RELATIVE_OFFSET, ABSOLUTE, RECURRING.
`Event` is `{1 swbid, 2 context}`. `Expression` is `{1 swbid, 34 popup, 35
notification center, 36 notification common, 38 app launch, 39 trigger, 40
snooze}`. `PopupExpression` is `{1 show_event (repeated Event), 2 hide_event,
3 generic template, 4 notification template, 5 incoming call template,
6 error template, 8 trigger template}`. `PopupTemplateGeneric` is
`{1 icon, 2 title, 3 title_color, 4 body, 5 importance, 6 actions}`.

`NotificationSenderCommandHandler` reads `map["record"]` and
`CoapNotificationRecordCreator.create([B)` posts it to `sb/records` with
`.body(bytes)`. No framing header is added: the CoAP body is the raw serialized
`Switchboard.Record` protobuf.

Test B: POST `sb/records` with a record (swbid 999001, version "0.4.10",
immediate scheduler event, popup generic template title "PC Test") returned
**4.00 Bad Request** with body `gg.proto.errordetails` and error code 764.
Cleanup POST `sb/delete-records` with record id 999001 returned **2.04 Changed**.
The record schema above is from smali, but this particular expression did not
pass the watch's validation.

## app/inbox file upload

`FileSenderCommandHandler.send(uuid, buildId, size, name, bytes)`:
1. GET `app/inbox/status` and look for a matching in-progress entry.
2. POST `app/inbox` with `AppInboxPayloadinfo.InboxPayloadInfo` chunks
   (start address + chunk bytes); progress is polled on `app/download/status`.
3. Metadata travels as a mobile-data map: appUuid, appBuildId, fileId,
   fileName, fileCRC, fileSize (`OutboxStatusExtKt`).

The phone does not check the app signature, only the CRC. The watch verifies.

## app/outbox file download

`CoapFileOutboxResource`: list is GET `app/outbox`; file read is GET
`app/outbox/<fileId>` with StartOffset option **2048** (`0x800`, unsigned int,
minimal length, empty for 0); delete is DELETE `app/outbox/<fileId>` with
`action=` 0/1/2. A read of `app/outbox/4` after the queue drained returned 4.04
with `gg.proto.errordetails` code 490, which shows the option was accepted but
the file no longer existed.
