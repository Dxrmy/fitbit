# Live Golden Gate mapping and targeted write tests

This document is the main technical reference for the live Sense 2 work. Everything
below was observed over a live `MD-` authenticated DTLS 1.2 PSK CoAP session with a
Sense 2, model id 60, firmware 60.20001.220.31, codename rhea, driven from a Windows
PC: no bond, no phone root, no unpairing. The phone's Bluetooth was disabled over adb
only to free the single Golden Gate connection slot, and restored immediately after
each run.

Transport stack:

```text
BLE GATT -> Gattlink -> IPv4/UDP port 5684 -> DTLS 1.2 PSK (AES-128-CCM) -> CoAP
```

The watch is the DTLS client at 169.254.0.3 and the PC is the server at 169.254.0.2.
Serial, MAC, identity strings, and hex keys are device specific and are shown as
`<redacted>` throughout.

## Full live CoAP route table (BOOTSTRAP vs MD-)

Each cell is the CoAP response code for a GET unless the Notes column states
otherwise. `n/p` means the route was not probed in that mode.

| Route | BOOTSTRAP | MD- | Notes |
|---|---|---|---|
| device/info | 2.05 | 2.05 | identity, firmware, battery, subsystem versions |
| md/606 | n/p | 2.05 | 114B, same shape as device/info |
| liveactivity | 4.01 | 2.05 | ts, steps, dist, cal, elev, hr, hrConf, dailyAZM, weeklyAZM |
| time | 4.01 | 2.05 | {1:unix, 2:tz offset seconds, 3:tz id} |
| sync/config | 4.01 | 2.05 | {1:{1:1, 2:900}} |
| sync/status | 4.01 | 2.05 | {1:{1:1}} |
| sync/dump | 2.05 | 2.05 | 1024B blockwise megadump, header serial redacted |
| sync/request | 4.04 | 4.04 | watch to phone trigger |
| sync/response | 4.05 | 4.05 | PUT/POST only, cloud-encrypted payload |
| app/inbox | 4.05 | 4.05 | POST only, blockwise upload |
| app/inbox/status | 4.01 | 2.05 | empty queue |
| app/outbox | 4.01 | 2.05 | queued FileMetadata list |
| app/outbox/ | 4.01 | 2.05 | same list |
| app/outbox/<id> | n/p | GET or DELETE | file read with StartOffset, delete with action |
| app/download/status | 4.04 | 4.04 | install progress poll |
| bond/control | 4.01 | 2.05 | {1:0} |
| bt/classic/state | 4.01 | 2.05 | {1:0, 3:<6-byte classic addr>} |
| bt/classic/configure | 4.05 | 4.05 | POST only |
| location/hint | n/p | 2.05 | 25-byte location blob, redacted |
| pair/display | n/p | 4.05 | PUT only |
| sb/records | 4.05 | 4.05 | GET refused; POST returns 2.04 |
| sb/delete-records | 4.05 | 4.05 | GET refused; POST returns 2.04 |
| md/3d02 | 4.05 | 4.05 | POST only; watch pushes app lifecycle |
| md/1802 | 4.04 | 4.04 | AIS small-data, watch to phone |
| md/3e00 | 4.04 | 2.05 | {1:0}, watch-hosted, phone never calls it |
| md/4500 | n/p | 2.05 | sideloaded app inventory |
| md/4700 | n/p | 4.04 | AudioDevices, orphaned on the phone |
| md/50602 | n/p | 4.05 | POST only, InteractiveLargeData |
| md/e02 | 4.05 | 4.05 | POST only, DeviceCommands |
| md/3401, md/3402, md/3501, md/3601 | n/p | 4.04 | WiFi translators, not hosted here |
| md/3701 to md/3705 | n/p | 4.04 | WiFi command translators, not hosted here |
| nfc/result | n/p | 2.05 | GET, TLV reply {tag, data} |
| nfc/command | n/p | 4.05 | GET refused, POST TLV |
| assistant/m2t | n/p | 4.05 GET, POST 2.04 | phone to watch |
| voice/m2t | n/p | 4.05 GET, POST 2.04 | phone to watch |
| assistant/t2m, voice/t2m | n/p | 4.04 from PC | phone-hosted; watch POSTs to phone |
| events, eventsSecure | 4.04 | 4.04 | watch to phone events |
| voice/settings | n/p | 4.05 | POST only |
| aspen/info, aspen/summary, aspen/saved_devices, aspen/settings/auto_connect | n/p | 4.04 | not hosted on Sense 2 firmware |
| settings, settings/capabilities | 4.04 | 4.04 | DirectSettings not hosted on Sense 2 |
| tiles/config | 4.05, PUT 2.01 | 4.05 | PUT only; no write script is shipped |

The sweep covers 27 or more live routes. Under `MD-` authentication the large 4.01
pile from the `BOOTSTRAP` key becomes a clean 2.05, so `MD-` unlocks nearly the whole
readable surface. The negative results are just as important as the positive ones:
the 4.04 responses are the proof that DirectSettings (`/settings`,
`/settings/capabilities`) is not hosted at all, that `aspen/*` is absent, that the
WiFi translators (`md/3401` through `md/3705`) do not live on this watch, that
`md/4700` AudioDevices is dead, and that a GET on `md/1802` is refused.

`tiles/config` is `Tiles$Configuration`: tile source 101 is `fitbitSource` and 102 is
`externalSource`, with 2 to 8 tiles. The empty-body `PUT tiles/config` 2.01 under the
`BOOTSTRAP` key is recorded as a factual observation only; no write script for it is
shipped.

## Working custom vibrating notifications over sb/records

Once the protobuf wire types are correct, `POST sb/records` returns 2.04 and
`POST sb/delete-records` returns 2.04. The earlier `4.00 Bad Request` with
`gg.proto.errordetails` code 764 was a wire type problem, not a schema problem.
Every swbid typed field in the Switchboard tree is FIXED32 (wire type 5), not a
varint. Delete ids are fixed32 too; sending a varint delete id returns 4.15 with
errordetails 0x8006.

Fields that must be written as fixed32:

- `Record.recordId` (field 1)
- `Configuration.cfgId` (field 1)
- `Expression` expression id (field 1)
- `Event.context` (field 2)
- `DeleteRecordsCommand.record_ids` (repeated field 1)

`Event.swbid` (field 1) is the exception: it is a varint enum-like value, 0x30 for
activate, 0x31 and 0x32 for dismiss.

Verified record layout:

```text
Record{1 fixed32 recordId, 2 "0.4.10", 3 Configuration scheduler, 3 Configuration ttl,
       4 Expression ncom, 4 Expression nce, 4 Expression popup}
Scheduler Configuration{1 fixed32 cfgId, 32 SchedulerConfiguration{
    1 varint trigger=IMMEDIATE, 2 Event{1 varint 0x30, 2 fixed32 popupExprId}}}
TTL Configuration{1 fixed32 cfgId, 33 TimeToLiveConfiguration{
    1 varint policy (PERMANENT=0, TRANSIENT=1, POSIX_TIMESTAMP=2),
    optional 2 importance, optional 3 posixTimestamp}}
NotificationCommonExpression (Expression field 36):
    1 appId string, 2 color varint, 3 icon varint, 4 appName string,
    5 title string, 6 content string, 7 timestamp int64, 8 subtitle string,
    9 notificationTemplate varint, 10 hapticPattern varint
NotificationCenterExpression (Expression field 37):
    1 ncomId varint, 2 activate Event, 3 dismiss Event
PopupExpression (Expression field 34):
    1 showEvent, 2 hideEvent, 3 genericTemplate,
    4 notificationTemplate{1 ncomId}, 5 incomingCall, 6 error, 8 trigger
Delete: POST sb/delete-records body = DeleteRecordsCommand.record_ids, repeated fixed32 field 1, one per record id
```

The hide and dismiss events carry swbid 0x32. The popup hide event is
`PopupExpression` field 2, and the notification-center dismiss event is
`NotificationCenterExpression` field 3. Firing both clears Notification Center cleanly.

A `PopupExpression` is required for both the visual and the haptic trigger. A record
that carries only a `NotificationCommonExpression` (with `hapticPattern` set but no
`PopupExpression`) is accepted with 2.04 but stays silent: no UI and no buzz. A record
that has a popup but lacks the `NotificationCommonExpression` is also silent. The
working record carries all three expressions: `PopupExpression` field 34,
`NotificationCommonExpression` field 36, and `NotificationCenterExpression` field 37.
In a live test, `hapticPattern` 4 with a scheduler but no popup returned 2.04 while the
operator felt no buzz and saw no UI.

Live hapticPattern results on the wrist:

| Pattern | Result |
|---|---|
| 0 | silent, means no haptic |
| 1, 2, 4, 6, 7, 8 | buzz on wrist outside Sleep Mode, roughly 15 s cooldown |
| 3, 5 | accepted but no perceived buzz |
| 9, 10, 11 | rejected by the watch with 5.00 and gg.proto.errordetails 766 |
| 12 | accepted with 2.04 but silent |

The usable range is 0 through 8, with 0 meaning no haptic; 3 and 5 are accepted but
produce no perceived buzz. The mapping from pattern id to waveform lives in watch
firmware, not in the APK.

Production notifications leave importance unset (0). A silent notification (one with
the SILENT_NOTIFICATION property present) omits the scheduler and the popup entirely,
so it has no buzz and no UI.

### Icons and templates

There is no template map and no haptic map in the APK. `getTemplateId` and
`getHapticId` are pass-through Integers that are copied straight into the protobuf and
omitted when null. There is exactly one static app-icon map, in `oww.smali` (class
`Loww`, field `a`), with 95 entries keyed by Android package id. The table values occupy
133 (0x85) through 226 (0xE2):

| idx | package | decimal | hex |
|---|---|---|---|
| 0 | com.facebook.katana | 133 | 0x85 |
| 1 | com.facebook.orca | 134 | 0x86 |
| 2 | com.facebook.mlite | 134 | 0x86 |
| 3 | com.fitbit.FitbitMobile | 135 | 0x87 |
| 4 | com.google.android.gm | 136 | 0x88 |
| 5 | com.google.android.talk | 137 | 0x89 |
| 6 | com.google.android.apps.maps | 138 | 0x8a |
| 7 | com.hipchat | 139 | 0x8b |
| 8 | com.instagram.android | 140 | 0x8c |
| 9 | com.kakao.talk | 141 | 0x8d |
| 10 | jp.naver.line.android | 142 | 0x8e |
| 11 | com.microsoft.office.outlook | 143 | 0x8f |
| 12 | com.pinterest | 144 | 0x90 |
| 13 | com.tencent.mobileqq | 145 | 0x91 |
| 14 | com.samsung.android.email.provider | 146 | 0x92 |
| 15 | com.skype.raider | 147 | 0x93 |
| 16 | com.Slack | 148 | 0x94 |
| 17 | com.snapchat.android | 149 | 0x95 |
| 18 | com.twitter.android | 150 | 0x96 |
| 19 | com.viber.voip | 151 | 0x97 |
| 20 | com.tencent.mm | 152 | 0x98 |
| 21 | com.whatsapp | 153 | 0x99 |
| 22 | com.yahoo.mobile.client.android.mail | 154 | 0x9a |
| 23 | com.amazon.mShop.android.shopping | 155 | 0x9b |
| 24 | com.amazon.windowshop | 155 | 0x9b |
| 25 | com.etrade.mobilepro.activity | 156 | 0x9c |
| 26 | flipboard.app | 157 | 0x9d |
| 27 | com.google.android.apps.fireball | 158 | 0x9e |
| 28 | com.google.android.apps.docs | 160 | 0xa0 |
| 29 | com.google.android.apps.tachyon | 161 | 0xa1 |
| 30 | com.google.android.apps.inbox | 162 | 0xa2 |
| 31 | com.google.android.googlequicksearchbox | 163 | 0xa3 |
| 32 | com.google.android.apps.walletnfcrel | 164 | 0xa4 |
| 33 | com.google.android.apps.gmoney | 164 | 0xa4 |
| 34 | kik.android | 165 | 0xa5 |
| 35 | com.linkedin.android | 166 | 0xa6 |
| 36 | me.lyft.android | 167 | 0xa7 |
| 37 | com.nextdoor | 168 | 0xa8 |
| 38 | com.nytimes.android | 169 | 0xa9 |
| 39 | com.pandora.android | 170 | 0xaa |
| 40 | com.starbucks.mobilecard | 171 | 0xab |
| 41 | com.strava | 172 | 0xac |
| 42 | com.surfline.android | 173 | 0xad |
| 43 | com.tinder | 174 | 0xae |
| 44 | com.ubercab | 175 | 0xaf |
| 45 | com.united.mobile.android | 176 | 0xb0 |
| 46 | com.venmo | 177 | 0xb1 |
| 47 | com.google.android.youtube | 178 | 0xb2 |
| 48 | com.android.mms | 185 | 0xb9 |
| 49 | com.google.android.apps.messaging | 185 | 0xb9 |
| 50 | com.samsung.android.messaging | 185 | 0xb9 |
| 51 | com.motorola.messaging | 185 | 0xb9 |
| 52 | com.verizon.messaging.vzmsgs | 186 | 0xba |
| 53 | com.samsung.android.calendar | 187 | 0xbb |
| 54 | org.telegram.messenger | 188 | 0xbc |
| 55 | com.spotify.music | 189 | 0xbd |
| 56 | com.android.dialer | 190 | 0xbe |
| 57 | com.google.android.dialer | 190 | 0xbe |
| 58 | com.samsung.android.dialer | 190 | 0xbe |
| 59 | com.discord | 191 | 0xbf |
| 60 | com.truecaller | 192 | 0xc0 |
| 61 | org.thoughtcrime.securesms | 193 | 0xc1 |
| 62 | com.google.android.calendar | 194 | 0xc2 |
| 63 | com.microsoft.teams | 195 | 0xc3 |
| 64 | com.oneplus.mms | 196 | 0xc4 |
| 65 | com.arlo.app | 197 | 0xc5 |
| 66 | com.textra | 198 | 0xc6 |
| 67 | com.life360.android.safetymapd | 199 | 0xc7 |
| 68 | com.whatsapp.w4b | 200 | 0xc8 |
| 69 | com.android.chrome | 201 | 0xc9 |
| 70 | com.tencent.qqlivei18n.us | 202 | 0xca |
| 71 | com.android.contacts | 203 | 0xcb |
| 72 | com.groupme.android | 204 | 0xcc |
| 73 | com.my.mail | 205 | 0xcd |
| 74 | me.bluemail.mail | 206 | 0xce |
| 75 | com.aol.mobile.aolapp | 207 | 0xcf |
| 76 | com.hualai | 208 | 0xd0 |
| 77 | com.sec.android.app.clockpackage | 209 | 0xd1 |
| 78 | com.google.android.deskclock | 209 | 0xd1 |
| 79 | com.zhiliaoapp.musically | 211 | 0xd3 |
| 80 | de.gmx.mobile.android.mail | 212 | 0xd4 |
| 81 | de.web.mobile.android.mail | 213 | 0xd5 |
| 82 | com.bamnetworks.mobile.android.gameday.atbat | 214 | 0xd6 |
| 83 | com.particlenews.newsbreak | 215 | 0xd7 |
| 84 | it.italiaonline.mail | 216 | 0xd8 |
| 85 | com.vivint.vivintsky | 217 | 0xd9 |
| 86 | com.boxer.email | 218 | 0xda |
| 87 | com.eterno | 219 | 0xdb |
| 88 | com.google.android.apps.dynamite | 220 | 0xdc |
| 89 | co.happybits.marcopolo | 221 | 0xdd |
| 90 | com.sec.android.app.sbrowser | 222 | 0xde |
| 91 | com.amazon.dee.app | 223 | 0xdf |
| 92 | com.ringapp | 224 | 0xe0 |
| 93 | com.apple.android.music | 225 | 0xe1 |
| 94 | com.google.android.apps.googlevoice | 226 | 0xe2 |

Live-verified icons on the wrist: 128 is a calendar (shows day 31), 129 is a generic
orange letter (email), 130 is a red missed call, 131 is green chat bubbles, 133 is
Facebook, 135 is the Fitbit logo, and 136 is Gmail.

When the package id is absent from the map, the fallback is keyed by the
`NotificationType` ordinal: CALENDAR 128, EMAIL 129, CALL and MISSED_CALL 130,
MESSAGING 131, and ALL_APPS none (no icon override). The fallbacks sit in 128 to 131
and the table values in 133 to 226, so the overall usable span is 128 to 226. Unused
ids inside the table span are 0x9f (159), 0xb3 through 0xb8 (179 to 184), and 0xd2 (210).

DirectSettings is dead on Sense 2. `GET /settings`, `PUT /settings`, and
`GET /settings/capabilities` all return 4.04, so the Vibration preference screen in the
phone app has no working transport to this watch. The missing vibration is therefore
not a DirectSettings intensity problem.

Generic wire helpers for the record path:

```python
import struct

def varint(n):
    out = bytearray()
    while True:
        b = n & 0x7f
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)

def field_varint(num, value):
    return varint((num << 3) | 0) + varint(value)

def field_fixed32(num, value):
    return varint((num << 3) | 5) + struct.pack("<I", value & 0xffffffff)
```

## Icon and template probing method

The probe built a normal notification record with a popup template, then swept the
icon id across the 95-entry table span while leaving the template at 0 or 1. Each icon
was posted with `sb/records`, observed on the wrist, and removed with a fixed32 delete.
The labels recorded were the calendar with 31, the orange letter, the red missed call,
the green chat bubbles, Facebook, Fitbit, and Gmail. Template 0 is the generic
bell-style layout and template 1 is the Fitbit layout. Template selection is cosmetic
and is not a reliable vibration control; the haptic pattern is. In one run template 1
was observed not to vibrate and in a later run it did. Live captures covered template
0 and template 1 with real icons, and template 1 with icon 0 (fitbiticon); template 0
with icon 0 was not separately captured.

## Remote actions over POST assistant/m2t

`POST assistant/m2t` returns 2.04 and drives remote actions on the watch. Confirmed
live:

- `SET_ALERT` timer fired on the wrist. The watch posted `/assistant/t2m` back with the
  alert IDs `bypass1` and `bypass2`.
- `LAUNCH_APP` triggered `/md/3d02` with app lifecycle 1 to 3.
- `dialog_request_id` is not required.
- `DefaultDisplayCard` returned 2.04 silently without rendering any UI.

Schema: `MobileToTracker{1 dialog_request_id, 2 ux_content, 3 repeated actions,
4 error_code}`. Action oneof payloads: 100 `SetAlertPayload`, 101 `DeleteAlertsPayload`,
102 `DeleteAlertPayload`, 103 `SetDoNotDisturb`, 104 `SetNotificationIndicator`,
105 `StopCapture`, 200 `LaunchApp`. Alert fields: 1 alert_id, 2 type, 3 scheduled_time
uint32, 4 label, 5 recurrence uint32. AlertType: UNKNOWN 0, REMINDER 1, TIMER 2,
ALARM 3. LaunchApp fields: 1 uuid, 200 general_args, 201 exercise_args.

## App transfer and install

Custom apps ship as `.fba` files. A `.fba` is an outer ZIP plus an inner per-family
component ZIP; the inner manifest carries `uuid` and `buildId`. The device bytecode is
JerryScript, not the phone-side QuickJS/Lightshade engine. The `@fitbit/*` toolchain in
play covers `app-package`, `sdk-cli`, `fdb-host`, `fdb-debugger`, and `pulse`.

The JS toolchain has zero cryptographic signatures or certificates. Integrity is
SHA-256 used for partial-install diffing plus a PULSE CRC-32. A hypothetical signature
member in the bundle is never opened or sent.

On Sense 2 (rhea) the phone selects `GoldenGateCommandHandler` and POSTs `app/inbox`
through the `pxw.b()` `GattlinkService` `ABBAFF00` check. It never uses the legacy
`md/50611` path; `md/50611` is the tier 1 legacy fallback only.

`app/inbox` is a blockwise upload using CoAP Block1 (option 27, block size exponent
0x06). The body is a "pbuf"/"binr" TLV framing and the metadata carries an inverted
CRC-32 (`~zlib.crc32(x) & 0xFFFFFFFF`). The watch validates `appUuid` and `appBuildId`
firmware-side and answers 5.00 with "Invalid app id". The phone app checks only the
CRC, while the watch enforces app id and bundle validation.

`DeviceBundleService` is companion-only. `acli.d(SIDE_LOADED)` only writes a
phone-local DB record. `md/4500` `SideloadedAppsTranslatorV2` is read-only inventory.

The Developer Bridge needs USB CDC-FDB. A retail Sense 2 only exposes a silent CDC-ACM
interface, and the Fitbit OAuth2 relay is dead, so the cloud dev bridge cannot be
reached either. The old `qxh` JSON-RPC shape over the relay was:

```text
initialize
app.install.stream.begin
io.write   (base64 chunks)
app.install.stream.finalize
```

This sideload path is independent of `app/inbox` but needs the dead cloud relay, so it
is a dead end on retail hardware.

For `app/outbox`: `GET app/outbox` lists FileMetadata, `GET app/outbox/<id>` reads a
file with the StartOffset option 2048 (0x800), and `DELETE app/outbox/<id>` deletes
with `action` 0, 1, or 2. A read after the queue drained returned 4.04 with
errordetails 490, which shows the option was accepted but the file was gone.

`md/e02` carries device commands: `DeviceCommands.Commands{1 repeated Command{1 code
int32, 2 payload bytes}}`. REMOVE_APP is code 0x0d with a 16-byte app UUID payload.
Code 0x12 is gated to device product id 74 (0x4a), which is the Fitbit Edge, not the
Sense 2 (product 60). The stock app sends 0x12 from the System/details screen after a
10 s wait, not at connect time, and never sends it to a Sense 2. `GET md/e02` is 4.05
(write only) and there is no phone-side consumer of commands received from the watch.

## NFC

`nfc/command` is phone to watch and `nfc/result` is watch to phone, both TLV. The TLV
format is 4 ASCII tag bytes, then a big-endian uint32 length, then the value. The tags
are "pbuf" (protobuf) and "binr" (raw APDU).

There are 20 operations from the sbm enum, with tag low32 values unsigned 0xfb000000
through 0xfb000013:

| field | operation | low32 | pbuf |
|---|---|---|---|
| f | GET_TRUST | 0xfb000000 | 08 80 80 80 d8 0f 10 00 18 00 |
| a | INITIALIZE_SE | 0xfb000001 | 08 81 80 80 d8 0f 10 00 18 00 |
| b | SET_AUTHENTICATION | 0xfb000002 | 08 82 80 80 d8 0f 10 00 18 00 |
| c | CHANGE_AUTHENTICATION | 0xfb000003 | 08 83 80 80 d8 0f 10 00 18 00 |
| d | CHECK_AUTHENTICATION | 0xfb000004 | 08 84 80 80 d8 0f 10 00 18 00 |
| e | VERIFY_AUTHENTICATION | 0xfb000005 | 08 85 80 80 d8 0f 10 00 18 00 |
| g | GET_CHALLENGE_NONCE | 0xfb000006 | 08 86 80 80 d8 0f 10 00 18 00 |
| o | INSTALL_SCRIPT | 0xfb000007 | 08 87 80 80 d8 0f 10 00 18 00 |
| j | INSERT_CARD | 0xfb000008 | 08 88 80 80 d8 0f 10 00 18 00 |
| k | UPDATE_CARD_META | 0xfb000009 | 08 89 80 80 d8 0f 10 00 18 00 |
| l | DELETE_CARD | 0xfb00000a | 08 8a 80 80 d8 0f 10 00 18 00 |
| p | EXECUTE_PERSO_APDU | 0xfb00000b | 08 8b 80 80 d8 0f 10 00 18 00 |
| n | SEND_CARD_ART | 0xfb00000c | 08 8c 80 80 d8 0f 10 00 18 00 |
| q | RUN_LOADER_SERVICE_SCRIPT | 0xfb00000d | 08 8d 80 80 d8 0f 10 00 18 00 |
| r | FETCH_SE_ID | 0xfb00000e | 08 8e 80 80 d8 0f 10 00 18 00 |
| m | DELETE_CARD_META | 0xfb00000f | 08 8f 80 80 d8 0f 10 00 18 00 |
| h | DEVICE_LOCK | 0xfb000010 | 08 90 80 80 d8 0f 10 00 18 00 |
| i | SET_DEVICE_LOCK | 0xfb000011 | 08 91 80 80 d8 0f 10 00 18 00 |
| s | SEND_SE_SELECT | 0xfb000012 | 08 92 80 80 d8 0f 10 00 18 00 |
| t | RAW_COMMAND_LIST | 0xfb000013 | 08 93 80 80 d8 0f 10 00 18 00 |

The tag field is a 5-byte unsigned varint of the low 32 bits, not a 10-byte
sign-extended varint. `dataId` and `abortPrevious` are presence-tracked optional int32
fields and are always serialized, so `10 00 18 00` appears even when both are zero.

The `nfc/result` reply carries `pbuf = NfcResult.Result{1 int32 tag}` and `binr = raw
data`; the translator yields `{tag:int, data:byte[]}`. The phone reader forwards only
`data` and ignores `tag`, and no reply-tag constant table exists.

The APDU itself is BER-TLV: tag `sbh` 0xC9 wraps the Apdu, tag `sbg` `A0 00` is the
GetTrust operation. Live `GET_TRUST` returns 4.15 with err 782 because of the watch SE
state gate, so no secure-element exchange completes.

Live: `GET nfc/result` returns 2.05 and `GET nfc/command` returns 4.05 (POST only).
`nfc/command` is protocol 0x50a00 and `nfc/result` is 0x3b00.

## md/1802 AIS small-data

Schema: `TrackerToMobileSmallData{1 app_uuid bytes, 2 app_build_id int64, 3 data
bytes}`. The `DefaultUnsolicitedDataResourceHandler` that would consume it is gated by
capability bit 0x100000. A live `GET md/1802` is 4.04. A blind POST would translate
and then likely drop without a stream context, so it is watch-to-phone only in practice.

## Lightshade

`libquickjs_jni.so` is Google Lightshade QuickJS, with JNI isolate families
`IsolateImpl` and `QuickJsSandboxIsolate`. Bundles are bytecode, loaded through
`LightshadeViewModel` into `IsolateImpl.nativeLoadBytecode`, with a payload limit of
1,048,576 bytes. No bundle assets ship in the APK. It is the phone companion engine.

`fetch_override.ts` replaces `window.fetch` and routes through
`CompanionJsBridge.checkAndIntercept(url, method, body, headersJson)`, which uses an
OAuth host client.

The `bvyc` ChannelEnvelope is: field 1 channel string, 2 arg string, 3 int64 varint
(tag 0x18), 4 enum varint (tag 0x20, wire value equals raw minus 2), 5 nested, 7
string. Only two literal channels exist: "lightshade.ui" and
"health.data.time_series".

`_Native` (`RuntimeJsInterface`) exposes `asyncRpc`/`syncRpc` with about 70
string-dispatched methods (Calendar.*, DeviceNotificationManager.*,
MobileNotifications.*, FileTransferQueue.*, FileTransferInbox.*, TopicManager.*,
WeatherProvider.getWeatherData, User.logWater, User.logWeight, sendAppMessage,
getAccessTokens, and more). It is disjoint from the `bvyc` channel names. A running
bundle can use both surfaces, but no name mapping exists between them.

## Voice and audio

`voice/t2m` and `assistant/t2m` are watch to phone (phone-hosted handlers).
`voice/m2t` and `assistant/m2t` are phone to watch and accept an empty POST with 2.04.

The `rrk` `voice/t2m` schema is: 1 int32 bitfield, 2 enum VoiceContext (UNKNOWN,
TRANSCRIPTION, ASSISTANT), 3 repeated enum rtj stream state, 4 repeated bytes audio
frames, 5 enum, 6 int32. The rtj order is UNKNOWN, START_SESSION, START_STREAM, DATA,
CANCEL_STREAM, END_STREAM, END_SESSION.

The audio/file schema `AudioTransferMobileToTracker` is: request filename=1 string,
blockNumber=100 int, timestampRange=101 {starting=1, ending=2}; response frames=1
repeated bytes, timestampRange=2, lastBlock=3 bool, error=10 enum.

For Sense 2, the `audio_features` row is: hasMicrophone 1, hasSpeaker 1,
supportsTranscription 1, supportedAssistants ALEXA, supportsHandsFreeProfile 1,
supportedOpusEncodingMode SILK_ONLY, and the HFP advertisement name "Sense 2 Calls".
The MP3 to PCM to Opus transcoder is 16 kbps, complexity 10, VBR, 20 ms frames, but the
voice/audio CoAP routes forward opaque frames; codec identity is a watch firmware
decision.

Live voice tap: the PC subscribed to the vendor GATT streams and answered watch
requests with 2.04 during a 30 s voice-button window. No `voice/t2m` arrived, no rrk
frames appeared, and zero vendor GATT packets fired. The watch did still push
`assistant/t2m` with field 105 a nested `{1:0, 2:0, 3:0}`.

## Unknown vendor GATT services

- `9f819e56-2684-4793-89a8-c7102b4f5314`: one write-without-response characteristic,
  no read, schema unknown, do not blind write.
- `5444070e-51f1-4ec4-bc17-c27eb7b60400`: characteristic `...0401`, notify only.
- `4eee1c00-4133-479b-8663-02c84bdc14be`: `01` notify+indicate, `02` write,
  `03` read (ATT error 0x85), `04` indicate, `05` notify, `06` notify+read+write,
  `07` indicate+read+write.

All CCCDs are 0000 by default, so subscriptions are opt-in. After `start_notify`, the
notify-capable characteristics commit 0100 and the indicate-only ones commit 0200:

| Characteristic | CCCD after subscribe |
|---|---|
| 5444070e/0401 | 0100 |
| 4eee1c01 | 0100 |
| 4eee1c04 | 0200 |
| 4eee1c05 | 0100 |
| 4eee1c06 | 0100 |
| 4eee1c07 | 0200 |

Zero GATT events were observed during authorized notifications and during an idle
voice button. These services are event-driven and unrelated to the CoAP notification
path.

## Method notes

The route sweep used a paced multi-in-flight GET strategy with continuous DTLS
draining and 2.04 ACKs for watch CON requests. Observe subscriptions are not
supported: an RFC 7641 Observe with a zero-length value returned 2.05 with no Observe
option on every resource tried, so polling is the way to read live data. `sync/dump` is
opaque pass-through; there is no phone-side AES key. All writes in this work were the
reversible `sb/records` notification path plus its fixed32 delete. No PUT `tiles/config`
write script is shipped; the empty-body 2.01 under the BOOTSTRAP key is recorded as an
observation only.

To reproduce the reference repository:

```sh
git clone https://github.com/Dxrmy/fitbit-sense2-re
```
