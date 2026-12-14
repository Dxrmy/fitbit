"""Send one custom vibrating notification to the Sense 2 over Golden Gate BLE.

Wire format (verified): all swbid-typed fields are FIXED32 (wire type 5).
Event.swbid (field 1) is a varint enum-like value (0x30 activate). Event.context
(field 2) is fixed32. Newscom timestamp is an int64 varint.

Keys are read only from the environment through dtls_psk. Nothing secret is
stored here. Usage:

    python notify_send.py --title "Hi" --body "Hello from PC"
    python notify_send.py --title Hi --body Yo --haptic 2 --icon mail --keep-sec 8

Haptic pattern (field 10): 0 silent; 1/2/4/6/7/8 buzz; 3/5 no buzz;
9/10/11 rejected by the watch (5.00, errordetails 766); 12 silent.
"""
import argparse, asyncio, os, struct, sys, time, uuid

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import dtls_psk, gg_live
from bleak import BleakClient, BleakScanner


def vint(n):
    out = bytearray()
    n &= 0xffffffffffffffff
    while True:
        b = n & 0x7f
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def tag(f, wt):
    return vint((f << 3) | wt)


def vfield(f, n):
    return tag(f, 0) + vint(n)


def f32field(f, n):
    return tag(f, 5) + struct.pack("<I", n & 0xffffffff)


def sfield(f, val):
    val = val.encode() if isinstance(val, str) else val
    return tag(f, 2) + vint(len(val)) + val


def swb(n):
    return 0x80000000 | (n & 0x3fffffff)


# Parameter order (matches the CLI and the self check):
#   base, title, body, app, icon, color, haptic, template,
#   importance, ttl, subtitle, app_name, ts
def build_record(base, title, body, app, icon, color, haptic, template,
                 importance, ttl, subtitle, app_name, ts):
    REC = swb(base)
    CFG1 = swb(base + 1)
    CFG2 = swb(base + 2)
    NCOM = swb(base + 3)
    NCE = swb(base + 4)
    POP = swb(base + 5)

    ev_pop = vfield(1, 0x30) + f32field(2, POP)
    ev_show = vfield(1, 0x30) + f32field(2, REC)
    cfg1 = f32field(1, CFG1) + sfield(32, vfield(1, 0) + sfield(2, ev_pop))
    policy = 2 if ttl else 0
    ttl_msg = vfield(1, policy)
    if importance:
        ttl_msg += vfield(2, importance)
    if ttl:
        ttl_msg += vfield(3, ts + ttl)
    cfg2 = f32field(1, CFG2) + sfield(33, ttl_msg)

    ncom = (sfield(1, app) + vfield(2, color) + vfield(3, icon) +
            sfield(4, app_name) + sfield(5, title) + sfield(6, body) +
            vfield(7, ts) + (sfield(8, subtitle) if subtitle else b"") +
            vfield(9, template) + vfield(10, haptic))
    nce = vfield(1, NCOM) + sfield(2, ev_show)
    pop = sfield(1, ev_show) + sfield(4, vfield(1, NCOM))

    e_ncom = f32field(1, NCOM) + sfield(36, ncom)
    e_nce = f32field(1, NCE) + sfield(37, nce)
    e_pop = f32field(1, POP) + sfield(34, pop)

    rec = (f32field(1, REC) + sfield(2, "0.4.10") +
           sfield(3, cfg1) + sfield(3, cfg2) +
           sfield(4, e_ncom) + sfield(4, e_nce) + sfield(4, e_pop))
    return rec, REC


def parse_coap(pkt):
    if len(pkt) < 4:
        return None
    mtype = (pkt[0] >> 4) & 3
    tkl = pkt[0] & 0x0f
    code = pkt[1]
    mid = struct.unpack(">H", pkt[2:4])[0]
    tok = pkt[4:4 + tkl]
    idx = 4 + tkl
    opts = []
    optnum = 0
    while idx < len(pkt):
        b = pkt[idx]
        idx += 1
        if b == 0xff:
            return mtype, code, mid, tok, opts, pkt[idx:]
        d = (b >> 4) & 0x0f
        l = b & 0x0f
        if d == 13:
            d = pkt[idx] + 13
            idx += 1
        elif d == 14:
            d = struct.unpack(">H", pkt[idx:idx + 2])[0] + 269
            idx += 2
        if l == 13:
            l = pkt[idx] + 13
            idx += 1
        elif l == 14:
            l = struct.unpack(">H", pkt[idx:idx + 2])[0] + 269
            idx += 2
        optnum += d
        opts.append((optnum, pkt[idx:idx + l]))
        idx += l
    return mtype, code, mid, tok, opts, b""


def coap_post(path, payload):
    mid = gg_live.COAP_MID[0]
    gg_live.COAP_MID[0] = (mid + 1) & 0xffff
    tok = os.urandom(4)
    msg = bytearray([0x44, 0x02, (mid >> 8) & 0xff, mid & 0xff]) + tok
    optnum = 0
    for seg in [s for s in path.split("/") if s]:
        sb = seg.encode()
        d = 11 - optnum
        optnum = 11
        if len(sb) >= 13:
            msg.append((d << 4) | 13)
            msg.append(len(sb) - 13)
        else:
            msg.append((d << 4) | len(sb))
        msg += sb
    if payload:
        msg.append(0xff)
        msg += payload
    return bytes(msg), tok


async def send_and_wait(dtls, gg, path, payload, wait=6):
    req, tok = coap_post(path, payload)
    dtls.write(req)
    o = dtls.drain()
    if o:
        await gg.send_ip(gg_live.ip_udp(o))
    end = time.time() + wait
    while time.time() < end:
        await asyncio.sleep(0.02)
        while True:
            pkt = dtls.read()
            if not pkt:
                break
            pr = parse_coap(pkt)
            if not pr:
                continue
            mtype, code, mid, tk, opts, p = pr
            if code == 0:
                continue
            if 1 <= code <= 31:
                # watch-initiated request: acknowledge, do not answer
                if mtype == 0:
                    dtls.write(bytes([0x60, 0x00]) + struct.pack(">H", mid))
                    ao = dtls.drain()
                    if ao:
                        await gg.send_ip(gg_live.ip_udp(ao))
                continue
            if tk == tok:
                return f"{code >> 5}.{code & 0x1f:02d}"
        o = dtls.drain()
        if o:
            await gg.send_ip(gg_live.ip_udp(o))
    return None


async def connect():
    dev = await BleakScanner.find_device_by_name("Sense 2", timeout=25)
    if not dev:
        print("Sense 2 not advertising")
        return None
    c = BleakClient(dev, timeout=25)
    await c.connect()
    ptr = bytes(await c.read_gatt_char(gg_live.CONFIRM))
    eph = str(uuid.UUID(bytes=ptr))
    await c.write_gatt_char(eph, b"\x00", response=True)

    mtu = c.mtu_size if c.mtu_size and c.mtu_size > 23 else 23
    gg = gg_live.GgLink(c, mtu)
    dtls = dtls_psk.DtlsPskServer()
    gg.dtls_sink = dtls.feed
    gg.on_reset = lambda: None

    await c.start_notify(gg_live.RX_CH, gg.notify)
    rx = asyncio.create_task(gg.rx_loop())
    await gg.send_reset()
    try:
        await asyncio.wait_for(gg.ready.wait(), 8)
    except asyncio.TimeoutError:
        pass
    t0 = time.time()
    while time.time() - t0 < 15 and not dtls.handshaked:
        dtls.handshake()
        o = dtls.drain()
        if o:
            await gg.send_ip(gg_live.ip_udp(o))
        await asyncio.sleep(0.03)
    print("MD handshake:", dtls.handshaked, flush=True)
    if not dtls.handshaked:
        rx.cancel()
        try:
            await c.disconnect()
        except Exception:
            pass
        return None
    return c, gg, dtls, rx


ICON_PRESETS = {
    "calendar": 128, "email": 129, "mail": 129, "call": 130, "phone": 130,
    "missed_call": 130, "message": 131, "messaging": 131, "sms": 185,
    "facebook": 133, "messenger": 134, "fitbit": 135, "gmail": 136,
    "maps": 138, "instagram": 140, "line": 142, "outlook": 143,
    "skype": 147, "slack": 148, "snapchat": 149, "twitter": 150,
    "wechat": 152, "whatsapp": 153, "telegram": 188, "spotify": 189,
    "discord": 191, "signal": 193, "teams": 195, "chrome": 201,
    "tiktok": 211, "apple_music": 225, "google_voice": 226,
}


def resolve_icon(val):
    s = str(val).strip()
    try:
        return int(s, 0)
    except ValueError:
        pass
    key = s.lower()
    if key in ICON_PRESETS:
        return ICON_PRESETS[key]
    print("Unknown icon name:", s)
    print("Valid names:", ", ".join(sorted(ICON_PRESETS)))
    raise SystemExit(2)


HAPTIC_HELP = ("0 silent; 1/2/4/6/7/8 buzz; 3/5 no buzz; "
               "9/10/11 rejected (5.00 errordetails 766); 12 silent")


def resolve_haptic(val):
    n = int(str(val), 0)
    if n < 0 or n > 12 or n in (9, 10, 11):
        print("Invalid haptic:", n)
        print(HAPTIC_HELP)
        raise SystemExit(2)
    return n


async def main(args):
    ent = await connect()
    if not ent:
        return
    c, gg, dtls, rx = ent
    try:
        ts = int(time.time())
        rec, rid = build_record(
            args.base, args.title, args.body, args.app, resolve_icon(args.icon),
            args.color, args.haptic, args.template, args.importance, args.ttl,
            args.subtitle, args.app_name, ts)
        print(f"record {rid:#x} len={len(rec)}", flush=True)
        r = await send_and_wait(dtls, gg, "sb/records", rec)
        if r and r.startswith("2."):
            print("accepted:", r, flush=True)
            if args.keep_sec > 0:
                await asyncio.sleep(args.keep_sec)
                d = await send_and_wait(dtls, gg, "sb/delete-records",
                                        f32field(1, rid))
                print("deleted:", d, flush=True)
        else:
            print("rejected:", r, flush=True)
    finally:
        rx.cancel()
        try:
            await c.disconnect()
        except Exception:
            pass


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Send a notification to the Sense 2")
    ap.add_argument("--title", default="Hello")
    ap.add_argument("--body", default="From PC over BLE")
    ap.add_argument("--app", default="com.fitbit.FitbitMobile")
    ap.add_argument("--app-name", default="PC")
    ap.add_argument("--subtitle", default="")
    ap.add_argument("--icon", default="0", help="icon id or preset name")
    ap.add_argument("--color", type=lambda x: int(x, 0), default=0xFF00B0B9)
    ap.add_argument("--haptic", type=resolve_haptic, default=2, help=HAPTIC_HELP)
    ap.add_argument("--template", type=lambda x: int(x, 0), default=0)
    ap.add_argument("--importance", type=lambda x: int(x, 0), default=0)
    ap.add_argument("--ttl", type=int, default=0, help="seconds; 0 = permanent")
    ap.add_argument("--base", type=int, default=200100, help="record id base")
    ap.add_argument("--keep-sec", type=int, default=10,
                    help="delete after N seconds; 0 = keep")
    asyncio.run(main(ap.parse_args()))
