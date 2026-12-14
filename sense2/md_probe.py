"""Read-only route probe for the Sense 2 over Golden Gate BLE.

Sends GET only. No POST, PUT or DELETE. Any watch-initiated request seen on the
link is acknowledged with an empty ACK and printed.

Some routes are expected to return 4.04 (Not Found) or 4.05 (Method Not Allowed)
on this firmware. That is normal and simply maps what the firmware does not
host. Known gaps: DirectSettings, aspen, wifi md/3401 to md/3705, md/4700,
md/1802 GET, nfc/command GET, voice/settings.
"""
import asyncio, os, struct, sys, time, uuid
from bleak import BleakClient, BleakScanner

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import dtls_psk, gg_live

def parse_coap(pkt: bytes):
    if len(pkt) < 4:
        return None
    ver = (pkt[0] >> 6) & 3
    mtype = (pkt[0] >> 4) & 3  # 0=CON, 1=NON, 2=ACK, 3=RST
    tkl = pkt[0] & 0x0f
    code = pkt[1]
    mid = struct.unpack(">H", pkt[2:4])[0]
    tok = pkt[4:4+tkl]
    idx = 4 + tkl
    opts = []
    optnum = 0
    while idx < len(pkt):
        b = pkt[idx]; idx += 1
        if b == 0xff:
            return ver, mtype, code, mid, tok, opts, pkt[idx:]
        d = (b >> 4) & 0x0f
        l = b & 0x0f
        if d == 13: d = pkt[idx] + 13; idx += 1
        elif d == 14: d = struct.unpack(">H", pkt[idx:idx+2])[0] + 269; idx += 2
        if l == 13: l = pkt[idx] + 13; idx += 1
        elif l == 14: l = struct.unpack(">H", pkt[idx:idx+2])[0] + 269; idx += 2
        optnum += d
        opts.append((optnum, pkt[idx:idx+l]))
        idx += l
    return ver, mtype, code, mid, tok, opts, b""

def decode_pb(data: bytes):
    i, out = 0, []
    while i < len(data):
        k, sh = 0, 0
        while True:
            b = data[i]; i += 1
            k |= (b & 0x7f) << sh
            if not (b & 0x80): break
            sh += 7
        fn, wt = k >> 3, k & 7
        if wt == 0:
            v, sh = 0, 0
            while True:
                b = data[i]; i += 1
                v |= (b & 0x7f) << sh
                if not (b & 0x80): break
                sh += 7
            out.append((fn, "varint", v))
        elif wt == 2:
            ln, sh = 0, 0
            while True:
                b = data[i]; i += 1
                ln |= (b & 0x7f) << sh
                if not (b & 0x80): break
                sh += 7
            out.append((fn, "bytes", data[i:i+ln])); i += ln
        elif wt == 5:
            out.append((fn, "fixed32", data[i:i+4])); i += 4
        elif wt == 1:
            out.append((fn, "fixed64", data[i:i+8])); i += 8
        else:
            raise ValueError(f"wt={wt}")
    return out

def coap_get_blk(path, block2_num=None):
    mid = gg_live.COAP_MID[0]; gg_live.COAP_MID[0] = (mid + 1) & 0xffff
    tok = os.urandom(4)
    msg = bytearray([0x44, 0x01, (mid >> 8) & 0xff, mid & 0xff]) + tok
    optnum = 0
    for seg in [s for s in path.split("/") if s]:
        d = 11 - optnum; optnum = 11
        sb = seg.encode()
        if len(sb) >= 13:
            msg.append((d << 4) | 13); msg.append(len(sb) - 13)
        else:
            msg.append((d << 4) | len(sb))
        msg += sb
    if block2_num is not None:
        d = 23 - optnum
        raw = (block2_num << 4) | 6  # szx=6 (1024B)
        val = raw.to_bytes(max(1, (raw.bit_length() + 7) // 8), "big")
        msg.append((d << 4) | len(val)); msg += val
    return bytes(msg), tok, mid

async def get_once(dtls, gg, path, block2_num=None, timeout=3.5):
    req, tok, mid = coap_get_blk(path, block2_num)
    dtls.write(req)
    out = dtls.drain()
    if out: await gg.send_ip(gg_live.ip_udp(out))
    t0 = time.time()
    while time.time() - t0 < timeout:
        await asyncio.sleep(0.03)
        while True:
            pkt = dtls.read()
            if not pkt: break
            parsed = parse_coap(pkt)
            if not parsed: continue
            ver, mtype, code, rmid, rtok, opts, payload = parsed
            if code == 0:
                continue  # empty ACK, wait for separate response
            if 1 <= code <= 31:
                upath = "/".join(v.decode("utf-8", "replace") for onum, v in opts if onum == 11)
                print(f"  [unsolicited watch req] code=0.{code:02d} /{upath} payload={payload.hex()}", flush=True)
                if mtype == 0:  # CON -> send empty ACK
                    dtls.write(bytes([0x60, 0x00]) + struct.pack(">H", rmid))
                    ack_out = dtls.drain()
                    if ack_out: await gg.send_ip(gg_live.ip_udp(ack_out))
                continue
            if rtok == tok:
                return code, opts, payload
    return None

async def run_probe():
    dev = await BleakScanner.find_device_by_name("Sense 2", timeout=12)
    if not dev:
        print("Sense 2 not found"); return
    async with BleakClient(dev, timeout=25) as c:
        print("connected mtu=", c.mtu_size, flush=True)
        ptr = bytes(await c.read_gatt_char(gg_live.CONFIRM))
        eph = str(uuid.UUID(bytes=ptr))
        await c.write_gatt_char(eph, b"\x00", response=True)

        mtu = c.mtu_size if c.mtu_size and c.mtu_size > 23 else 23
        gg = gg_live.GgLink(c, mtu)
        dtls = dtls_psk.DtlsPskServer()
        gg.dtls_sink = dtls.feed
        gg.on_reset = lambda: None

        await c.start_notify(gg_live.RX_CH, gg.notify)
        rx_task = asyncio.create_task(gg.rx_loop())
        await gg.send_reset()
        await asyncio.wait_for(gg.ready.wait(), 8)

        deadline = time.time() + 20
        while time.time() < deadline:
            r = dtls.handshake()
            out = dtls.drain()
            if out: await gg.send_ip(gg_live.ip_udp(out))
            if r == 1:
                print("[dtls] MD HANDSHAKE COMPLETE identities=", dtls_psk.identities_seen, flush=True)
                break
            await asyncio.sleep(0.03)

        if not dtls.handshaked:
            print("DTLS failed"); rx_task.cancel(); return

        # Read-only GET probes. GET only, no write routes.
        routes = [
            "device/info", "md/606", "liveactivity", "time", "sync/config",
            "sync/status", "sync/dump", "app/inbox", "app/inbox/status",
            "app/outbox", "app/download/status", "bt/classic/state",
            "bond/control", "location/hint", "md/3e00", "md/4500",
            "md/4700", "md/1802", "md/3d02", "md/e02", "md/50602",
            "md/50611", "md/3401", "md/3402", "md/3501", "md/3601",
            "md/3701", "md/3702", "md/3703", "md/3704", "md/3705",
            "nfc/result", "nfc/command", "assistant/m2t", "assistant/t2m",
            "voice/m2t", "voice/t2m", "voice/settings", "sb/records",
            "sb/delete-records", "tiles/config", "aspen/info",
            "aspen/summary", "aspen/saved_devices",
            "aspen/settings/auto_connect", "settings",
            "settings/capabilities", "events", "eventsSecure"
        ]
        for path in routes:
            # device/info payload contains device identity; treat as sensitive
            resp_info = "timeout"
            r = await get_once(dtls, gg, path)
            if r:
                code, opts, payload = r
                cstr = f"{code>>5}.{code&0x1f:02d}"
                resp_info = f"{cstr} ({len(payload)}B) hex={payload.hex()}"
                if path == "liveactivity" and payload and (code >> 5) == 2:
                    try:
                        names = {1:"ts",2:"steps",3:"dist",4:"cal",5:"elev",6:"vaMin",7:"hr",8:"hrConf",9:"dailyAZM",10:"weeklyAZM"}
                        dec = {names.get(fn, f"f{fn}"): (v.hex() if wt=="bytes" else v) for fn, wt, v in decode_pb(payload)}
                        resp_info += f" | decoded={dec}"
                    except Exception as e:
                        resp_info += f" | pb_err={e}"
            print(f"{path:22s} -> {resp_info}", flush=True)

        # GET-only Block2 pass over sync/dump; payload is opaque pass-through.
        total = 0
        for bnum in range(0, 64):
            r = await get_once(dtls, gg, "sync/dump", bnum)
            if not r:
                print(f"sync/dump blk {bnum} -> timeout", flush=True)
                break
            code, opts, payload = r
            blk = next((int.from_bytes(v, "big") for onum, v in opts if onum == 23), None)
            more = bool(blk is not None and (blk & 0x08))
            print(f"sync/dump blk {bnum} -> {code>>5}.{code&0x1f:02d} ({len(payload)}B) more={int(more)}", flush=True)
            if (code >> 5) != 2:
                break
            total += len(payload)
            if not more:
                break
        print(f"sync/dump total={total}B", flush=True)
        rx_task.cancel()

if __name__ == "__main__":
    asyncio.run(run_probe())
