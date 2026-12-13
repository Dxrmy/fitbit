import argparse
import asyncio
import os
import struct
import sys
import time
import uuid

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import dtls_psk
import gg_live
from bleak import BleakClient, BleakScanner

gg_live.print = lambda *a, **k: None

NAMES = {1: "ts", 2: "steps", 3: "dist", 4: "cal", 5: "elev", 6: "vaMin",
         7: "hr", 8: "hrConf", 9: "dailyAZM", 10: "weeklyAZM"}


def parse_coap(pkt):
    if len(pkt) < 4:
        return None
    tkl = pkt[0] & 0x0F
    code = pkt[1]
    mid = struct.unpack(">H", pkt[2:4])[0]
    tok = pkt[4:4 + tkl]
    idx = 4 + tkl
    opts = []
    optnum = 0
    while idx < len(pkt):
        b = pkt[idx]
        idx += 1
        if b == 0xFF:
            return pkt[0] >> 4, code, mid, tok, opts, pkt[idx:]
        d = (b >> 4) & 0x0F
        ln = b & 0x0F
        if d == 13:
            d = pkt[idx] + 13
            idx += 1
        elif d == 14:
            d = struct.unpack(">H", pkt[idx:idx + 2])[0] + 269
            idx += 2
        if ln == 13:
            ln = pkt[idx] + 13
            idx += 1
        elif ln == 14:
            ln = struct.unpack(">H", pkt[idx:idx + 2])[0] + 269
            idx += 2
        optnum += d
        opts.append((optnum, pkt[idx:idx + ln]))
        idx += ln
    return pkt[0] >> 4, code, mid, tok, opts, b""


def decode_pb(data):
    i = 0
    out = []
    while i < len(data):
        k = 0
        sh = 0
        while True:
            b = data[i]
            i += 1
            k |= (b & 0x7F) << sh
            if not (b & 0x80):
                break
            sh += 7
        fn = k >> 3
        wt = k & 7
        if wt == 0:
            v = 0
            sh = 0
            while True:
                b = data[i]
                i += 1
                v |= (b & 0x7F) << sh
                if not (b & 0x80):
                    break
                sh += 7
            out.append((fn, v))
        elif wt == 2:
            ln = 0
            sh = 0
            while True:
                b = data[i]
                i += 1
                ln |= (b & 0x7F) << sh
                if not (b & 0x80):
                    break
                sh += 7
            out.append((fn, data[i:i + ln]))
            i += ln
        else:
            raise ValueError("wire type %d" % wt)
    return out


def coap_get(path):
    mid = gg_live.COAP_MID[0]
    gg_live.COAP_MID[0] = (mid + 1) & 0xFFFF
    tok = os.urandom(4)
    msg = bytearray([0x44, 0x01, (mid >> 8) & 0xFF, mid & 0xFF]) + tok
    optnum = 0
    for seg in [s for s in path.split("/") if s]:
        d = 11 - optnum
        optnum = 11
        sb = seg.encode()
        msg.append((d << 4) | len(sb))
        msg += sb
    return bytes(msg), tok


async def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--interval", type=float, default=10)
    ap.add_argument("--duration", type=float, default=0, help="0 means forever")
    args = ap.parse_args()

    dev = await BleakScanner.find_device_by_name("Sense 2", timeout=30)
    if not dev:
        print("Sense 2 not advertising")
        return
    async with BleakClient(dev, timeout=25) as c:
        ptr = bytes(await c.read_gatt_char(gg_live.CONFIRM))
        await c.write_gatt_char(str(uuid.UUID(bytes=ptr)), b"\x00", response=True)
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
            out = dtls.drain()
            if out:
                await gg.send_ip(gg_live.ip_udp(out))
            await asyncio.sleep(0.03)
        if not dtls.handshaked:
            print("DTLS handshake failed")
            rx.cancel()
            return
        start = time.time()
        next_poll = 0
        pending = None
        while args.duration <= 0 or time.time() - start < args.duration:
            if time.time() >= next_poll and pending is None:
                req, pending = coap_get("liveactivity")
                dtls.write(req)
                out = dtls.drain()
                if out:
                    await gg.send_ip(gg_live.ip_udp(out))
                next_poll = time.time() + args.interval
            await asyncio.sleep(0.02)
            while True:
                pkt = dtls.read()
                if not pkt:
                    break
                pr = parse_coap(pkt)
                if not pr:
                    continue
                mtype, code, mid, tok, opts, payload = pr
                if code == 0:
                    continue
                if 1 <= code <= 31:
                    path = "/".join(v.decode("utf-8", "replace") for n, v in opts if n == 11)
                    print("[watch]", path, payload.hex())
                    if mtype == 0:
                        dtls.write(bytes([0x60, 0x00]) + struct.pack(">H", mid))
                        o = dtls.drain()
                        if o:
                            await gg.send_ip(gg_live.ip_udp(o))
                    continue
                if tok == pending:
                    pending = None
                    try:
                        dec = {NAMES.get(fn, "f%d" % fn): v for fn, v in decode_pb(payload)}
                    except Exception:
                        dec = {"raw": payload.hex()}
                    print(time.strftime("%H:%M:%S"), dec)
            out = dtls.drain()
            if out:
                await gg.send_ip(gg_live.ip_udp(out))
        rx.cancel()


asyncio.run(main())
