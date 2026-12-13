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


def parse_coap(pkt):
    if len(pkt) < 4:
        return None
    mtype = (pkt[0] >> 4) & 3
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
            return mtype, code, mid, tok, opts, pkt[idx:]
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
    return mtype, code, mid, tok, opts, b""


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
        if len(sb) >= 13:
            msg.append((d << 4) | 13)
            msg.append(len(sb) - 13)
        else:
            msg.append((d << 4) | len(sb))
        msg += sb
    return bytes(msg), tok


def load_lines(path):
    return [x.strip() for x in open(path, encoding="utf-8") if x.strip()]


async def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--routes", help="file with one CoAP path per line")
    ap.add_argument("--protocols", help="file with one mobile-data hex id per line")
    ap.add_argument("--out", default="sweep.txt")
    ap.add_argument("--window", type=int, default=4)
    ap.add_argument("--timeout", type=int, default=8)
    args = ap.parse_args()

    paths = set(load_lines(args.routes)) if args.routes else set()
    if args.protocols:
        for h in load_lines(args.protocols):
            v = int(h, 16)
            paths.add("md/%x" % v)
            paths.add("md/%04x" % v)
    if not paths:
        print("nothing to probe: pass --routes and/or --protocols")
        return

    dev = await BleakScanner.find_device_by_name("Sense 2", timeout=30)
    if not dev:
        print("Sense 2 not advertising")
        return
    hits = open(args.out, "a", encoding="utf-8")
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
        queue = sorted(paths)
        inflight = {}
        sent = 0
        nhits = 0
        while queue or inflight:
            while queue and len(inflight) < args.window:
                p = queue.pop(0)
                req, tok = coap_get(p)
                inflight[tok] = (p, time.time())
                dtls.write(req)
                out = dtls.drain()
                if out:
                    await gg.send_ip(gg_live.ip_udp(out))
                sent += 1
                if sent % 100 == 0:
                    print("sent", sent, "inflight", len(inflight), "hits", nhits)
            await asyncio.sleep(0.01)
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
                    if mtype == 0:
                        dtls.write(bytes([0x60, 0x00]) + struct.pack(">H", mid))
                        o = dtls.drain()
                        if o:
                            await gg.send_ip(gg_live.ip_udp(o))
                    continue
                if tok in inflight:
                    path = inflight.pop(tok)[0]
                    cs = "%d.%02d" % (code >> 5, code & 0x1F)
                    if cs != "4.04":
                        nhits += 1
                        line = "%s\t%s\t%d\t%s" % (path, cs, len(payload), payload.hex())
                        print("HIT", line)
                        hits.write(line + "\n")
                        hits.flush()
            now = time.time()
            for tok in list(inflight):
                if now - inflight[tok][1] > args.timeout:
                    inflight.pop(tok)
            out = dtls.drain()
            if out:
                await gg.send_ip(gg_live.ip_udp(out))
        print("done: sent", sent, "hits", nhits)
        rx.cancel()
    hits.close()


asyncio.run(main())
