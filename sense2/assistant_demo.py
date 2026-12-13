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


def vint(n):
    out = b""
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out += bytes([b | 0x80])
        else:
            return out + bytes([b])


def sfield(f, val):
    val = val.encode() if isinstance(val, str) else val
    return vint((f << 3) | 2) + vint(len(val)) + val


def parse_coap(pkt):
    if len(pkt) < 4:
        return None
    tkl = pkt[0] & 0x0F
    code = pkt[1]
    tok = pkt[4:4 + tkl]
    idx = 4 + tkl
    while idx < len(pkt):
        b = pkt[idx]
        idx += 1
        if b == 0xFF:
            return code, tok, pkt[idx:]
        d = (b >> 4) & 0x0F
        ln = b & 0x0F
        if d == 13:
            idx += 1
        elif d == 14:
            idx += 2
        if ln == 13:
            idx += 1
        elif ln == 14:
            idx += 2
        idx += ln
    return code, tok, b""


def coap_post(path, payload):
    mid = gg_live.COAP_MID[0]
    gg_live.COAP_MID[0] = (mid + 1) & 0xFFFF
    tok = os.urandom(4)
    msg = bytearray([0x44, 0x02, (mid >> 8) & 0xFF, mid & 0xFF]) + tok
    optnum = 0
    for seg in [s for s in path.split("/") if s]:
        d = 11 - optnum
        optnum = 11
        sb = seg.encode()
        msg.append((d << 4) | len(sb))
        msg += sb
    if payload:
        msg.append(0xFF)
        msg += payload
    return bytes(msg), tok


async def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--title", default="PC Connected")
    ap.add_argument("--subtitle", default="Golden Gate")
    ap.add_argument("--body", default="Direct CoAP test")
    ap.add_argument("--dialog-id", default="pc-test-1")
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

        card = sfield(1, args.title) + sfield(2, args.subtitle) + sfield(3, args.body)
        payload = sfield(1, args.dialog_id) + sfield(2, sfield(101, card))
        req, tok = coap_post("assistant/m2t", payload)
        print("TX", req.hex())
        dtls.write(req)
        out = dtls.drain()
        if out:
            await gg.send_ip(gg_live.ip_udp(out))
        t1 = time.time()
        while time.time() - t1 < 8:
            await asyncio.sleep(0.02)
            while True:
                pkt = dtls.read()
                if not pkt:
                    break
                pr = parse_coap(pkt)
                if not pr:
                    continue
                code, tk, p = pr
                if code == 0:
                    continue
                if 1 <= code <= 31:
                    print("WATCH", "%d.%02d" % (code >> 5, code & 0x1F), p.hex())
                    continue
                if tk == tok:
                    print("RESP", "%d.%02d" % (code >> 5, code & 0x1F), p.hex())
                    rx.cancel()
                    return
        print("no response")
        rx.cancel()


asyncio.run(main())
