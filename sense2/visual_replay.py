import asyncio
import os
import struct
import subprocess
import sys
import time
import uuid

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import dtls_psk
import gg_live
from bleak import BleakClient, BleakScanner

gg_live.print = lambda *a, **k: None

ADB = os.environ.get("PIXEL_ADB", "adb")
PIXEL_SERIAL = os.environ.get("PIXEL_ADB_SERIAL", "")


def bt(state):
    if not PIXEL_SERIAL:
        print("  (PIXEL_ADB_SERIAL not set, skipping adb)")
        return
    try:
        subprocess.run([ADB, "-s", PIXEL_SERIAL, "shell", "cmd", "bluetooth_manager", state],
                       capture_output=True, timeout=30)
        print("  Pixel Bluetooth:", state)
    except Exception as e:
        print("  adb failed:", e)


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


def vfield(f, n):
    return vint(f << 3) + vint(n)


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


def coap(path, code, payload=b""):
    mid = gg_live.COAP_MID[0]
    gg_live.COAP_MID[0] = (mid + 1) & 0xFFFF
    tok = os.urandom(4)
    msg = bytearray([0x44, code, (mid >> 8) & 0xFF, mid & 0xFF]) + tok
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


class S:
    def __init__(self, dtls, gg):
        self.dtls = dtls
        self.gg = gg

    async def drain(self, seconds, reply_t2m=False):
        end = time.time() + seconds
        while time.time() < end:
            await asyncio.sleep(0.02)
            while True:
                pkt = self.dtls.read()
                if not pkt:
                    break
                pr = parse_coap(pkt)
                if not pr:
                    continue
                mtype, code, mid, tok, opts, p = pr
                if code == 0:
                    continue
                if 1 <= code <= 31:
                    upath = "/".join(v.decode("utf-8", "replace") for n, v in opts if n == 11)
                    print(f"  WATCH {'%d.%02d' % (code >> 5, code & 0x1F)} /{upath} {p.hex()[:90]}")
                    if mtype == 0:
                        if reply_t2m and upath.endswith("t2m"):
                            self.dtls.write(bytes([0x64, 0x45]) + struct.pack(">H", mid) + tok)
                            print("  replied 2.04 to", upath)
                        else:
                            self.dtls.write(bytes([0x60, 0x00]) + struct.pack(">H", mid))
                        o = self.dtls.drain()
                        if o:
                            await self.gg.send_ip(gg_live.ip_udp(o))
                    continue
                print(f"  RESP {'%d.%02d' % (code >> 5, code & 0x1F)} {p.hex()}")
            o = self.dtls.drain()
            if o:
                await self.gg.send_ip(gg_live.ip_udp(o))

    async def send(self, path, code, payload=b"", wait=4, reply_t2m=False):
        req, tok = coap(path, code, payload)
        self.dtls.write(req)
        o = self.dtls.drain()
        if o:
            await self.gg.send_ip(gg_live.ip_udp(o))
        await self.drain(wait, reply_t2m)


def pause(text):
    print()
    print("=" * 70)
    print(text)
    print("=" * 70)
    input("Press Enter to trigger, or Ctrl+C to skip... ")


async def main():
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
            o = dtls.drain()
            if o:
                await gg.send_ip(gg_live.ip_udp(o))
            await asyncio.sleep(0.03)
        print("MD handshake:", dtls.handshaked)
        if not dtls.handshaked:
            rx.cancel()
            return
        s = S(dtls, gg)
        try:
            pause("DEMO 1: Display Card (POST assistant/m2t). Watch for a card on screen.")
            card = sfield(1, "PC Connected") + sfield(2, "Golden Gate") + sfield(3, "Direct CoAP test")
            mt = sfield(1, "replay-1") + sfield(2, sfield(101, card))
            await s.send("assistant/m2t", 0x02, mt, 6)

            pause("DEMO 2: Remote App Launch (LAUNCH_APP 000013f7). Watch for the app opening.")
            la = sfield(1, uuid.UUID("000013f7-0000-4000-8000-000000f17b17").bytes)
            mt = sfield(1, "replay-2") + sfield(3, sfield(200, la))
            await s.send("assistant/m2t", 0x02, mt, 8)

            pause("DEMO 3: Custom Notification Popup (POST sb/records), then delete. Watch for a popup.")
            ev = vfield(1, 50) + vfield(2, 999003)
            sched = vfield(1, 0) + sfield(2, ev)
            cfg = vfield(1, 999003) + sfield(32, sched)
            tmpl = sfield(2, "PC Test") + sfield(4, "Direct sb/records")
            popup = sfield(1, ev) + sfield(3, tmpl)
            nc = vfield(1, 0) + sfield(2, ev)
            expr = vfield(1, 999003) + sfield(34, popup) + sfield(36, nc)
            rec = vfield(1, 999003) + sfield(2, "0.4.10") + sfield(3, cfg) + sfield(4, expr)
            await s.send("sb/records", 0x02, rec, 6)
            await asyncio.sleep(5)
            await s.send("sb/delete-records", 0x02, sfield(1, vint(999003)), 4)

            pause("DEMO 4: Caption test (AudioResponse closed caption). Watch for a caption.")
            ar = sfield(1, "PC caption test")
            mt = sfield(1, "replay-4") + sfield(2, sfield(1, ar))
            await s.send("assistant/m2t", 0x02, mt, 6, reply_t2m=True)

            pause("DEMO 5: Voice handshake reply. Speak to the assistant; this replies 2.04 to assistant/t2m.")
            await s.drain(30, reply_t2m=True)
        finally:
            rx.cancel()


try:
    bt("disable")
    time.sleep(4)
    asyncio.run(main())
finally:
    bt("enable")
