import asyncio, ctypes, os, struct, sys, time, traceback, uuid
from bleak import BleakClient, BleakScanner

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import dtls_psk

TX_CH = "abbaff01-e56a-484c-b832-8b17cf6cbfe8"
RX_CH = "abbaff02-e56a-484c-b832-8b17cf6cbfe8"
LINK_ST = "abbafd02-e56a-484c-b832-8b17cf6cbfe8"
CONFIRM = "ac2f0145-8182-4be5-91e0-2992e6b40ebb"

WATCH_IP = "169.254.0.3"
HOST_IP  = "169.254.0.2"
PORT = 5684

def ip4(s): return bytes(int(x) for x in s.split("."))

_ipid = [0]
def ip_udp(payload: bytes) -> bytes:
    udp = struct.pack(">HHHH", PORT, PORT, 8+len(payload), 0) + payload
    tot = 20 + len(udp)
    _ipid[0] = (_ipid[0] + 1) & 0xffff
    hdr = struct.pack(">BBHHHBBH", 0x45, 0, tot, _ipid[0], 0, 64, 17, 0) + ip4(HOST_IP) + ip4(WATCH_IP)
    s = 0
    for i in range(0, 20, 2):
        s += (hdr[i] << 8) + hdr[i+1]
    while s >> 16: s = (s & 0xffff) + (s >> 16)
    csum = (~s) & 0xffff
    hdr = hdr[:10] + struct.pack(">H", csum) + hdr[12:]
    return hdr + udp

def parse_ip_udp(pkt: bytes):
    ihl = (pkt[0] & 0x0f) * 4
    tot = struct.unpack(">H", pkt[2:4])[0]
    pkt = pkt[:tot]
    udp = pkt[ihl:]
    sport, dport, ulen = struct.unpack(">HHH", udp[:6])
    return sport, dport, udp[8:8+ulen-8]

class GgLink:
    def __init__(self, client, mtu):
        self.c = client
        self.mtu = mtu
        self.chunk = max(8, mtu - 3 - 2)
        self.tx_psn = 0
        self.last_rx = 0
        self.acked = None
        self.ack_evt = asyncio.Event()
        self.rx_q = asyncio.Queue()
        self.ready = asyncio.Event()
        self.reset_seen = asyncio.Event()
        self.ip = bytearray()
        self.dtls_sink = None
        self.on_reset = None
        self.sent_reset_complete = False

    def notify(self, _h, data):
        b = bytes(data)
        asyncio.get_event_loop().call_soon_threadsafe(self.rx_q.put_nowait, b)

    async def put(self, pkt: bytes):
        await self.c.write_gatt_char(TX_CH, pkt, response=False)

    async def send_reset(self):
        await self.put(b"\x80")

    def reset_session(self):
        self.tx_psn = 0
        self.last_rx = 0
        self.acked = None
        self.ip = bytearray()
        self.sent_reset_complete = False
        self.ready.clear()
        self.reset_seen.clear()
        self.ack_evt.clear()

    async def send_reset_complete(self):
        await self.put(b"\x81\x00\x00\x08\x08")
        self.sent_reset_complete = True

    async def send_ip(self, datagram: bytes):
        for off in range(0, len(datagram), self.chunk):
            chunk = datagram[off:off+self.chunk]
            for attempt in range(4):
                psn = self.tx_psn
                hdr = bytes([0x40 | (self.last_rx & 0x1f), psn & 0x1f])
                await self.put(hdr + chunk)
                try:
                    await asyncio.wait_for(self._wait_ack(psn), timeout=2.5)
                    break
                except asyncio.TimeoutError:
                    print(f"[gg] retransmit psn={psn}", flush=True)
            self.tx_psn = (self.tx_psn + 1) & 0x1f

    async def _wait_ack(self, psn):
        while True:
            if self._ack_ge(psn):
                return
            self.ack_evt.clear()
            await self.ack_evt.wait()

    def _ack_ge(self, psn):
        if self.acked is None:
            return False
        return ((self.acked - psn) & 0x1f) < 16

    async def rx_loop(self):
        while True:
            try:
                b = await self.rx_q.get()
                if not b:
                    continue
                b0 = b[0]
                if b0 & 0x80:
                    if (b0 & 0x7f) == 0:
                        print("[gg] RX reset request", flush=True)
                        if self.on_reset:
                            self.on_reset()
                        await self.send_reset_complete()
                    else:
                        print(f"[gg] RX reset complete {b.hex()}", flush=True)
                        if not self.sent_reset_complete:
                            await self.send_reset_complete()
                        self.ready.set()
                    continue
                with_ack = bool(b0 & 0x40)
                if with_ack and len(b) == 1:
                    self._update_ack(b0 & 0x1f)
                    continue
                if with_ack:
                    self._update_ack(b0 & 0x1f)
                    psn = b[1] & 0x1f
                    data = b[2:]
                else:
                    psn = b0 & 0x1f
                    data = b[1:]
                self.last_rx = psn
                await self.put(bytes([0x40 | psn]))
                if data:
                    self.ip += data
                    self._drain_ip()
            except Exception:
                traceback.print_exc()


    def _update_ack(self, ack):
        if self.acked is None or (((ack - self.acked) & 0x1f) < 16 and ack != self.acked):
            self.acked = ack
            self.ack_evt.set()

    def _drain_ip(self):
        while len(self.ip) >= 4:
            tot = struct.unpack(">H", bytes(self.ip[2:4]))[0]
            if len(self.ip) < tot:
                return
            pkt = bytes(self.ip[:tot]); del self.ip[:tot]
            try:
                sp, dp, payload = parse_ip_udp(pkt)
            except Exception:
                continue
            print(f"[ip] rx {len(pkt)}B udp {sp}->{dp} dtls={payload[:6].hex()}", flush=True)
            if self.dtls_sink:
                self.dtls_sink(payload)

COAP_MID = [0x1000]
def coap_req(code, path):
    MID = COAP_MID[0]; COAP_MID[0] = (MID + 1) & 0xffff
    tok = os.urandom(4)
    msg = bytearray([0x44, code, (MID >> 8) & 0xff, MID & 0xff]) + tok
    optnum = 0
    for seg in [s for s in path.split("/") if s]:
        d = 11 - optnum; optnum = 11
        sb = seg.encode()
        if len(sb) < 13:
            msg.append((d << 4) | len(sb))
        else:
            msg.append((d << 4) | 13)
            msg.append(len(sb) - 13)
        msg += sb
    return bytes(msg), tok, MID

async def main():
    dev = await BleakScanner.find_device_by_name("Sense 2", timeout=12)
    print("dev:", dev, flush=True)
    if not dev:
        return
    async with BleakClient(dev, timeout=25) as c:
        print("connected mtu=", c.mtu_size, flush=True)
        ptr = bytes(await c.read_gatt_char(CONFIRM))
        eph = str(uuid.UUID(bytes=ptr))
        print("ephemeral:", eph, flush=True)
        try:
            await c.write_gatt_char(eph, b"\x00", response=True)
            print("confirmation write ok", flush=True)
        except Exception as e:
            print("confirmation err", e, flush=True)

        mtu = c.mtu_size if c.mtu_size and c.mtu_size > 23 else 23
        gg = GgLink(c, mtu)
        dtls = dtls_psk.DtlsPskServer()
        gg.dtls_sink = dtls.feed

        await c.start_notify(RX_CH, gg.notify)
        rx_task = asyncio.create_task(gg.rx_loop())

        await gg.send_reset()
        try:
            await asyncio.wait_for(gg.ready.wait(), 8)
            print("[gg] session READY", flush=True)
        except asyncio.TimeoutError:
            print("[gg] reset handshake timeout", flush=True)

        # DTLS handshake pump
        handshake_done = False
        app = []
        deadline = time.time() + 50
        next_dtls = time.time()
        def do_reset():
            nonlocal dtls
            print("[gg] peer reset -> restarting DTLS (bootstrap retry)", flush=True)
            gg.reset_session()
            dtls = dtls_psk.DtlsPskServer()
            gg.dtls_sink = dtls.feed
        gg.on_reset = do_reset
        while time.time() < deadline:
            # drive DTLS
            r = dtls.handshake()
            out = dtls.drain()
            if out:
                await gg.send_ip(ip_udp(out))
            if r == 1 and not handshake_done:
                handshake_done = True
                print("[dtls] HANDSHAKE COMPLETE", flush=True)
                break
            await asyncio.sleep(0.05)
        print("handshake_done=", handshake_done, "identities=", dtls_psk.identities_seen, flush=True)

        if handshake_done:
            routes = [".well-known/core","device/info","device/state","settings","settings/capabilities",
                      "sync/config","sync/status","sync/dump","sync/request","sync/response",
                      "app/inbox","app/inbox/status","app/outbox","app/download/status","sb/records",
                      "sb/reply","sb/delete-records","md/3d02","md/1802","bond/control",
                      "bt/classic/state","bt/classic/configure","tiles/config","wifi/op/status",
                      "liveactivity","events","eventsSecure","aspen/info","alarms","time",
                      "developer","devbridge","fdb","debug","features","config","apps","system","logs"]
            results = {}
            async def probe(code, path, label):
                req, tok, mid = coap_req(code, path)
                dtls.write(req)
                out = dtls.drain()
                if out:
                    await gg.send_ip(ip_udp(out))
                got = None
                t0 = time.time()
                while time.time() - t0 < 3:
                    await asyncio.sleep(0.03)
                    out2 = dtls.drain()
                    if out2:
                        await gg.send_ip(ip_udp(out2))
                    data = dtls.read()
                    if data:
                        print(f"[coap] rx {data.hex()}", flush=True)
                        if len(data) >= 8 and data[4:8] == tok:
                            got = data
                            break
                if got:
                    cv = got[1]
                    res = f"{cv>>5}.{cv&0x1f:02d} {got.hex()}"
                else:
                    res = "timeout"
                results[(label, path)] = res
                print(f"{label:5s} {path:26s} {res}", flush=True)
            for path in routes:
                await probe(0x01, path, "GET")
            for path in ["app/inbox","tiles/config","sync/response","sb/records","sb/delete-records","md/3d02","bt/classic/configure"]:
                await probe(0x02, path, "POST")
                await probe(0x03, path, "PUT")
        rx_task.cancel()

if __name__ == "__main__":
    asyncio.run(main())

