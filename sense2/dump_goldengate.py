import struct, sys

def parse(path):
    data = open(path,'rb').read()
    assert data[:8] == b'btsnoop\x00'
    off = 16
    out = []
    t0 = None
    while off + 24 <= len(data):
        orig, incl, flags, drops = struct.unpack('>IIII', data[off:off+16])
        ts = struct.unpack('>Q', data[off+16:off+24])[0]
        off += 24
        if incl == 0 or off+incl > len(data): break
        pkt = data[off:off+incl]; off += incl
        if not pkt or pkt[0] != 0x02 or len(pkt) < 5: continue
        hci = pkt[1:]
        dlen = struct.unpack('<H', hci[2:4])[0]
        acl = hci[4:4+dlen]
        if len(acl) < 4: continue
        l2len = struct.unpack('<H', acl[0:2])[0]
        cid = struct.unpack('<H', acl[2:4])[0]
        if cid != 0x0004: continue
        payload = acl[4:4+l2len]
        if not payload: continue
        op = payload[0]
        h = struct.unpack('<H', payload[1:3])[0] if len(payload)>=3 else -1
        val = payload[3:] if len(payload)>=3 else b''
        direction = 'watch->phone' if (flags & 1) else 'phone->watch'
        if t0 is None: t0 = ts
        out.append((ts, direction, op, h, val))
    return out, t0

for path in sys.argv[1:]:
    frames, t0 = parse(path)
    print(f"\n==== {path} ====")
    print(f"total ATT frames={len(frames)}")
    # first index where 0x52/0x54 appears
    idxs = [i for i,(ts,d,op,h,v) in enumerate(frames) if h in (0x52,0x54)]
    first = idxs[0] if idxs else None
    print(f"first goldengate handle at frame #{first}")
    shown = 0
    for i,(ts,d,op,h,v) in enumerate(frames):
        if h not in (0x52,0x54): continue
        dt = (ts - (frames[first][0] if first is not None else ts))/1000.0
        tag = 'WRITE(RX)' if h==0x52 else 'NOTIF(TX)'
        mark = ' <<<' if i==first else ''
        print(f"  #{i:4d} +{dt:8.2f}ms {d:13s} {tag} {v.hex()}{mark}")
        shown += 1
        if shown >= 120: 
            print("  ... (truncated)")
            break
