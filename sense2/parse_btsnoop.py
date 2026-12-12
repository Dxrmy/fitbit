import struct, sys
from collections import Counter, defaultdict

def parse(path):
    data = open(path,'rb').read()
    assert data[:8] == b'btsnoop\x00', 'bad magic'
    version = struct.unpack('>I', data[8:12])[0]
    datalink = struct.unpack('>I', data[12:16])[0]
    off = 16; recs = 0
    att = []          # (dir, opcode, handle, value)
    ev = Counter()
    acl_dir = Counter()
    n_acl=0; n_att=0
    while off + 24 <= len(data):
        orig, incl, flags, drops = struct.unpack('>IIII', data[off:off+16])
        ts = struct.unpack('>Q', data[off+16:off+24])[0]
        off += 24
        if incl == 0 or off+incl > len(data): break
        pkt = data[off:off+incl]; off += incl; recs += 1
        if not pkt: continue
        typ = pkt[0]  # H4 type
        direction = 'R' if (flags & 1) else 'S'   # R=from controller(watch->phone), S=host->ctrl
        if typ == 0x04 and len(pkt) >= 3:   # HCI Event
            ev[('EVT', pkt[1])] += 1
            continue
        if typ != 0x02 or len(pkt) < 5:     # only ACL
            continue
        n_acl += 1
        hci = pkt[1:]
        handle_flags = struct.unpack('<H', hci[0:2])[0]
        dlen = struct.unpack('<H', hci[2:4])[0]
        acl = hci[4:4+dlen]
        if len(acl) < 4: continue
        l2len = struct.unpack('<H', acl[0:2])[0]
        cid = struct.unpack('<H', acl[2:4])[0]
        payload = acl[4:4+l2len]
        acl_dir[direction] += 1
        if cid != 0x0004 or not payload:   # ATT fixed channel
            continue
        n_att += 1
        op = payload[0]
        h = struct.unpack('<H', payload[1:3])[0] if len(payload)>=3 else -1
        val = payload[3:] if len(payload)>=3 else b''
        att.append((direction, op, h, val))
    return dict(version=version,datalink=datalink,recs=recs,n_acl=n_acl,n_att=n_att,
                ev=ev,acl_dir=acl_dir,att=att)

OP = {0x12:'WriteReq',0x52:'WriteCmd',0x1b:'Notify',0x1d:'Indicate',
      0x0a:'ReadReq',0x0b:'ReadResp',0x10:'ReadByTypeReq',0x11:'ReadByTypeResp',
      0x16:'PrepWrite',0x18:'ExecWrite',0x01:'ErrorResp',0x13:'WriteResp',
      0x1e:'IndConfirm',0x1f:'SvcChanged',0x08:'ReadByGrpReq',0x09:'ReadByGrpResp'}

for path in sys.argv[1:]:
    r = parse(path)
    print(f"\n==== {path} ====")
    print(f"version={r['version']} datalink={r['datalink']} records={r['recs']} ACL={r['n_acl']} ATT={r['n_att']}")
    print("ACL dir (S=phone->watch, R=watch->phone):", dict(r['acl_dir']))
    evsum = Counter({k[1]:v for k,v in r['ev'].items() if k[0]=='EVT'})
    print("top HCI events (code:count):", dict(evsum.most_common(10)))
    byh = defaultdict(Counter)
    vals = defaultdict(list)
    for d,op,h,val in r['att']:
        byh[h][(OP.get(op,hex(op)), d)] += 1
        if len(vals[h]) < 8 and val:
            vals[h].append((d, OP.get(op,hex(op)), val[:40].hex()))
    print("\nATT traffic by handle:")
    for h in sorted(byh):
        tot = sum(byh[h].values())
        print(f"  handle 0x{h:04x} (dec {h}) total={tot}")
        for (opname,d),cnt in byh[h].most_common():
            print(f"      {d} {opname:14s} x{cnt}")
        for d,opname,hexv in vals[h]:
            print(f"      sample {d} {opname}: {hexv}")
