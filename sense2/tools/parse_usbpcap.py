import struct, sys

fn = sys.argv[1]
with open(fn, 'rb') as f:
    data = f.read()

if len(data) < 24:
    print(f'{fn}: too small ({len(data)} bytes)')
    sys.exit(0)

magic = data[:4]
if magic == b'\xd4\xc3\xb2\xa1':
    endian = '<'; nano = False
elif magic == b'\xa1\xb2\xc3\xd4':
    endian = '>'; nano = False
elif magic in (b'\x4d\x3c\xb2\xa1',):
    endian = '<'; nano = True
elif magic in (b'\xa1\xb2\x3c\x4d',):
    endian = '>'; nano = True
else:
    print(f'{fn}: not a pcap (magic={magic.hex()})')
    sys.exit(0)

linktype = struct.unpack(endian + 'I', data[20:24])[0]
off = 24
pkts = 0
devs = {}
func_names = {0:'SUBMIT',1:'COMPLETE',2:'ERROR'}
ep_names = {}
transfers = 0
interesting = []
target_bus = None

while off + 16 <= len(data):
    ts_s, ts_u, incl, orig = struct.unpack(endian + 'IIII', data[off:off+16])
    off += 16
    if incl == 0 or off + incl > len(data):
        break
    blob = data[off:off+incl]
    off += incl
    pkts += 1
    if linktype != 249:
        continue
    if len(blob) < 27:
        continue
    (headerLen,) = struct.unpack_from('<H', blob, 0)
    (irpId,) = struct.unpack_from('<Q', blob, 2)
    (status,) = struct.unpack_from('<I', blob, 10)
    (function,) = struct.unpack_from('<H', blob, 14)
    (info,) = struct.unpack_from('<B', blob, 16)
    (bus,) = struct.unpack_from('<H', blob, 17)
    (devaddr,) = struct.unpack_from('<H', blob, 19)
    (endpoint,) = struct.unpack_from('<B', blob, 21)
    (transfer,) = struct.unpack_from('<B', blob, 22)
    (datalen,) = struct.unpack_from('<I', blob, 23)
    payload = blob[headerLen:headerLen+datalen] if datalen else b''
    key = (devaddr, endpoint)
    # track device seen by VID/PID in device descriptor payloads
    if len(payload) >= 12 and payload[1] == 0x01:
        vid, pid = struct.unpack_from('<HH', payload, 8)
        devs[devaddr] = (vid, pid, payload[4], payload[5])  # bcdUSB low
    if payload and len(payload) >= 8 and payload[1] == 0x02:
        # config descriptor
        wl = struct.unpack_from('<H', payload, 2)[0]
        pass
    transfers += 1

print(f'{fn}: pkts={pkts} linktype={linktype} usb_transfers={transfers}')
for a, (vid, pid, bcdu, bcdd) in sorted(devs.items()):
    print(f'  device addr {a}: VID {vid:04x} PID {pid:04x}')
if not devs:
    print('  (no device descriptors in capture)')
