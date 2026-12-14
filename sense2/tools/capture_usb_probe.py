import subprocess, time, os, signal, struct, tempfile
from collections import Counter, defaultdict
EXE=os.environ.get("USBPcap_EXE") or "USBPcapCMD.exe"
PORT=os.environ.get("WATCH_SERIAL_PORT")
if not PORT:
    raise SystemExit("set WATCH_SERIAL_PORT to the watch serial port")
OD=os.environ.get("USB_CAPTURE_DIR", os.path.join(tempfile.gettempdir(), "opencode"))
OUT=os.path.join(OD,"final.pcap")
CREATE_NEW_PROCESS_GROUP=0x00000200
SIG=bytes([0xDE,0xAD,0xBE,0xEF])*16  # 64

def start():
    if os.path.exists(OUT):
        try: os.remove(OUT)
        except Exception: pass
    return subprocess.Popen([EXE,"-d",r"\\.\USBPcap1","-o",OUT,"-s","65535","-b","16777216","-A"],
        creationflags=CREATE_NEW_PROCESS_GROUP,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
def stop(p):
    try: p.send_signal(signal.CTRL_BREAK_EVENT)
    except Exception: pass
    try: p.wait(timeout=5)
    except Exception: p.kill()

p=start(); time.sleep(1.0)
import serial
try:
    s=serial.Serial(PORT,115200,timeout=1,write_timeout=1)
    s.dtr=True; s.rts=True; time.sleep(0.1)
    for _ in range(3):
        try: n=s.write(SIG); print("write",n)
        except Exception as e: print("write err",e)
        time.sleep(0.3)
        try:
            d=s.read(256); print("read",len(d),d[:16].hex())
        except Exception as e: print("read err",e)
    s.close()
except Exception as e:
    print("serial open err",e)
time.sleep(1.0); stop(p)

data=open(OUT,'rb').read()
print("pcap bytes:",len(data))
if len(data)>=24:
    endian='<' if data[:4]==b'\xd4\xc3\xb2\xa1' else '>'
    lt=struct.unpack(endian+'I',data[20:24])[0]; off=24
    trn={0:'ISOC',1:'INT',2:'CTRL',3:'BULK'}
    c=Counter(); ev=[]
    while off+16<=len(data):
        _,_,incl,_=struct.unpack(endian+'IIII',data[off:off+16]); off+=16
        if incl==0 or off+incl>len(data): break
        blob=data[off:off+incl]; off+=incl
        if lt!=249 or len(blob)<27: continue
        hl=struct.unpack_from('<H',blob,0)[0]
        status=struct.unpack_from('<I',blob,10)[0]
        fno=struct.unpack_from('<H',blob,14)[0]
        dev=struct.unpack_from('<H',blob,19)[0]
        ep=blob[21]; transfer=blob[22]
        dl=struct.unpack_from('<I',blob,23)[0]
        pl=blob[hl:hl+dl] if dl else b''
        epn=ep&0x7f; dirn='IN' if ep&0x80 else 'OUT'
        c[(dev,epn,dirn,trn.get(transfer,transfer))]+=1
        if dev==1 and epn!=0 and len(ev)<60:
            ev.append((fno,epn,dirn,trn.get(transfer),status,pl[:48].hex()))
    print("breakdown:")
    for k,v in sorted(c.items(), key=lambda kv:str(kv[0])): print("   ",k,"->",v)
    print("watch(dev1) non-EP0 events:",len(ev))
    for e in ev: print("   ",e)
