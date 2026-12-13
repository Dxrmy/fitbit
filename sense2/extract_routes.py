import os, re, sys

ROOT = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("DECODED_ROOT", "decoded_full")

init_re = re.compile(r'invoke-\w+\s+\{([^}]*)\},\s+Lcom/fitbit/goldengate/bindings/coap/data/OutgoingRequestBuilder;-><init>')
add_re  = re.compile(r'invoke-\w+(?:/range)?\s+\{([^}]*)\},\s+Lcom/fitbit/goldengate/bindings/coap/(?:bindings/coap/)?Endpoint;->addResourceHandler')
addd_re = re.compile(r'invoke-\w+(?:/range)?\s+\{([^}]*)\},\s+Lcom/fitbit/goldengate/bindings/coap/Endpoint\$-CC;->addResourceHandler\$default')

const_re = re.compile(r'const-string(?:/jumbo)?\s+(\w+),\s*"(.*)"')

def regs(s):
    out=[]
    for part in s.split(','):
        part=part.strip()
        if not part: continue
        if '..' in part:
            a,b=part.split('..'); a=a.strip(); b=b.strip()
            ma=re.match(r'v(\d+)$',a); mb=re.match(r'v(\d+)$',b)
            if ma and mb and int(mb.group(1))-int(ma.group(1)) < 40:
                for n in range(int(ma.group(1)), int(mb.group(1))+1):
                    out.append(f'v{n}')
            else:
                out += [a,b]
        else:
            out.append(part)
    return out

routes={}  # path -> list of "file:line"
def record(path, where):
    if not path: return
    if any(ch.isspace() for ch in path): return
    routes.setdefault(path, []).append(where)

count=0
for dirpath,_,files in os.walk(ROOT):
    for fn in files:
        if not fn.endswith('.smali'): continue
        p=os.path.join(dirpath,fn)
        try:
            lines=open(p,encoding='utf-8',errors='ignore').read().splitlines()
        except Exception:
            continue
        for i,ln in enumerate(lines):
            reg=None
            m=init_re.search(ln) or add_re.search(ln) or addd_re.search(ln)
            if not m: continue
            rs=regs(m.group(1))
            # for <init>: [obj, String, Method] ; for addResourceHandler: [obj, String, handler, conf]
            if len(rs)>=2:
                reg=rs[1]
            if not reg: continue
            # lookback for const-string into that register
            found=None
            for j in range(i-1, max(-1,i-80), -1):
                cm=const_re.search(lines[j])
                if cm and cm.group(1)==reg:
                    found=cm.group(2); break
            rel=os.path.relpath(p,ROOT)
            record(found, f"{rel}:{i+1}")
            count+=1

print(f"init/add call sites processed: {count}")
print(f"distinct URI path strings recovered: {len(routes)}\n")
for path in sorted(routes):
    locs=routes[path]
    print(f"{path!r:60s} {locs[0]}")
