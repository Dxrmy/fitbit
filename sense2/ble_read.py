import asyncio, os, bleak
ADDR = os.environ.get('SENSE2_ADDR', '')
if not ADDR:
    raise SystemExit('set SENSE2_ADDR to the watch BLE address')
async def m():
 async with bleak.BleakClient(ADDR) as c:
  for s in c.services:
   for ch in s.characteristics:
    if 'read' in ch.properties:
     try:
      v = await c.read_gatt_char(ch.uuid)
      txt = v.decode('utf-8', errors='replace')
      print(f'{ch.uuid} | HEX={v.hex()} | TXT={txt!r}')
     except Exception as e:
      print(f'{ch.uuid} | ERR={e}')
asyncio.run(m())
