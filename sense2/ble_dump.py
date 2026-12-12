import asyncio, bleak
async def m():
 ds = await bleak.BleakScanner.discover(8, return_adv=True)
 target = None
 for addr, (d, adv) in sorted(ds.items(), key=lambda x: x[1][1].rssi, reverse=True):
  uuids = [u.lower() for u in (adv.service_uuids or [])]
  name = d.name or adv.local_name or ''
  print(f'{adv.rssi:>4} dBm | {addr} | {name!r} | UUIDs={uuids} | MFR={list(adv.manufacturer_data.keys())}')
  if ('sense' in name.lower()) or any('adabfb00' in u for u in uuids): target = d
 if not target: print('\nNo Fitbit found. Turn OFF phone Bluetooth and wake the watch screen.'); return
 print(f'\nConnecting to {target.address} ({target.name})...')
 async with bleak.BleakClient(target.address) as c:
  for s in c.services:
   print('SVC', s.uuid, s.description)
   for ch in s.characteristics: print('  CHR', ch.uuid, ch.properties)
asyncio.run(m())
