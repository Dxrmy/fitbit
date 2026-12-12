#!/usr/bin/env node
'use strict';

/*
 * fbusb.js - direct USB Developer Bridge client for Fitbit Sense 2 / Versa 4.
 *
 * The cloud developer relay is gone (Fitbit legacy OAuth was decommissioned
 * 2026-10-30), but the watch still exposes a USB CDC interface named "CDC-FDB".
 * The newer SDK CLI (1.8.0-pre.11) knows how to talk to it:
 *
 *   USB bulk endpoints -> PULSE framing -> PULSE port 0x3e20 -> FDB JSON-RPC
 *
 * This script uses that code directly and never contacts Fitbit's servers.
 *
 * Requirements (PC, not Termux):
 *   - Node.js + build tools + libusb-1.0 headers
 *   - npm install @fitbit/sdk-cli@1.8.0-pre.11
 *   - Linux: udev rule for 2687:fd13 (or run as root)
 *   - Watch on charger, Settings -> Developer Bridge -> USB debugging ON
 *   - USB cable that carries data (not charge-only)
 *
 * Usage:
 *   node fbusb.js list
 *   node fbusb.js info [--name <device>]
 *   node fbusb.js eval '<js expression>' [--name <device>]
 *   node fbusb.js repl [--name <device>]
 *   node fbusb.js screenshot out.png [--name <device>]
 *   node fbusb.js heap out.bin [--format <fmt>] [--name <device>]
 *   node fbusb.js raw <method> '<json params>' [--name <device>]
 *   node fbusb.js contents <uuid> <app|companion> [--name <device>]
 *
 * All commands also accept:
 *   --name <device>   pick a USB device by name substring
 *   --dump            write every FDB JSON message to fdb-*.log
 */

const fs = require('fs');
const path = require('path');
const readline = require('readline');
const { RemoteHost } = require('@fitbit/fdb-debugger');

function loadUSB() {
  try {
    return {
      USBSerialDevice: require('@fitbit/sdk-cli/lib/models/USBSerialDevice').default,
      PULSEAdapter: require('@fitbit/sdk-cli/lib/models/PULSEAdapter').default,
    };
  } catch (err) {
    throw new Error(
      `USB support unavailable (${err && err.message ? err.message : err}). ` +
      'This tool needs node-usb + libusb; run it on a PC with the watch attached.'
    );
  }
}

function usage(code = 1) {
  const src = fs.readFileSync(__filename, 'utf8');
  const start = src.indexOf('/*');
  const end = src.indexOf('*/', start);
  console.error(src.slice(start + 2, end).replace(/^\s*!?/, '').trim());
  process.exit(code);
}

function parseArgs(argv) {
  const opts = { name: null, format: null, dump: false, _: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--name') opts.name = argv[++i];
    else if (a === '--format') opts.format = argv[++i];
    else if (a === '--dump') opts.dump = true;
    else if (a === '-h' || a === '--help') usage(0);
    else opts._.push(a);
  }
  return opts;
}

async function listDevices() {
  const { USBSerialDevice } = loadUSB();
  const devices = await USBSerialDevice.list();
  if (devices.length === 0) {
    console.log('No Fitbit USB device found.');
    console.log('Check: watch on charger, Developer Bridge -> USB debugging enabled,');
    console.log('data-capable cable, and (Linux) the 2687:fd13 udev rule.');
    return devices;
  }
  devices.forEach((d, i) => console.log(`${i}: ${d.name}${d.opened ? ' (opened)' : ''}`));
  return devices;
}

async function connect(opts) {
  const { USBSerialDevice, PULSEAdapter } = loadUSB();
  const devices = await USBSerialDevice.list();
  if (devices.length === 0) {
    throw new Error('No Fitbit USB device found. Is USB debugging on and the watch on its charger?');
  }
  const target = opts.name
    ? devices.find(d => d.name === opts.name || d.name.includes(opts.name))
    : devices[0];
  if (!target) {
    throw new Error(`No USB device matching ${JSON.stringify(opts.name)}. Try \`list\`.`);
  }
  console.error(`Opening USB device "${target.name}" ...`);
  const raw = await target.connect();
  const pulse = await PULSEAdapter.create(raw);
  let transforms = {};
  if (opts.dump) {
    const { Transform } = require('stream');
    const dumpPath = `fdb-${new Date().toISOString().replace(/[:.]/g, '-')}.log`;
    const fd = fs.openSync(dumpPath, 'w');
    const makeTap = prefix => new Transform({
      objectMode: true,
      transform(chunk, enc, cb) {
        fs.writeSync(fd, `[${prefix}] ${JSON.stringify(chunk)}\n`);
        cb(null, chunk);
      },
    });
    transforms = {
      preSerializeTransform: makeTap('send'),
      postDeserializeTransform: makeTap('recv'),
    };
    console.error(`Dumping FDB messages to ${dumpPath}`);
  }
  const host = await RemoteHost.connect(pulse, Object.assign({ userAgentSuffix: 'fbusb/0.1' }, transforms));
  console.error(`Connected. device=${JSON.stringify(host.info.device)} hostKind=${host.info.hostKind}`);
  return { raw, pulse, host };
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  const cmd = opts._[0];
  if (!cmd) usage(1);

  if (cmd === 'list') {
    await listDevices();
    return;
  }

  if (cmd === 'info') {
    const { raw, host } = await connect(opts);
    console.log(JSON.stringify(host.info, null, 2));
    raw.destroy();
    return;
  }

  if (cmd === 'eval') {
    const code = opts._[1];
    if (!code) usage(1);
    const { raw, host } = await connect(opts);
    if (!host.hasEvalSupport()) {
      console.error('This host does not advertise eval/REPL support.');
      console.log(JSON.stringify(host.info.capabilities, null, 2));
      raw.destroy();
      process.exitCode = 3;
      return;
    }
    const result = await host.eval(code);
    console.log(JSON.stringify(result, null, 2));
    raw.destroy();
    return;
  }

  if (cmd === 'repl') {
    const { raw, host } = await connect(opts);
    if (!host.hasEvalSupport()) {
      console.error('This host does not advertise eval/REPL support.');
      console.log(JSON.stringify(host.info.capabilities, null, 2));
      raw.destroy();
      process.exitCode = 3;
      return;
    }
    host.on('consoleMessage', msg => {
      const level = msg.level || msg.type || 'log';
      console.error(`[watch ${level}] ${msg.message ?? msg.text ?? JSON.stringify(msg)}`);
    });
    const rl = readline.createInterface({
      input: process.stdin,
      output: process.stdout,
      prompt: 'fbusb$ ',
      historySize: 200,
    });
    rl.prompt();
    rl.on('line', async line => {
      const code = line.trim();
      if (code === 'exit' || code === 'quit') {
        rl.close();
        return;
      }
      if (code.length > 0) {
        try {
          const result = await host.eval(code);
          console.log(JSON.stringify(result, null, 2));
        } catch (err) {
          console.error(String(err && err.message ? err.message : err));
        }
      }
      rl.prompt();
    });
    rl.on('close', () => {
      raw.destroy();
      process.exit(0);
    });
    return;
  }

  if (cmd === 'screenshot') {
    const out = opts._[1] || `screenshot-${Date.now()}.png`;
    const { raw, host } = await connect(opts);
    const formats = host.screenshotFormats();
    if (formats.length === 0) {
      console.error('Screenshot not supported by this host.');
      raw.destroy();
      process.exitCode = 3;
      return;
    }
    const format = opts.format || formats[0];
    console.error(`Capturing ${format} screenshot ...`);
    const buf = await host.takeScreenshot(format);
    fs.writeFileSync(out, buf);
    console.log(`Wrote ${buf.length} bytes to ${path.resolve(out)}`);
    raw.destroy();
    return;
  }

  if (cmd === 'heap') {
    const out = opts._[1] || `heap-${Date.now()}.bin`;
    const { raw, host } = await connect(opts);
    const support = host.getHeapSnapshotSupport();
    if (!support.supported) {
      console.error('Heap snapshot not supported by this host.');
      raw.destroy();
      process.exitCode = 3;
      return;
    }
    const format = opts.format || support.formats[0];
    if (!format) {
      console.error('No heap snapshot format advertised.');
      raw.destroy();
      process.exitCode = 3;
      return;
    }
    console.error(`Capturing heap snapshot in ${format} ...`);
    const buf = await host.captureHeapSnapshot(format);
    fs.writeFileSync(out, buf);
    console.log(`Wrote ${buf.length} bytes to ${path.resolve(out)}`);
    raw.destroy();
    return;
  }

  if (cmd === 'contents') {
    const [uuid, component] = opts._.slice(1);
    if (!uuid || !['app', 'companion'].includes(component)) usage(1);
    const { raw, host } = await connect(opts);
    const list = await host.getInstalledAppContents(uuid, component);
    console.log(JSON.stringify(list, null, 2));
    raw.destroy();
    return;
  }

  if (cmd === 'raw') {
    const [method, paramsJson] = opts._.slice(1);
    if (!method) usage(1);
    const { raw, host } = await connect(opts);
    const params = paramsJson ? JSON.parse(paramsJson) : undefined;
    const result = await host.rpc.callMethod(method, params, { timeout: 60000 });
    console.log(JSON.stringify(result, null, 2));
    raw.destroy();
    return;
  }

  console.error(`Unknown command: ${cmd}`);
  usage(2);
}

main().catch(err => {
  console.error(`ERROR: ${err && err.message ? err.message : err}`);
  process.exit(1);
});
