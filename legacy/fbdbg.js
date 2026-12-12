#!/usr/bin/env node
'use strict';

/*
 * fbdbg.js - small Developer Bridge client for the Fitbit Sense 2 / Versa 4.
 *
 * It reuses the Fitbit SDK CLI's auth + developer-relay code, then talks to
 * the watch with @fitbit/fdb-debugger. This gives direct access to the
 * protocol methods (eval, screenshot, heap snapshot, app contents, raw RPC)
 * without the vorpal shell.
 *
 * Usage:
 *   node fbdbg.js list
 *   node fbdbg.js info [--kind app|companion] [--host <id>]
 *   node fbdbg.js eval '<js expression>' [--kind ...] [--host ...]
 *   node fbdbg.js screenshot out.png [--kind ...] [--host ...]
 *   node fbdbg.js heap out.bin [--format <fmt>] [--kind ...] [--host ...]
 *   node fbdbg.js contents <uuid> <app|companion> [--kind ...] [--host ...]
 *   node fbdbg.js raw <method> '<json params>' [--kind ...] [--host ...]
 *
 * Login is shared with the Fitbit SDK CLI (token stored by ./fitbit once).
 * Requires mobile data / internet: the watch is reached through Fitbit's
 * cloud developer relay, not directly over BLE or USB.
 */

const fs = require('fs');
const path = require('path');
const { RemoteHost } = require('@fitbit/fdb-debugger');
const developerRelay = require('@fitbit/sdk-cli/lib/api/developerRelay');
const auth = require('@fitbit/sdk-cli/lib/auth');

function usage(code = 1) {
  console.error(fs.readFileSync(__filename, 'utf8').split('*/')[0].replace(/^.*?\/\*/s, '').trim());
  process.exit(code);
}

function parseArgs(argv) {
  const opts = { kind: 'app', host: null, format: null, _: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--kind') opts.kind = argv[++i];
    else if (a === '--host') opts.host = argv[++i];
    else if (a === '--format') opts.format = argv[++i];
    else if (a === '-h' || a === '--help') usage(0);
    else opts._.push(a);
  }
  if (!['app', 'companion'].includes(opts.kind)) {
    console.error('--kind must be "app" or "companion"');
    process.exit(2);
  }
  return opts;
}

async function getToken() {
  const token = await auth.getAccessToken();
  if (!token) {
    throw new Error('Not logged in. Run `npx fitbit` once in this folder and complete the Fitbit login.');
  }
  return token;
}

async function listHosts() {
  await getToken();
  const hosts = await developerRelay.hosts();
  const summarize = (type, list) => {
    console.log(`${type}: ${list.length} host(s)`);
    for (const h of list) {
      console.log(`  id=${h.id}`);
      console.log(`    name=${h.displayName}`);
      console.log(`    state=${h.state}`);
      console.log(`    roles=${JSON.stringify(h.roles)}`);
    }
  };
  summarize('Device (APP_HOST)', hosts.appHost);
  summarize('Phone (COMPANION_HOST)', hosts.companionHost);
  return hosts;
}

async function connect(opts) {
  await getToken();
  const hosts = await developerRelay.hosts();
  const pool = opts.kind === 'app' ? hosts.appHost : hosts.companionHost;
  const available = pool.filter(h => h.state === 'available');
  if (available.length === 0) {
    throw new Error(`No available ${opts.kind} host. Is the Developer Bridge enabled and the watch awake/paired?`);
  }
  const target = opts.host
    ? available.find(h => h.id === opts.host || h.displayName === opts.host)
    : available[0];
  if (!target) {
    throw new Error(`Host ${JSON.stringify(opts.host)} not found. Try \`list\`.`);
  }
  console.error(`Connecting to ${opts.kind} host "${target.displayName}" (${target.id}) ...`);
  const ws = await developerRelay.connect(target.id);
  const host = await RemoteHost.connect(ws, { userAgentSuffix: 'fbdbg/0.1' });
  console.error(`Connected. device=${JSON.stringify(host.info.device)} hostKind=${host.info.hostKind}`);
  return { ws, host };
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  const cmd = opts._[0];
  if (!cmd) usage(1);

  if (cmd === 'list') {
    await listHosts();
    return;
  }

  if (cmd === 'info') {
    const { ws, host } = await connect(opts);
    console.log(JSON.stringify(host.info, null, 2));
    ws.close();
    return;
  }

  if (cmd === 'eval') {
    const code = opts._[1];
    if (!code) usage(1);
    const { ws, host } = await connect(opts);
    if (!host.hasEvalSupport()) {
      console.error('This host does not advertise eval/REPL support.');
      console.log(JSON.stringify(host.info.capabilities, null, 2));
      ws.close();
      process.exitCode = 3;
      return;
    }
    const result = await host.eval(code);
    console.log(JSON.stringify(result, null, 2));
    ws.close();
    return;
  }

  if (cmd === 'screenshot') {
    const out = opts._[1] || `screenshot-${Date.now()}.png`;
    const { ws, host } = await connect(opts);
    const formats = host.screenshotFormats();
    if (formats.length === 0) {
      console.error('Screenshot not supported by this host.');
      ws.close();
      process.exitCode = 3;
      return;
    }
    const format = opts.format || formats[0];
    console.error(`Capturing ${format} screenshot ...`);
    const buf = await host.takeScreenshot(format);
    fs.writeFileSync(out, buf);
    console.log(`Wrote ${buf.length} bytes to ${path.resolve(out)}`);
    ws.close();
    return;
  }

  if (cmd === 'heap') {
    const out = opts._[1] || `heap-${Date.now()}.bin`;
    const { ws, host } = await connect(opts);
    const support = host.getHeapSnapshotSupport();
    if (!support.supported) {
      console.error('Heap snapshot not supported by this host.');
      ws.close();
      process.exitCode = 3;
      return;
    }
    const format = opts.format || support.formats[0];
    if (!format) {
      console.error('No heap snapshot format advertised.');
      ws.close();
      process.exitCode = 3;
      return;
    }
    console.error(`Capturing heap snapshot in ${format} ...`);
    const buf = await host.captureHeapSnapshot(format);
    fs.writeFileSync(out, buf);
    console.log(`Wrote ${buf.length} bytes to ${path.resolve(out)}`);
    ws.close();
    return;
  }

  if (cmd === 'contents') {
    const [uuid, component] = opts._.slice(1);
    if (!uuid || !['app', 'companion'].includes(component)) usage(1);
    const { ws, host } = await connect(opts);
    const list = await host.getInstalledAppContents(uuid, component);
    console.log(JSON.stringify(list, null, 2));
    ws.close();
    return;
  }

  if (cmd === 'raw') {
    const [method, paramsJson] = opts._.slice(1);
    if (!method) usage(1);
    const { ws, host } = await connect(opts);
    const params = paramsJson ? JSON.parse(paramsJson) : undefined;
    const result = await host.rpc.callMethod(method, params, { timeout: 60000 });
    console.log(JSON.stringify(result, null, 2));
    ws.close();
    return;
  }

  console.error(`Unknown command: ${cmd}`);
  usage(2);
}

main().catch(err => {
  console.error(`ERROR: ${err && err.message ? err.message : err}`);
  process.exit(1);
});
