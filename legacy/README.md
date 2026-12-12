# Legacy cloud Developer Bridge client

`fbdbg.js` talks to the watch through Fitbit's **cloud developer relay** using
the SDK CLI's OAuth login and `@fitbit/fdb-debugger`.

**This route no longer works.** Fitbit decommissioned the legacy Web API and
OAuth 2.0 endpoints on **2026-10-30**:

```
POST https://api.fitbit.com/oauth2/token
410 Gone
"The legacy Fitbit Web API and OAuth 2.0 endpoints were decommissioned on
October 30, 2026."
```

The relay host itself still answers (`401` without a token, WebSocket `426
Upgrade Required`), so the file is kept as a reference for the protocol and in
case a valid token ever becomes available again.

## If you somehow have a token

```sh
npm install --ignore-scripts @fitbit/sdk-cli@1.8.0-pre.11
node fbdbg.js list
node fbdbg.js info
node fbdbg.js eval '1 + 1'
node fbdbg.js screenshot shot.png
```

Login/token storage is shared with the Fitbit SDK CLI (`@fitbit/sdk-cli`'s
`auth` module, backed by `keytar`). On Termux, `keytar` needs a stub because
there is no libsecret; on a PC the real module works.

## Use the USB tool instead

[`../usb/`](../usb/) bypasses the cloud entirely and is the supported path.
