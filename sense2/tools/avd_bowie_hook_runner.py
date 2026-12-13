#!/usr/bin/env python3
"""Minimal runner for avd_bowie_hook.js.

Dumps the Fitbit app's live MD- keys from a rooted google_apis AVD. The keys
land in this script's stdout (keep them local; never commit).

Setup:
    npm i frida-java-bridge frida-compile      # in this tools/ directory
    adb -s emulator-5554 root
    adb -s emulator-5554 shell "pidof com.fitbit.FitbitMobile"   # get the PID

Usage:
    python avd_bowie_hook_runner.py <encodedId> --pid <PID> [--device emulator-5554]
"""
import argparse
import os
import subprocess
import sys
import time

import frida

HERE = os.path.dirname(os.path.abspath(__file__))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("encoded_id", help="device encodedId (device_database core_device.encodedId)")
    ap.add_argument("--pid", type=int, required=True, help="Fitbit app PID (pidof com.fitbit.FitbitMobile)")
    ap.add_argument("--device", default="emulator-5554")
    ap.add_argument("--bundle", default=os.path.join(HERE, "avd_bowie_hook.bundle.js"))
    args = ap.parse_args()

    if not os.path.exists(args.bundle):
        print("compiling avd_bowie_hook.js ...", flush=True)
        subprocess.check_call(["npx", "frida-compile", "avd_bowie_hook.js",
                               "-o", os.path.basename(args.bundle)], cwd=HERE, shell=(os.name == "nt"))

    device = frida.get_device_manager().get_device(args.device)
    session = device.attach(args.pid)
    script = session.create_script(open(args.bundle, encoding="utf-8").read())
    script.set_log_handler(lambda level, text: print(text, flush=True))
    script.on("message", lambda m, d: print(m, flush=True))
    script.load()
    time.sleep(1)
    for line in script.exports_sync.fetchkey(args.encoded_id):
        print(line, flush=True)
    time.sleep(1)


if __name__ == "__main__":
    main()
