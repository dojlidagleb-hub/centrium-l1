#!/usr/bin/env python3
"""Exercise real Android GATT and a disposable four-validator testnet.

Requires two or three dedicated, explicitly selected test devices. No clearing of application data,
no adb root, no private-key export. Only --isolate-avds touches Android network settings.
"""
import argparse
import concurrent.futures
import json
from pathlib import Path
import re
import subprocess as sp
import sys
import threading
import time
import urllib.request

from committee_pin import committee_pin

PACKAGE = "org.centrium.frontier"
RUNNER = f"{PACKAGE}.test/androidx.test.runner.AndroidJUnitRunner"
LAB = "centrium-frontier-lab"
DB = "/tmp/frontier-lab"
RPC = "http://127.0.0.1:27700"
PORT = "tcp:27700"
UNIT = 1_000_000_000
ROOT = Path(__file__).resolve().parents[1]
HEX32 = re.compile(r"[0-9a-f]{64}")
NO_PROXY = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def run(*cmd, data=None, timeout=90):
    task = sp.run(cmd, input=data, capture_output=True, timeout=timeout)
    if task.returncode:
        # Never echo stdin. Registration is public but large and linkable.
        reason = task.stderr.decode("utf-8", "replace") or task.stdout.decode("utf-8", "replace")
        raise RuntimeError(f"{cmd[0]} {cmd[1]} failed · {reason[-600:]}")
    return task.stdout.decode("utf-8", "replace").strip()


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def rpc(method, *params):
    payload = dict(jsonrpc="2.0", method=method, id=1)
    if params:
        payload["params"] = params
    body = json.dumps(payload).encode()
    req = urllib.request.Request(RPC, data=body, headers={"Content-Type": "application/json"})
    with NO_PROXY.open(req, timeout=8) as response:
        reply = json.load(response)
    require("result" in reply and reply.get("id") == 1, f"RPC failed · {method}")
    return reply["result"]


def read_value(report, name):
    key = "frontier_" + name
    match = re.search(rf"INSTRUMENTATION_STATUS: {key}=([0-9a-f]{{64}})\s", report)
    require(match is not None, f"Missing {key}")
    return match.group(1)


class Device:
    def __init__(self, serial):
        self.serial = serial
        self.reversed = False
        self.restore = []

    def adb(self, *args):
        return run("adb", "-s", self.serial, *args)

    def verify(self, isolate):
        require(self.adb("get-state") == "device", "Device unavailable")
        sdk = int(self.adb("shell", "getprop", "ro.build.version.sdk"))
        require(sdk >= 31, "Android 12 or later required")
        if isolate:
            require(re.fullmatch(r"emulator-\d+", self.serial)
                    and self.adb("shell", "getprop", "ro.kernel.qemu") == "1",
                    "--isolate-avds is restricted to local Android emulators")
        require(PORT not in self.adb("reverse", "--list"), f"Existing reverse on {PORT}")
        print(self.serial, "API", sdk, self.adb("shell", "getprop", "ro.product.model"))

    def install(self, folder):
        for suffix, name in (("", "debug"), (".test", "androidTest")):
            packages = self.adb("shell", "pm", "list", "packages", PACKAGE)
            require("package:" + PACKAGE + suffix not in packages.splitlines(),
                    f"Existing {PACKAGE + suffix} on {self.serial}. Only install on fresh devices.")
            result = self.adb("install", "-g", str(folder / f"Centrium-Frontier-{name}.apk"))
            require("Success" in result, result)

    def connect(self):
        self.adb("reverse", "--no-rebind", PORT, PORT)
        self.reversed = True

    def disconnect(self):
        if self.reversed:
            self.adb("reverse", "--remove", PORT)
            self.reversed = False

    def isolate(self):
        for service, key in (("wifi", "wifi_on"), ("data", "mobile_data")):
            value = self.adb("shell", "settings", "get", "global", key)
            require(value in ("0", "1"), f"Unknown {key} state · {value}")
            if value == "1":
                self.restore.append(service)
                self.adb("shell", "svc", service, "disable")

    def resume(self):
        while self.restore:
            self.adb("shell", "svc", self.restore[-1], "enable")
            self.restore.pop()

    def phase(self, phase, ready=None, **args):
        print(f"{self.serial} {phase}", flush=True)
        cmd = ["adb", "-s", self.serial, "shell", "am", "instrument", "-w",
               "-e", "class", f"{PACKAGE}.OnDeviceTest#pairLab", "-e", "phase", phase]
        for key, value in args.items():
            cmd.extend(["-e", key, value])
        proc = sp.Popen(cmd + [RUNNER], stdout=sp.PIPE, stderr=sp.STDOUT,
                        text=True, encoding="utf-8", errors="replace")
        timer = threading.Timer(155, proc.kill)
        timer.start()
        lines = []
        try:
            with proc:
                for line in proc.stdout:
                    lines.append(line)
                    if ready and "frontier_advertising=READY" in line:
                        ready.set()
        finally:
            timer.cancel()
        output = "".join(lines)
        ok = proc.returncode == 0 and "OK (1 test)" in output
        if not ok:
            print(output, file=sys.stderr)
            raise RuntimeError(f"Instrumentation failed · {self.serial} {phase}")
        for line in lines:
            if "frontier_" in line or re.match(r"\d+\t", line):
                print(line.rstrip())
        return output

    def create(self):
        # Derive the anchor from the host's genesis file, never from an RPC reply.
        pin = committee_pin(json.loads(run("docker", "exec", LAB, "cat", f"{DB}/genesis.json")))
        created = self.phase("create", committee=pin)
        require(read_value(created, "committee") == pin, "Missing committee pin")
        address = read_value(created, "address")
        public = self.adb("exec-out", "run-as", PACKAGE, "cat", "cache/pair-registration.hex")
        require(re.fullmatch("[0-9a-f]{10822}", public), "Unexpected public registration format")
        run("docker", "exec", "-i", LAB, "sh", "-c", f"cat >{DB}/public.hex", data=public.encode("ascii"))

        def faucet(operation, *flags):
            run("docker", "exec", LAB, "/target/debug/crx-wallet", operation, "--rpc", RPC,
                "--wallet", f"{DB}/faucet.json", *flags, "--wait")

        faucet("create-account", "--mobile-public", f"{DB}/public.hex")
        faucet("send", "--to", address, "--amount", str(10 * UNIT))
        return address


def check_state(plan, paid, via):
    book = rpc("crx_getFrontier", plan)
    require(book and book["id"] == plan and book["ready"] and not book["closed"], "Inactive plan")
    if via:
        expected = ([2, 4, 0], 4, 0) if paid else ([0, 0, 0], 0, 9 * UNIT)
    else:
        expected = ([2, 0], 2, 0) if paid else ([0, 0], 0, UNIT)
    require((book["edges"], book["paid_mask"], book["locked"]) == expected
            and book["refunded"] == (5 * UNIT if via and paid else 0) and book["fork_mask"] == 0, "Unexpected settlement")
    print(f"H={book['height']} paid_mask={book['paid_mask']} locked={book['locked']} refunded={book['refunded']}", flush=True)


def exchange(a, b, plan, args, target, small, duplicate):
    options = dict(id=plan, target=str(target), small=str(small).lower(),
                   offline=str(args.isolate_avds or args.assert_offline).lower())
    ready = threading.Event()
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        rx = pool.submit(b.phase, "receive", ready=ready, **options)
        until = time.monotonic() + 40
        while not ready.wait(0.25):
            if rx.done():
                rx.result()
            require(time.monotonic() < until, "Advertiser did not start")
        if args.interrupt and not duplicate:
            interrupted = a.phase("interrupt", **options)
            require("phase=interrupt success=true" in interrupted, "No interrupted durable intent")
        sender = a.phase("send", **options)
        receiver = rx.result(timeout=115)
    require("phase=send success=true" in sender and "phase=receive success=true" in receiver,
            "Incomplete GATT exchange")
    if small:
        count = (122 + 32 * target + 11) // 12
        require(f"{count}/{count}" in sender, f"Expected {count} ATT frames for the minimum payload budget")
    if duplicate:
        require("Дубликат CFM1" in receiver, "Receiver did not identify duplicate")
    if duplicate or args.interrupt:
        require("Повторяем сохранённые" in sender, "Sender did not recover its exact packet")
    check_state(plan, False, args.via)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sender", required=True, help="first dedicated adb serial")
    parser.add_argument("--via", help="optional third dedicated adb serial for a 9 to 4 CRX path")
    parser.add_argument("--receiver", required=True, help="second dedicated adb serial")
    parser.add_argument("--install", type=Path, help="install both APKs from this folder on empty devices")
    parser.add_argument("--plan", help="resume a ready, unpaid pair-lab plan after a failed radio run")
    parser.add_argument("--isolate-avds", action="store_true", help="disable Wi-Fi and data only on emulators")
    parser.add_argument("--assert-offline", action="store_true", help="require no active Android network in GATT")
    parser.add_argument("--interrupt", action="store_true", help="stop after the first ATT response and reconnect")
    parser.add_argument("--repeat", action="store_true", help="do a second, duplicate exchange at negotiated MTU")
    parser.add_argument("--auto", action="store_true", help="require WorkManager settlement before manual sync")
    args = parser.parse_args()
    serials = [args.sender] + ([args.via] if args.via else []) + [args.receiver]
    require(len(set(serials)) == len(serials), "All devices must be distinct")
    if args.plan:
        require(HEX32.fullmatch(args.plan) and not args.install, "Use --plan alone on existing lab installs")
    if args.auto:
        require(args.isolate_avds, "--auto requires --isolate-avds to control reconnection")
    if args.install:
        for name in ("debug", "androidTest"):
            require((args.install / f"Centrium-Frontier-{name}.apk").is_file(), f"Missing {name} APK")
    devices = [Device(s) for s in serials]
    a, b = devices[0], devices[-1]
    cluster = rpc("crx_getFinality")
    require(cluster["chain_id"] == 1 and cluster["finalized_height"] >= 2, "Local devnet not ready")
    for d in devices:
        d.verify(args.isolate_avds)
    try:
        for d in devices:
            if args.install:
                d.install(args.install)
            d.connect()
        plan = args.plan
        if not plan:
            a.create()
            extra = dict(middle=devices[1].create()) if args.via else {}
            dest = b.create()
            plan = read_value(a.phase("open", recipient=dest, **extra), "plan")
            for d in devices:
                d.phase("bind", id=plan)
        for d in devices:
            d.phase("cache", id=plan)
            d.disconnect()
            if args.isolate_avds:
                d.isolate()
        print(f"RPC reverse removed on all devices · plan={plan}", flush=True)
        check_state(plan, False, args.via)
        for target, (src, dst) in enumerate(zip(devices, devices[1:]), start=1):
            exchange(src, dst, plan, args, target, small=args.interrupt, duplicate=False)
            if args.repeat:
                exchange(src, dst, plan, args, target, small=False, duplicate=True)

        # Restore just the recipient first. Prove autonomous catch-up without a manual submission.
        b.connect()
        if args.auto:
            b.adb("shell", "am", "start", "-W", "-n", f"{PACKAGE}/.MainActivity")
            check_state(plan, False, args.via)
        start = time.monotonic()
        b.resume()
        if args.auto:
            while rpc("crx_getFrontier", plan)["paid_mask"] != (4 if args.via else 2):
                require(time.monotonic() - start < 120, "No automatic WorkManager settlement")
                time.sleep(0.5)
            print(f"WorkManager observed after {time.monotonic() - start:.2f} s")
        last = b.phase("sync", id=plan)
        check_state(plan, True, args.via)
        if args.auto:
            expected = (14 if args.via else 11) * UNIT - 2000
            require(f"balance={expected}" in last.split(), "Recipient fee or payout mismatch")
        for d in devices[:-1]:
            d.connect()
            d.resume()
            settled = d.phase("sync", id=plan)
            check_state(plan, True, args.via)
            if args.auto:
                expected = (6 * UNIT - 5000 if args.via else 9 * UNIT - 4000) if d == a else 10 * UNIT - 1000
                require(f"balance={expected}" in settled.split(), "Sponsor or intermediary balance mismatch")
        print("PASS · all journals reconciled with L1")
    finally:
        for d in devices:
            for cleanup in (d.resume, d.disconnect):
                try:
                    cleanup()
                except Exception as error:
                    print(f"Cleanup {d.serial} · {error}", file=sys.stderr)


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    main()
