"""Reproduce one offline checkout from two distinct block proofs with eight competing processes."""
import concurrent.futures
import json
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
DIRECTORY = ROOT / "test-vectors/cfw1"


def main(node):
    vectors = json.loads((DIRECTORY / "vectors.json").read_text(encoding="utf-8"))
    sample = vectors["block101"]
    order = sample["expected"]
    credit = order["credits"][0]
    with tempfile.TemporaryDirectory(prefix="crx-checkout-") as tmp:
        database = Path(tmp) / "counter.sqlite"

        def invoke(*args, codes=(0,)):
            proc = subprocess.run([sys.executable, str(ROOT / "scripts/merchant.py"), "--db", str(database),
                                   *map(str, args)], capture_output=True, text=True, timeout=45)
            if proc.returncode not in codes:
                raise RuntimeError(f"unexpected exit {proc.returncode}: {proc.stdout} {proc.stderr}")
            return json.loads(proc.stdout if proc.returncode != 1 else proc.stderr)

        def accept(name, codes=(0, 3)):
            return invoke("accept", "--order", "sale-7", "--node", node, "--proof", DIRECTORY / (name + ".cfw"),
                          codes=codes)["status"]

        def expect(ref, codes=(0,)):
            return invoke("expect", "--order", ref, "--plan", order["plan"], "--amount",
                          credit["amount"], "--min-height", "100", codes=codes)

        invoke("status", "--order", "sale-7", codes=(1,))
        if database.exists():
            raise RuntimeError("missing ledger recreated")
        init = ("init", "--pin", sample["pin"], "--recipient", credit["account"])
        invoke(*init)
        invoke(*init, codes=(1,))
        expect("sale-7")
        expect("sale-8", codes=(1,))
        accept("receipt", codes=(1,))  # Valid receipt, different committee and order.
        if invoke("status", "--order", "sale-7")["status"] != "pending":
            raise RuntimeError("wrong receipt consumed order")
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(accept, ["block101", "block103"] * 4))
        if results.count("accepted") != 1 or results.count("duplicate") != 7:
            raise RuntimeError(results)
        accept("block103", codes=(3,))
        saved = invoke("status", "--order", "sale-7")
        if saved["credit_id"] != credit["credit_id"] or saved["height"] not in (101, 103):
            raise RuntimeError(saved)
        print(json.dumps(dict(attempts=8, accepted=1, duplicate=7, after_restart="duplicate",
                              persisted=saved), indent=2))


if __name__ == "__main__":
    if len(sys.argv) > 2:
        sys.exit("Usage: python3 scripts/merchant_demo.py [path-to-centrium-node]")
    main(Path(sys.argv[1]) if len(sys.argv) == 2 else ROOT / "target/debug/centrium-node")
