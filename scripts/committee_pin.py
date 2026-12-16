"""Compute the public CFW1 trust anchor offline from an independently obtained genesis file."""
from hashlib import sha256
import json
from pathlib import Path
import sys


def committee_pin(genesis):
    validators = genesis["validators"]
    if not 4 <= len(validators) <= 128:
        raise ValueError("unsupported committee size")
    members = sorted((bytes.fromhex(v["consensus_pubkey_hex"]), bytes.fromhex(v["hybrid_pubkey_hex"]))
                     for v in validators)
    if not all(len(p2p) == 32 and len(hybrid) == 1984 for p2p, hybrid in members):
        raise ValueError("invalid key length")
    for parts in [set(p for p, _ in members), set(k[:32] for _, k in members),
                  set(k[32:] for _, k in members)]:
        if len(parts) != len(members):
            raise ValueError("duplicate committee key")
    network = genesis["genesis"]["params"]["chain_id"]
    data = network.to_bytes(8, "big") + bytes([len(members)]) + b"".join(k for _, k in members)
    return sha256(b"CRX-COMMITTEE-1" + data).hexdigest()


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("Usage: python scripts/committee_pin.py <trusted-genesis.json>")
    print(committee_pin(json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))))
