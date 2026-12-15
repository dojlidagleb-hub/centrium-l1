"""Seed libFuzzer using the public interoperability transcript. No secret inputs."""
from pathlib import Path
import json
import struct
import sys

source = Path(__file__).resolve().parents[1] / "test-vectors" / "centrium_protocol_vectors.json"
v = json.loads(source.read_text(encoding="utf-8"))
out = Path(sys.argv[1]) if len(sys.argv) > 1 else source.parents[1] / "fuzz/corpus/frontier_wire"
out.mkdir(parents=True, exist_ok=True)
plan = bytes.fromhex(v["plan"])
(out / "open").write_bytes(plan)
stored = b"CFS1" + struct.pack(">QBH", v["reserve"], 0, len(plan)) + plan
for i, row in enumerate(v["rows"]):
    data = bytes.fromhex(row)
    (out / f"binding-{i}").write_bytes(data)
    stored += struct.pack(">HH", 0, len(data)) + data
(out / "book").write_bytes(stored)
for i, hop in enumerate(v["hops"]):
    for name in ("path", "invoice", "payment", "ack"):
        (out / f"hop-{i}-{name}").write_bytes(bytes.fromhex(hop[name]))
    for case in hop["fragmentation"]:
        (out / f"hop-{i}-mtu-{case['mtu']}").write_bytes(bytes.fromhex("".join(case["frames"])))
