# Centrium Frontier v1 shared transcript

The [relay fixture](relay/demo.json) records a disposable network with a 102-byte
[two-hop path](relay/sale.cfr) and [before](relay/ready.cfw) and [after](relay/paid.cfw)
snapshots. Its disclosed openings are public test data. Never use them in a live
plan. Android reads these four files from the test classpath. No generated local
artifacts or wallet keys are needed. Fresh runs of [the courier demo](../docs/RELAY.md)
have different validator keys and credit IDs.

[centrium_protocol_vectors.json](centrium_protocol_vectors.json) is a public
positive transcript, shared by Rust and Kotlin. Binary fields are lowercase
hex. Array positions are vertex indices. Integers outside binary fields are
JSON numbers in base units or masks. Bit zero is the sponsor.

- `policy`, `account`, `pk_hash`, `pop_prehash` and `registration` describe
  a public hybrid account and proof of possession. `open_unsigned`,
  `open_prehash` and `open_signed` bind the plan to chain and nonce.
- `plan`, `id`, `reserve` and `rows` fix the 9/7/4 CRX diamond and the
  four P-256 keys with their signed commitments. `liability` gives the
  least numeric maximizing region, recipient mask and total for each
  possible observed source mask. These values are computed locally.
- `public_hmac_0_1` is an isolated HMAC check using the public plan ID
  as both the test key and context. It is unrelated to the device secrets.
- `hops` fixes a signed 0→1→3 transcript. Each entry includes the service
  UUID, receiver challenge, invoice, path with disclosed openings, payment,
  ACK and all write frames for MTUs 23, 185, 247 and 517.

The transcript uses recorded signatures. The verifiers reconstruct the
signed inputs, validate the real signatures, re-encode the objects and compare
the exact bytes. A fresh randomized signature is not expected to equal an old
signature. No private key or recoverable signing seed is needed to replay it.
Never fund accounts in this corpus. The original hot-transaction corpus stays
in [testvectors](../testvectors/README.md).

From the repository root run

```sh
cargo test --locked -p centrium-node --test protocol_vectors
(cd android && ./gradlew testDebugUnitTest --tests '*ProtocolVectorsTest')
```

`scripts/frontier_corpus.py` converts the same data to libFuzzer seeds.
[The protocol specification](../docs/WHITEPAPER.md) defines byte order,
validation and domain separation.
