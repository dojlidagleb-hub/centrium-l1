# Three candidate designs and attempts to refute them

This review preceded implementation. We examine a merchant who submits evidence in time, keeps its own persistent state and never forwards its claim. Its counterparty and every previous phone may collude. L1 maintains safety. The [copying argument](STATE_OF_THE_ART.md#2-four-limits-and-one-tractable-question) rules out covering arbitrarily many merchants out of a single finite denomination.

## A. Secret extraction and pooled insurance

The issuer commits to a tracing key and collateral B. A spend of a hidden serial includes a proof of knowledge and a response to an independent merchant challenge. Conflicts reveal a tracing key. A permutation derived from a future BFT block determines how merchants share the pool. The intent was to remove the race for first inclusion and price dishonesty through expected loss.

**Counterexample.** For k honest sales at value v the aggregate shortfall is at least max(0, kv − B). A symmetric lottery pays at most B/k in expectation per sale. Even perfect extraction leaves that bound unchanged. A coalition adds its own sales and recovers part of the collateral. If the goods are worth more than B plus the cost of replacing an identity, honesty is not a dominant strategy. KYC would add external enforcement.

- Restoring one snapshot supports arbitrarily many valid branches. A second challenge after ACK loss could expose an honest customer's secret. A durable sale identifier and identical reissue are essential.
- Loose context binding and recipient substitution risk false blame. Extraction must leave unrelated assets safe. Selecting winners depends on data availability and censorship before the snapshot.
- The first merchant has no guaranteed floor. Forwarding all histories costs more BLE capacity with depth. Compact proofs cannot fund a shortfall.

**Decision.** Reject this design.

## B. Intersecting quorums and a portable journal

Each epoch fixes a bonded committee of n = 3f + 1. Each decision requires q = 2f + 1 witnesses. Witnesses sign a new leaf in a serial issuance journal or a transfer to a new committee. Two quorums intersect in at least 2q − n = f + 1 members, including an honest witness who can stop a replay. To save bandwidth the phones could carry just an authenticated journal root over BLE and refresh at meetings.

**Counterexample.** Two disconnected pairs do not even have the three signers needed at f = 1. Independently selected local committees can form disjoint honest quorums. A certified root authenticates a version. Two roots alone do not establish which one is current. Safe committee handoff itself needs overlap or an available L1.

- Rollback turns a witness into a Byzantine signer. A new radio pseudonym adds no independent honesty. Bonding and registration constrain Sybils without guaranteeing presence.
- Radio loss, sleep or collusion can silence a committee. Silence cannot establish fault. Timeout penalties can punish disconnected honest witnesses.
- Three original Centrium signatures already consume 10,119 bytes before journal data for n = 4. Energy and BLE constraints compound availability limits.

**Decision.** Reject this design under the two-phone meeting requirement.

## C. Settlement on the boundary of a reachable set

A sponsor commits to permitted transfers and recipient weights. A forwarder relinquishes its own payout. Routes can branch and merge. The network takes the union of proved edges. Before any handoff it prices all possible forks as the maximum weight of the outward boundary of a set reachable internally from the root.

### First review

| Flawed rule | Minimal example | Correction |
|---|---|---|
| Reserve the largest denomination | Root pays A and B 5 each | Cover 10 even if an honest path is one hop |
| Comparable vertices in a DAG cannot both be paid | r → A, r → B, A → B. Both direct recipients can be terminals | Reachability in the full graph need not imply traversal through A |
| Every pair is compatible, so the whole set is compatible | r → A, r → B, A → C, B → C. Any pair of A, B, C can be paid 5, never all three | Reaching C makes A or B internal. The exact reserve is 10 instead of 15 |
| Pay everyone on first presentation | r → A in block h, A → B in h + 1 | Only reached sinks of the original graph are immediately irrevocable. Others wait for closure |
| Keep one path per final account | When A → C and B → C merge, arrival order would change who forfeits | Union every valid path. A path to a paid sink can still add an edge |
| Allow a payout per sale at one vertex | Two cashiers release goods against the same slot | The acceptance unit is (plan, vertex). Use one durable store and one till per slot. A repeat is the same sale |
| Let the sponsor choose all secrets and keys | The sponsor would know a victim's outgoing opening | Each account registers its own row with a hybrid signature. The wallet checks its own data |
| Call local acknowledgement final | The plan has closed while the phone still sees a stale height | Display conditional status, deadline and last verified height. Only H matters on-chain |

## Second review of C

**A hidden branch after a partial refund.** Refunding everything beyond current leaves after r → A leaves no provision for a later r → B. Instead retain the maximum across *all* reachable extensions of the known senders. Seeing r → A alone makes {r} mandatory and cannot justify this refund. With r → A(9), A → B(4), proving the second edge excludes A. Pay 4 and return 5 immediately. With r → A(9), r → B(7), A → C(4), B → C(4), observing r → A → C reduces the maximum from 16 to 11. Pay C 4, return 5 and keep 7 for B. Proving r → B → C releases another 7 without paying C twice.

**Splicing.** Openings bind to edges independently of the prefix. Combining known edges through a shared vertex is already inside the optimization. It discloses no new outgoing authorization. Moving an opening to a different plan, chain, position or row breaks the commitment check. Plans and paths are public. There is no unlinkability claim.

**Colluding participants.** If a sponsor assigns A 5 and authorizes A → B(5) and A → C(5), a compromised A can cost the sponsor 10. The sponsor sees the exact bound before signing and chooses recipients. Version 1 offers no reporting bounty and debits no third-party funds. To prevent an intermediary amplifying the loss, require each non-root vertex's child weights to sum to at most its weight. This is sufficient and optional. Only submitted branches can demonstrate misbehavior. Two hidden openings are unobservable.

**Liveness.** An absent registrant delays activation. The reserve returns on expiry. Censorship through H or prolonged disconnection risks the full purchase. Use finite block deadlines and bounded graph size and closure load. An external presenter can pay for submission but cannot redirect the payout. Full closure buckets reject new plans before handoffs.

**Rollback and power loss.** Loss or rollback of the sender's state cannot increase the maximum aggregate payout. Rolling back the cashier can break one-time fulfillment. Persist the outgoing packet before any radio write and the incoming one before signing an ACK. A disconnect leaves delivery uncertain. Retry the same bytes. A timer or deletion on failure cannot establish nondelivery. Radio interference can exhaust scan time. Bounded buffers, verification and manual retries cannot eliminate physical denial of service.

**Decision.** C survives only within the [stated model](WHITEPAPER.md). It gives no guarantee of unique offline copies, anonymity, safety after compromising the recipient, universal single-denomination funding or timely inclusion. The implementation must check reserve exactness against independent enumeration, order independence, persistence and codec bounds.
