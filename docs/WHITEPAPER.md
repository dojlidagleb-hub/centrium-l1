# Centrium Frontier v1

## Exact collateral for offline transfers with branching and merging

Testnet research specification · 16 December 2026

**Abstract.** Two disconnected spenders can hold indistinguishable copies of a balance. We bound permitted routes with a public graph and allow every payer to fork. What is the least sum that covers any simultaneously possible set of terminal claims? Under a rule where forwarding relinquishes a claim, the answer is the maximum weight of the outward boundary of a root-connected set. Each additional proof permits a conditional maximum, immediate payment to irrevocable sinks and a refund of the difference. Twelve participants require at most 2,048 candidate masks. Each extra hop adds 32 bytes to a carried path. The tradeoff is a one-time publication of participants' commitments before going offline.

### Novelty claim

The testable proposal is a correspondence between simultaneous payouts with fully copyable payers, the outward boundary of a rooted subgraph and a conditional reserve that decreases monotonically as edge sources become known. Its lower bound is attainable even when branches merge. This gives executable early-payment and refund rules independent of message arrival order. Potential applications include a known group of merchants at a fair. The setup restricts counterparties and reveals the plan.

| Approach | What substitutes for a ledger connection at purchase | Payout boundary under copying |
|---|---|---|
| Chaum–Fiat–Naor, Brands, CHL, Bauer–Fuchsbauer–Qian | Local checks and later detection | Identification alone cannot fund claims |
| PayOff, secure-element protocols, IVM, e-CNY, Crunchfish | Hardware boundary, product limits, reconciliation | Depends on implementation assumptions and external recourse |
| Polaris, Tourbillon | Risk methodology or blind-signature experiment | No general compensation theorem for cloning |
| PayWord, Cashu, divisible and threshold e-cash | One-way chain or verifiable coin | Spent-state or merchant conditions needed |
| Lightning, Ark, Mercury, BitVM, Teechain | Channel, operator, dispute or TEE | Different connectivity, timing and trusted memory requirements |
| Brick, Snappy, Nirvana, RRTE | Committee, observers and/or collateral | Infrastructure availability forms part of the protocol |
| Overdraft, OGP | Reputation or capped collateral | Risk or proportional payout allowed |
| Nova, HyperNova, ProtoStar, Sangria | Computational proof compression | No independent spend uniqueness guarantee |
| **Frontier** | Prefunded recipient domain and edge openings | Full face value per timely terminal with exact maximum $C$ |

See the [detailed comparison](STATE_OF_THE_ART.md) for links, distinctions within groups and search methodology. One-time openings, graph algorithms, set union and escrow are known. The correspondence is a research claim with no assertion of bibliographic priority. The nearest combinatorial object is a maximum-weight leaf set of a rooted out-tree without a spanning requirement. For fixed internal vertices, attach all outward neighbors as leaves. Internal vertices without selected children can become additional leaves. The converse bound follows from the internal vertices of any such tree. Requiring a spanning tree would fail with unequal weights. A chain weighted 9 and 4 yields 9 if it stops early.

## 1. Model and contract

Assume a finalized chain with unambiguous block and transaction order, agreed height and deterministic execution. Allow delays, censorship, arbitrary BLE failures, recording and replay. The adversary controls all secrets and snapshots of any number of dishonest clients, can collude and create arbitrarily many identities. An honest terminal controls its account, never discloses outgoing authorizations, checks an authentic finalized snapshot and serves one slot atomically. Losing or restoring that recipient's register can permit two physical deliveries for one slot. The L1 cap stays fixed.

In Android 0.3 and later, a wallet with a pre-pinned committee accepts a plan snapshot only after [CFW1 verification](RECEIPTS.md) binds the CFS1 leaf to the header and Finalize votes. Unpinned wallets rely on a trusted node over HTTPS or local ADB reverse. Proofs cannot establish tip freshness, a balance or plan absence. A compromised RPC can conceal closure or block delivery. Validators check writes in every mode.

A plan $P=(chain,nonce,H,C_0,G,w)$ fixes ordered distinct accounts $0,\ldots,n-1$ with root 0, $2\le n\le12$, edges only from smaller to larger indices and every vertex reachable from 0. For $i>0$ the denomination satisfies $0<w_i\le1000$ CRX and $w_0=0$. Non-root edges require $w_j\le w_i$. A transfer for less relinquishes the **whole** earlier position. The difference returns to the reserve owner as liability falls. Intermediaries receive no change. The owner signs the whole graph and exact maximum $0.001\le C_0\le1000$ CRX knowing that collusion can exercise every branch. This separate spending delegation creates no contacts and has no Pending cancellation. Higher delegation requires new plans and confirmations. There is no aggregate bound for a fully compromised account over unlimited time.

Each participant's active hybrid key authorizes one row. All rows must be committed before activation. A vertex has one slot to receive a claim or forward it. Clones may give multiple authorizations but L1 pays at most one face value per vertex. A claim must enter a block that finalizes at height **strictly less than H**. A mempool entry or GATT response cannot guarantee that.

## 2. Mathematical core

Write $N^+(S)=\{j:\exists i\in S,\ (i,j)\in E\}$, $\partial S=N^+(S)\setminus S$ and $w(S)=\sum_{j\in S}w_j$. Call S feasible if it contains the root and every vertex in S is reachable from the root inside $G[S]$. In topological order it suffices to check $S\setminus\{0\}\subseteq N^+(S)$. Following predecessors strictly decreases indices and can terminate only at the root.

A presentation state $F\subseteq E$ is a union of verified paths from 0. Define

$$
I(F)=\{0\}\cup \operatorname{tails}(F),\quad
T(F)=\operatorname{heads}(F)\setminus I(F),\quad
D(F)=T(F)\cap\{v:\deg^+_G v=0\}.
$$

The full liability and the balance locked before H are

$$
C(I)=\max_{S\text{ feasible},\,I\subseteq S}w(\partial S),\quad
C_0=C(\{0\}),\quad L(F)=C(I(F))-w(D(F)).
$$

**Lemma 1.** $I(F)$ is feasible and $T(F)\subseteq\partial I(F)$. Each source has an observed prefix. All preceding vertices along it are sources too. The last edge reaching a terminal crosses the required boundary. Therefore $w(T(F))\le C(I(F))$.

**Theorem 1. Exact initial collateral.** Under the stated payout rule with honestly prepared rows, no external recourse and arbitrarily many copyable senders, $C_0$ is necessary and sufficient in the worst case.

*Proof.* Sufficiency follows from the lemma. Choose a maximizing feasible S. Take a rooted tree of paths inside S and add one incoming edge from S for every member of $\partial S$. An adversary controlling members of S distributes the appropriate prefixes and presents paths to every external neighbor. Those neighbors can all be honest and decline to send further. Unused internal vertices do not weaken the bound. Less than $w(\partial S)$ fails at least one promise. An empty boundary is trivial. □

**Theorem 2. Exact conditional collateral.** After F, maximum eventual aggregate payment equals $C(I(F))$ if all needed intermediaries can be compromised and can open their commitments.

*Proof.* Every continuation $F'\supseteq F$ can only enlarge the source set. Lemma 1 gives the upper bound. For the lower bound, add the paths from the preceding proof for a maximizer $S\supseteq I(F)$. No original edge leaves a member of $\partial S$. Every boundary vertex remains a terminal. Prior recipients inside S can relinquish their claims. Destruction of a key or an intentionally unopenable commitment can reduce the reachable maximum. Without evidence to that effect, consensus keeps the safe upper bound. □

**Corollary.** On transition $F\to F'$, pay $D(F')\setminus D(F)$ and return $C(I(F))-C(I(F'))$ to the root. A sink has no outgoing edge, so $D(F)\subseteq D(F')$. Both disbursements are nonnegative and sum to $L(F)-L(F')$. On closure pay $T(F)\setminus D(F)$ and return $C(I(F))-w(T(F))$. Every unit of original collateral has exactly one destination. At each step

$$
C_0=\text{paid}+\text{refunded}+\text{locked}.
$$

For a fixed set of paths included before H, union is associative, commutative and idempotent. Final **gross** payouts and refunds are independent of order. Intermediate releases, redundant accepted transactions, fees, nonces and the overall ledger root may vary.

**Maximality of immediate payouts.** Under the unchanged settlement rule, D is exactly the set that can be paid irrevocably now across all continuations. Every such vertex belongs to T because a continuation with no new edge is allowed. If v has an outgoing edge v → u, adding it to the witnessed prefix is feasible and removes v from T. Monotonicity of D gives sufficiency. Theorem 2 yields the largest unconditional refund too. Keeping less than $C(I)-w(D)$ leaves some continuation underfunded.

**Time.** Attaining the lower bounds assumes capacity to deliver presentations. For an optimal S, at most n − 1 paths suffice, one per member of $\partial S$. Multiple endings require distinct copies of a prefix. If there is insufficient block space left before H, the reachable liability can be lower. The contract avoids predicting network load and retains the bound until closure.

The [Lean model](../formal/README.md) checks equivalence of the two budget predicates, exact residual collateral, the irrevocability criterion, valid merge and two conservation identities. Its relational results allow infinite relations with the required optimum assumptions. The executable contract uses a finite DAG.

**Example.** Edges 0 → 1, 0 → 2, 1 → 3, 2 → 3. Weights (0, 9, 7, 4).

| New path | Sources plus root | C | Paid so far | Locked | Returned so far |
|---|---|---:|---:|---:|---:|
| None | 0 | 16 | 0 | 16 | 0 |
| 0 → 1 | 0 | 16 | 0 | 16 | 0 |
| 0 → 1 → 3 | 0, 1 | 11 | 4 | 7 | 5 |
| 0 → 2 → 3 | 0, 1, 2 | 4 | 4 | 0 | 12 |

If the final path is absent but 0 → 2 is included, vertex 2 receives 7 at H. Ignoring a further path because 3 already received 4 changes the outcome. An equal-weight chain needs v at any depth, a k-leaf star needs kv and a diamond with three equal denominations needs 2v. Neither a universal savings factor nor a naive sum is exact.

### 2.1 Explaining the reserve to a sponsor

`Plan::liability` returns the numerically smallest maximizing mask S, its boundary mask and the sum. This constructs a witness to the lower bound. A verifier recomputes the maximum independently for the upper bound. The witness takes no BLE space. Enumeration can restrict S to vertices with outgoing edges. Removing an optional sink from S preserves reachability of the others and moves positive weight to the boundary. Kotlin independently enumerates all masks.

**Single-path growth criterion.** Write $B(S)=w(\partial S)$. Adding $v\in\partial S$ removes its denomination and adds only previously uncovered children.

$$
B(S\cup\{v\})-B(S)=w(N^+(v)\setminus(S\cup N^+(S)))-w_v.
$$

Any greatest positive gain over feasible S and v is attained already on a prefix of **one** path to v. Inside S choose a path to a predecessor of v and retain only its vertices P. Then $P\subseteq S$, $v\in\partial P$ and previously covered children can only decrease. The opposite inequality follows from feasibility of P. If no gain is positive, then $C(I)=B(I)$ for every reachable source set I. Every feasible extension can be built by adding boundary vertices in topological order. With a positive gain, the prefix P can itself be the source set of a path to v and $C(P)>B(P)$.

For example, with 0 → {1,2}, 1 → {2,3} and weights 9, 7, 4 the children of vertex 1 sum to 11. Extending through 1 adds only 4 while removing 9. Remove 0 → 2 and the same children require 2 more than the first denomination. This accounts for overlapping authorizations. A positive local gain need not make the initial reserve exceed its first boundary.

### 2.2 Why the participant limit matters

For general graphs without v1 bounds, deciding whether a boundary weighs at least k is NP-complete even with unit positive weights and depth two. Adapt the known set-cover reduction for leaf problems in [Bang-Jensen and Gutin, Digraphs, exercise 9.21](https://www.math.ucdavis.edu/~saito/data/digraphs/bang-jensen-gutin_digraph-book.pdf#page=392).

Connect the root to m sets and each set to its elements. Their union covers all u elements. A maximizer needs only the root and selected sets X inside. The boundary weight is $m-|X|+|\bigcup X|$. Let A be a mandatory subfamily of X and $\tau_A$ the smallest size of a full cover containing A. Then $C(\{0\}\cup A)=m+u-\tau_A$ in unit weights. From X one can obtain a full cover by adding at most one set per uncovered element. Therefore the minimum of the size of X plus its number of missing elements equals $\tau_A$. Empty A solves ordinary set cover. Checking a mask is polynomial. This hardness concerns the scalable mathematical problem. A node enumerates at most 2,048 masks. [Tests](../crates/centrium-frontier/tests/adversarial_graph.rs) check all 343 covering 3 × 3 matrices and eight choices of A each, the growth criterion and witness reachability.

## 3. Openings, authenticity and scope

We use SHA-256, HMAC-SHA-256, ECDSA P-256 with SHA-256, Ed25519 and ML-DSA-65 in their standard modes. Contexts below are exact ASCII bytes without terminators. Denote concatenation by $\Vert$. The ID $p=\operatorname{SHA256}(\texttt{CFP1}\Vert body)$ hashes the entire plan. For edge $i\to j$,

$$
x_{ij}=\operatorname{HMAC}_{K_i}(\texttt{CFX1}\Vert p\Vert i\Vert j),\quad
a_{ij}=\operatorname{SHA256}(\texttt{CFC1}\Vert p\Vert i\Vert j\Vert x_{ij}).
$$

$K_i$ is an independent 256-bit device key. Independent uniform openings x are also permitted for generation outside Android. The public row contains one P-256 live exchange key and all $a_{ij}$ in increasing j order. L1 signatures protect rows and plan. Presentations require x for each edge. Disclosing x permits resubmission of that particular edge, so the Inspector never exports it. These are preauthorized messages from a finite dictionary. The construction gives no 32-byte general-purpose signature.

**Theorem 3. Unauthorized edge.** Suppose an honest row holder never releases $x_{ij}$ and snapshots are authentic. The probability of including this edge is bounded by the sum of advantages for forging L1 authorization, colliding a plan ID, distinguishing HMAC from a PRF and inverting SHA-256 at a random hidden input under a fixed prefix.

*Argument.* Exclude substitution of signed data and collisions in p. Replace HMAC with a random function. Outputs for different pairs and plans are independent. A fresh successful opening yields a preimage of the target commitment. Reducing one of m targets to one challenge costs at most a factor m. For one 256-bit opening in an ideal random-function model, the generic classical search scale is $2^{256}$ and the Grover search scale is $2^{128}$. These figures do not rate the entire system. Authentic live session receipts additionally rely on EUF-CMA for P-256, a fresh challenge and no reused cashier state. P-256 and the supported X.509 trust path are classical.

**Theorem 4. Full terminal coverage.** If at least one path to v is included before H, v authorizes no outgoing edge and retains control of its row, then except for the event in Theorem 3 it remains in $T(F)$ until closure. Thus it receives $w_v$ exactly once even with all predecessors compromised. Submission fees are separate. Under complete compromise of every device, Theorem 1 as an upper bound, conservation and one credit per index still hold. There is then no honest merchant to protect.

**Accountability and incentives.** Two distinct opened edges from one row are verifiable evidence of branching. The fork mask identifies sources with at least two different children. The evidence ties outgoing authorizations to a registered account without identifying the physical actor or time of issue. There is no conflict bounty. Copying can raise the sponsor's loss to the signed maximum. A relayer cannot redirect a credit. If every intermediary satisfies $\sum_{j\in N^+(i)}w_j\le w_i$, replacing a leaf with children cannot increase the branch cost, and merging can only decrease it. Broader authorization deserves the owner's explicit consent. No honest-strategy equilibrium is claimed.

**Privacy.** The network learns the graph, amounts, keys and submitted paths. BLE observers can correlate p and encounter times. Unrevealed x remain hidden under Theorem 3's assumptions. These facts imply no anonymity, traffic-analysis resistance or unlinkability.

## 4. Canonical binary representation

Frontier integers are unsigned big-endian with no padding. Indexing begins at zero and bit i means $2^i$. Tags are four ASCII bytes. `bN` means exactly N bytes and `uN` means N bits. Reject unknown bits and unused bytes. Let $d_i$ denote out-degree and h the hop count. P-256 signatures use IEEE P1363, unsigned 32-byte big-endian r and s with canonical $s\le\lfloor q/2\rfloor$ for group order q. Keys use uncompressed 04‖X‖Y.

| Item | Exact fields from left to right | Bytes |
|---|---|---:|
| Plan P | CFP1, chain:u64, nonce:u64, H:u64, C₀:u64, n:u8, n × (account:b32, weight:u64, outgoing:u16) | 37+42n |
| Row | CFB1, p:b32, i:u8, device:b65, dᵢ × a:b32, sig_i:b64 | 166+32dᵢ |
| Path | CFR1, p:b32, mask:u16, h × x:b32 in edge order | 38+32h |
| Invoice | CFI1, p:b32, j:u8, challenge:b16, sig_j:b64 | 117 |
| Payment | CFM1, challenge:b16, path, sig_i:b64 | 122+32h |
| Acknowledgement | CFA1, SHA256(complete payment):b32, sig_j:b64 | 100 |
| Payment fragment | offset:u16, total:u16, CRC32:u32, data | 8+len(data) |

A path includes bit 0 and at least one more bit. Scan set bits in increasing order for the unique route, with $h=\operatorname{popcount}(mask)-1$. Reject a missing edge, unknown row, substituted p or extra bytes. Check every edge commitment. For CFB1, invoice, payment and ACK, each signature covers all preceding bytes of its own message.

In a payment i is the penultimate and j the last route index. Check the invoice against the intended recipient, plan and key. Persist its random 128-bit challenge before advertising. A payment signature authenticates the last sender in that meeting. L1 requires the preauthorized openings. A third party with a full copy of the path can pay to deliver it but cannot redirect the credit. This separation between transport receipt and public presentation is explicit in the threat model.

**Transaction.** Use the existing big-endian `chain_id:u64, sender:b32, nonce:u64, fee:u64`, then operation tag `0x20`, `len:u16` and exactly len bytes of CFP1, CFB1 or CFR1, with len ≤ 541. Append `0x01` and 3,373 signature bytes. Total length is $3433+len$. The outer [Wire v3.1.1](../testvectors/README.md) keeps little-endian fields in its prehash, domain=1 and alg=1. Ed25519 signs the 64-byte M′. ML-DSA-65 with empty context signs SHA-512 of ASCII `CENTRIUM-CHAIN-PQ`, M′ and the first signature. Both algorithms are mandatory. The plan ID derives from CFP1 including the root nonce, independent of signature randomness.

### 4.1 Mobile account and proof of possession

The guardian-free `policy` consists of `01`, 32 bytes of Ed25519 public key, varint `a0 0f` for length 1952, 1,952 bytes of ML-DSA-65 public key, 48 bytes of SLH-DSA-SHA2-192s public key and `00 00`, totaling 2,037 bytes. The address is SHA-256 of `CRX-ACC` followed by policy. The hot-key fingerprint is the first 32 bytes of SHA-512 over `01` and both hot public keys without the varint. Two-digit literals in code font in this paragraph are hex.

For message m, M′ is SHA-512 of the concatenation of `CENTRIUM-V3.1.1`, a zero byte, `01`, chain as LE64, `01`, fingerprint, m length as LE32 and m. At registration m is `CRX-POP` followed by policy. For a normal operation m is the unsigned transaction body. Mobile registration exports hex of `01`, policy and the signature pair without another tag, 5,411 binary bytes. The faucet checks possession and pays for a separate account creation transaction. The [vectors](../test-vectors/README.md) include intermediates. See the [attestation profile](ATTESTATION.md) for P-256 certificate checks and CFD1.

### 4.2 Storage and reads

CFS1 encodes `CFS1 || L:u64 || closed:u8 || size:u16 || P:size` followed by n entries `edges_i:u16 || len_i:u16 || row_i:len_i` in index order. The closed flag is 0 or 1. Zero length means unbound. A nonzero length requires CFB1, position, point and signature checks. In addition to graph and length constraints, check source reachability and recompute L. For 12 vertices and 66 edges the maximum is $15+541+4\cdot12+166\cdot12+32\cdot66=4708$ bytes. A closed record retains the edge masks with L=0 and empty rows, at most 604 bytes. Openings x live in the presentation transactions.

| Meta key with ASCII prefix and binary suffix | Value |
|---|---|
| `cf1/live/` and p | Active CFS1 record |
| `cf1/owner/` and sponsor account | p |
| `cf1/due/` and H as BE64 | Up to 16 IDs of 32 bytes each in opening order |
| `cf1/closed/` and p | Closed CFS1 record |

At H the handler walks the saved order, checks owner and deadline, replaces each live record by a closed record, deletes the owner's index and finally deletes the list. Closed plan history grows. There is no v1 collection policy for final receipts.

`crx_getFrontier` takes one positional argument p in hex. Unknown plans return null. A response includes `id`, `height`, `plan_hex`, `rows` with hex CFB1 or null, `edges`, `ready`, `closed`, `locked`, `refunded`, `terminal_mask`, `paid_mask` and `fork_mask`. Read height and record under one lock. The client recomputes masks, available row signatures and the remaining balance. It rejects rollback and changes to a closed record. Fetch tip via `crx_getFinality` without params. Submit via `crx_sendTx` with one hex argument. A returned hash and lane indicate pool admission only.

## 5. L1 execution

- **Open.** At block b check authentication, network, nonce and root account, existence of all accounts, graph rules, recomputed C₀, available funds, $8\le H-b\le604800$, no other active plan for this root and room among the 16 closures at H. The creator must be unfrozen. Collect the fee, move C₀ from balance to locked and enter registration.
- **Bind.** Accept only the first row from account i for i before H. Check that the public point is unique in the plan, the device signed the row, and commitment count and format match. Frozen accounts cannot issue new authorizations. The last row activates the plan. No row replacement or plan cancellation is allowed.
- **Present.** Before H a fee-paying account with a valid hot signature can bring a path for a ready plan. Complete verification before debit. At least one edge must be new. An entirely repeated proof fails without changing fee or nonce. Edge union, sink payouts and release of the difference are one transition. Freezing the owner after authorization cannot cancel the obligation. Frozen accounts can receive funds. Frozen submitters can use an independent relayer.
- **Close.** At the start of H, before user transactions, pay remaining terminals and unlock the rest. Inactive plans have no presentations and return the whole reserve. Store the final record. A new plan has a new p.
- **Pricing.** A base unit is $10^{-9}$ CRX. Write f for min_base_fee, default 1,000. Open costs at least $(n+1)f$. Bind and Present cost at least f each. Each transaction burns f and credits the remainder to the block author. Automatic closure charges no extra fee. All three operations use Lane 1. A hot-signed Frontier operation costs 110000 + 20 × len gas in [limits.rs](../crates/centrium-consensus/src/limits.rs). Lane 0 retains its reservation. State enters committed redb storage and participates in speculative overlays. Total locked equals outstanding Pending plus the sum of L. Balances, locks, deposits and burned units sum to $10^{18}$.

**Consensus.** Quorums and block verification stay in Commonware Simplex with hybrid signatures. For $n_v=3f_v+1$ validators, two quorums of $2f_v+1$ intersect in at least $f_v+1$ members. That arithmetic alone cannot establish voting safety across rounds. The results assume safety and eventual liveness of the underlying BFT. Given a prefix, the new transition is deterministic because it uses block order, integers, current height and canonical bytes. Block verification never queries a phone, Google or a local clock. All validators must activate the same rules.

## 6. GATT and recovery

A service for recipient j advertises a 128-bit UUID. Take the first 16 bytes of SHA-256(`CFU1` || p || j:u8) in network order. Set the high nibble of byte 6 to 8 and the two top bits of byte 8 to 10₂, using zero-based indexing (UUIDv8). This public discovery filter lets an observer correlate advertisements with the public graph. Check the signed challenge for authorization.

| Value | UUID | Property |
|---|---|---|
| CFI1 | `27bdf101-30d3-4f4a-aa84-36ac2cb23b21` | Read |
| CFM1 fragments | `27bdf102-30d3-4f4a-aa84-36ac2cb23b21` | Write with response |
| CFA1 | `27bdf103-30d3-4f4a-aa84-36ac2cb23b21` | Read after commit |

The recipient advertises as peripheral and GATT server. The payer scans as GATT client. The server provides readable invoice and ACK attributes and accepts payments by write with response. Reads support ATT Read Blob and offsets. The application fragments writes. Compute CRC-32/ISO-HDLC over the entire payment and encode the number big-endian. Assemble sequentially from offset zero with constant total and CRC, for messages of 154–474 bytes. A disconnect drops the partial buffer. Signatures, challenge and openings provide authenticity. CRC serves diagnostics.

1. The recipient persists the invoice and advertises. The sender selects an eligible destination, checks the invoice, signs CFM1 and persists the immutable packet **before** sending any fragment. Forwarding appends one opening. After persistence the holder cannot select a different destination for that position.
2. After full verification the recipient commits path and receipt as one durable record. Only then can a peer read the ACK. An identical replay returns the previous receipt. Another payment in an occupied slot fails. The client checks the signature and CFM1 hash.
3. With an uncertain outcome, retry the same packet against the same invoice from offset zero. Session recovery never depends on partial fragments surviving process death. A missing ACK cannot authorize an automatic replacement payment.
4. On reconnection, submit the path in a signed transaction and reconcile with finalized state. A restarted client may see its edges already included. RPC submission success alone never marks a transaction finally paid.

**Theorem 5. Recovery.** With durable atomic writes, no rollback at honest clients, one writer per slot and successful retransmission, at most one acceptance occurs per slot. Before the incoming commit there is no positive ACK. After commit, disk holds sufficient replay state. On the sender, every transmitted prefix follows commit of the full message. Induction over crashes preserves both facts. Progress requires a long enough connected interval and timely inclusion. Endless failures, device destruction or blocked submissions can prevent progress. Physical delivery is outside the atomic record. Nor has cross-file crash atomicity been proved for the base node's two redb files.

## 7. Complexity and measurements

Enumerating $2^{n-1}$ masks with feasibility checks and boundary sums takes $O(n2^{n-1})$ time and $O(n)$ extra space for machine-word masks. The graph and public commitments cost $O(n+|E|)$. A path takes $O(h)$ hashes after plan decoding. A participant has at most n − 1 outgoing openings, derivable on demand by HMAC. Preparation requires n + 1 signed L1 transactions, a substantial cost for a single purchase. Current state-root construction scans the ledger, so path verification time is only one part of block cost.

For $M=MTU$ and $a=\min(512,M-3)-8$, the number of writes is $k=\lceil(122+32h)/a\rceil$. Attribute values including invoice, acknowledgement and fragment headers total $117+122+32h+8k+100$ bytes without retries. Reads require at least $\lceil117/(M-1)\rceil+\lceil100/(M-1)\rceil$ requests. The table excludes advertising, service discovery, ATT responses, lower-layer overhead and channel encryption.

| h | Path bytes | Payment bytes | Writes at 23 / 185 / 247 / 517 | Total value bytes at 23 / 247 |
|---:|---:|---:|---|---|
| 1 | 70 | 154 | 13 / 1 / 1 / 1 | 475 / 379 |
| 3 | 134 | 218 | 19 / 2 / 1 / 1 | 587 / 443 |
| 11 | 390 | 474 | 40 / 3 / 3 / 1 | 1011 / 715 |

A useful phone timing model is $t=t_{scan}+t_{connect}+t_{discovery}+t_{read}+\sum t_{write,i}+t_{verify}+t_{persist}+t_{ack}$. Count verification already included in the last server write response only once. Device-specific milliseconds require actual measurements. The [report](FINAL_REPORT.md) separates host benchmarks from field work. Finite test examples supplement the proofs.

### 7.1 Reproducible measurements

Host x86-64 AMD Ryzen 7 9800X3D with four Docker vCPUs, Rust 1.100.1 release profile. The [measurement file](benchmarks/frontier-linux-amd64.jsonl) contains output of `cargo run --release --locked -p centrium-node --example frontier_bench`. Rows describe different benchmark stages. Their costs overlap.

| Operation | Samples | p50 | p95 |
|---|---:|---:|---:|
| Maximum over a dense 12-vertex graph | 500 | 9.09 µs | 9.30 µs |
| Decode same state with 12 row checks | 100 | 1.478 ms | 1.878 ms |
| Path only, 1 hop | 400 | 0.467 µs | 0.480 µs |
| Path only, 11 hops | 400 | 1.175 µs | 1.820 µs |
| Signed invoice and payment, 1 hop | 300 | 230.30 µs | 304.62 µs |
| Hot L1 signature | 500 | 237.71 µs | 263.23 µs |
| Verify block of 36 presentations | 50 | 36.89 ms | 43.06 ms |
| Verify that block and commit state to redb | 24 | 40.14 ms | 45.91 ms |
| Close six plans and commit | 24 | 6.16 ms | 7.47 ms |

Short operations run in batches. Divide the batch time by repetitions, 50 for paths and four for boundary calculation. Quantiles use nearest rank rounded upward across batches. Block verification repeats one block against a small warm database. The commit variant starts each trial on a separate prepared database. The mean of 41.32 ms for 36 operations gives about 871 presentations per second for **this local stage only**. End-to-end Simplex throughput remains unmeasured by this experiment.

The [test report](FINAL_REPORT.md) includes Android Keystore, journal, GATT and inclusion measurements. Android 15 emulators used software keys and virtual radio. Physical StrongBox and real radio conditions need separate trials.
