# Offline money and the limits of a guarantee

Research snapshot, 16 December 2026. Here **both parties** can reach only one another at payment time. Preparation before disconnection and delivery after reconnection are allowed. We distinguish an irrevocable payout from the ability to forward a claim immediately after receiving it. See the [baseline](BASELINE.md) for the original implementation.

## 1. How we compared the work

We searched IACR ePrint, arXiv, conference materials, primary documents from the BIS, central banks, Android, NIST and Bluetooth SIG, and open protocol specifications. Additional queries covered collateral-backed offline payment guarantees, transferable e-cash lower bounds, fork reconciliation, DAGs, maximum-leaf out-trees, payee-specific collateral and channels. The comparisons refer to published properties. Vendor announcements and preprints carry different evidence from independently reviewed implementations. This review cannot cover proprietary e-CNY firmware, internal vendor specifications or the entire patent record. It cannot establish world priority.

### 1.1 Cryptographic cash

| Source | What the mechanism offers | What remains after cloning |
|---|---|---|
| [Chaum, Fiat, Naor, Untraceable Electronic Cash](https://www.wisdom.weizmann.ac.il/~naor/PAPERS/untrace.pdf) | Hides links between withdrawal and spending. Different responses from a coin can expose misuse | An isolated merchant cannot see the second transcript |
| [Brands, CRYPTO '93](https://dblp.org/rec/conf/crypto/Brands93.html), [CWI, 1995](https://ir.cwi.nl/pub/5052/) | Compact proofs and separation between the user and a wallet observer | Independent challenges matter for extraction. Identification alone cannot return goods |
| [Camenisch, Hohenberger, Lysyanskaya, EUROCRYPT '05](https://research.ibm.com/publications/compact-e-cash) | The first construction stores a wallet of 2^ℓ coins in O(ℓ+k) bits and protects against framing | Wallet compactness does not imply arbitrary onward transfer of one coin |
| [Bauer, Fuchsbauer, Qian](https://opencryptology.org/2020/1400) | A dedicated transferable e-cash model and a bilinear-group construction with tracing | Spending a received coin and compensating all conflicting branches are separate properties |
| [Compact and Divisible E-Cash with Threshold Issuance](https://arxiv.org/abs/2303.08221) | Quorum issuance with compact and divisible variants | Resilient issuance cannot order disconnected spends |
| [DECaMeL, preprint](https://opencryptology.org/2026/3329) | Proposes divisible cash on module lattices | Divisibility and a post-quantum objective reveal no other till's state |
| [Rivest, Shamir, PayWord](https://people.csail.mit.edu/rivest/pubs/RS96a.pdf) | Amortizes a signature using a merchant-specific one-way hash chain | Copying a link creates no independent asset for another merchant |
| [PayOff](https://arxiv.org/abs/2408.06956) | Private offline payments, holding limits and countermeasures for secure-element failure | The authors discuss message and storage growth with long disconnected intervals |
| [Offline Digital Euro](https://arxiv.org/abs/2407.13776), [secure-element payments](https://opencryptology.org/2024/1746) | Groth–Sahai proofs and, in the second work, moving heavy computation to the phone while deleting tokens in the secure element | Deletion cannot be established in a model allowing a full prior snapshot |
| [Automatic Teller Machines for Offline E-cash](https://arxiv.org/abs/2604.10380) | Extends withdrawal availability when the bank is unreachable | Issuance and repeated onward spending face distinct threats |

An algebraic illustration of extraction uses responses $z = r + cx \pmod q$ and $z' = r + c'x \pmod q$ for a common commitment, prime q and $c \ne c'$. This yields $x=(z-z')/(c-c')$. It illustrates special soundness and omits the rest of a Brands scheme. Equal challenges prevent division. Binding merchant, randomness and context into the challenge reduces the risk of equality. Neither equation establishes the secret holder's solvency.

### 1.2 What recursion can compress

[Chaum and Pedersen, Transferred Cash Grows in Size](https://chaum.com/wp-content/uploads/2022/01/Chaum-Pedersen-1993-Chapter-Transferred-Cash-Grows-in-Size.pdf) gives lower bounds under specific traceability and identification conditions. Its result for unconditional untraceability cannot be generalized to every computationally sound SNARK.

| Family | Folded object | Costs still present |
|---|---|---|
| [Nova](https://opencryptology.org/2021/370) | Relaxed R1CS and IVC accumulator | Step computation, commitments, final decider and witness storage |
| [HyperNova](https://opencryptology.org/2023/573) | CCS and a more flexible arithmetization | The actual signature and hash circuits determine multiscalar multiplication and memory costs |
| [ProtoStar](https://opencryptology.org/2023/620) | Accumulation for protocols with special soundness | Accumulator size omits parts of the transmission, verification and proving cost |
| [Sangria](https://zkproof.org/2023/02/21/sangria-a-folding-scheme-for-plonk/) | Folding PLONK constraints | A concrete finalization protocol and commitment analysis |

Even ideal IVC proves that a valid prefix exists. Both copies can extend it validly. A party that needs to demonstrate branching may still require edge data. The [FibRace mobile study](https://arxiv.org/abs/2510.14693) covers 1,420 models but computes Fibonacci with Cairo M. Those times cannot stand in for ML-DSA proofs or a GATT session. Curve-based discrete-log constructions also require separate scrutiny under quantum threats.

### 1.3 CBDCs, commercial products and payment networks

| System | Source of assurance | Boundary for two isolated phones |
|---|---|---|
| [BIS Polaris](https://www.bis.org/publications/project-polaris-handbook-offline-payments-cbdc) | Taxonomy of risks, offline levels and operational controls | A design handbook offers no implementation proof |
| [BIS Tourbillon](https://www.bis.org/project/tourbillon) | Payer anonymity, conventional and quantum-resistant blind signatures | The experiment reported a fivefold duration increase and a 200-fold throughput decrease for its PQ design. These factors do not transfer to Centrium |
| [PBoC, Progress of R&D of E-CNY, report copy](https://eastwind.es/wp-content/uploads/2021/07/e-CNY_Informe-de-impalntacion-del-POBC_julio-2021.pdf), [PBoC governor’s speech](https://www.bis.org/speeches/20221031-speech-hong-kong-fintech-week-2022) | Two-tier retail infrastructure, dual-offline and hardware research | Public descriptions do not establish a full-compromise model or payout formula |
| [Crunchfish patent summary](https://www.crunchfish.com/crunchfish-receives-us-patent-for-the-initial-fundamental-digital-cash-innovation/) | Both sides retain a signed obligation and can submit it independently | The obligation alone leaves underfunded allocation open |
| [Bank of England experiment](https://www.bankofengland.co.uk/report/2025/digital-pound-experiment-report-offline-payments), [Federal Reserve risk framework](https://www.federalreserve.gov/econres/feds/a-robust-risk-framework-for-offline-payments.htm) | Multiple payment flows, secure elements and operational limits | Finality conclusions depend on prototype assumptions |
| [Cashu NUT-07](https://cashubtc.github.io/nuts/07/), [NUT-11](https://cashubtc.github.io/nuts/11/), [NUT-12](https://cashubtc.github.io/nuts/12/) | Mint state, P2PK conditions and provable signature/key relationships | A valid offline signature says nothing about spent-set freshness |
| [Lightning BOLT 2](https://github.com/lightning/bolts/blob/master/02-peer-protocol.md), [watchtowers](https://github.com/lightninglabs/docs.lightning.engineering/blob/master/the-lightning-network/payment-channels/watchtowers.md) | Channel parties, state revocation and time constraints | Routing needs availability and closure may require action |
| [Ark](https://ark-protocol.org/intro/vtxos/index.html), [covenant-less Ark](https://ark-protocol.org/intro/clark/index.html) | VTXO trees, an operator and unilateral exit | Output lifetimes and operator interaction remain relevant |
| [Statechains / Mercury](https://docs.mercurylayer.com/docs/intro/) | Share updates and blind co-signing service | Service interaction at transfer is material |
| [BitVM2](https://bitvm.org/bitvm_bridge.pdf) | Optimistic execution and disputes on Bitcoin | Dispute resolution needs data availability and a challenge window |
| [Teechain](https://arxiv.org/abs/1707.05454), [Intrinsic Value Modules, preprint](https://arxiv.org/abs/2611.28928) | Trusted execution boundary with state requirements | Failure of that boundary changes the model |
| [Brick](https://arxiv.org/abs/1905.11360), [Snappy](https://www.ndss-symposium.org/ndss-paper/snappy-fast-on-chain-payments-with-practical-collaterals/) | Channel observers or state keepers and collateral | Fast confirmation and asynchrony cannot ensure nearby witnesses |
| [Nirvana](https://opencryptology.org/2022/872), [Reusable, Instant and Private Payment Guarantees](https://opencryptology.org/2023/583) | Privacy for honest payers, threshold disclosure on conflict, reusable deposits | Instant retail guarantees need supporting infrastructure |
| [Overdraft](https://arxiv.org/abs/2504.05143) | A credit network with reputation-based risk assessment | Probabilistic risk selection is useful with unknown recipients but cannot ensure face value |
| [Offline Guarantee Protocol implementation](https://github.com/caiomodesti/offline-guarantee-protocol) | Graph reconciliation, conflict detection and bounded funding | Its README allows pro rata allocation under insufficient coverage. Here the reserve is fixed before disconnection to cover every eligible terminal in full |

### Additional close comparisons

- [US20150278796A1](https://patents.google.com/patent/US20150278796A1/en) describes reserving part of a balance for concurrent offline payments and a signed certificate. Advance collateral has a long history. Onward transfer introduces a distinct question when overlapping routes determine the maximum simultaneous liability.
- [Bank of Canada, A central bank digital currency for offline payments](https://www.bankofcanada.ca/2023/02/staff-analytical-note-2023-2/) distinguishes offline models and deferred settlement. Frontier allows onward transfer before reconciliation among known parties. Acceptance stays conditional until presentation.
- [Aghapour, Bahrami and Amini](https://d197for5662m48.cloudfront.net/documents/publicationstatus/250191/preprint_pdf/a6b5b07b853af33d6d6f1562eb27607c.pdf) propose spreading spend identifiers during chance encounters and saving storage via a Bloom filter. Disjoint components cannot exchange spent-state before purchase. Frontier calculates coverage assuming every allowed conflict is possible.
- [OGP](https://github.com/caiomodesti/offline-guarantee-protocol) also uses a graph and reconciliation rules for conflicting claims. A reconstructed history differs from a preauthorized set of potential directions. A preauthorization lets the parties check the maximum liability before exchanging messages. Forwarders relinquish their claims and another arrival at one slot cannot create a second credit.

These overlaps narrow the research claim to a specific rule, the exact residual-reserve result and its implementation. The review does not establish patentability.

### 1.4 Hardware and transport limits

[Android Keystore](https://developer.android.com/privacy-and-security/keystore) distinguishes software, TEE and StrongBox. Isolation helps even where a compromised app can request two signatures. [Chain verification](https://developer.android.com/privacy-and-security/security-key-attestation) belongs on a separate trusted system with an authenticated root, fresh revocation information, a challenge and scrutiny of the [first trusted extension from the root](https://source.android.com/docs/security/features/keystore/attestation). The certificate cannot attest a purchase database or clock. [Trust Dies in Darkness](https://www.usenix.org/conference/usenixsecurity22/presentation/shakevsky), [Spill the TeA](https://www.usenix.org/system/files/usenixsecurity24-busch-tea.pdf) and [CLKSCREW](https://www.usenix.org/system/files/conference/usenixsecurity17/sec17-tang.pdf) motivate distinct models for implementation failures, rollback and physical fault conditions. Their findings concern the studied platforms.

[Bundle Protocol v7](https://www.rfc-editor.org/rfc/rfc9171.html) and [epidemic routing](https://cseweb.ucsd.edu/~vahdat/papers/epidemic.pdf) explain the value of store-and-forward delivery. Copies can improve availability while costing battery life, contact privacy and queue space. Under total partition no gossip strategy guarantees inclusion by H.

An [ATT Write Request](https://www.bluetooth.com/wp-content/uploads/Files/Specification/HTML/Core-54/out/en/host/attribute-protocol--att-.html) spends three bytes on opcode and handle. Its attribute value is limited to 512 bytes. On [Android 14+](https://developer.android.com/reference/android/bluetooth/BluetoothGatt) a first client MTU request can prompt a request for 517. Use the negotiated value. Ignoring application headers, the minimum write count is $\lceil L/\min(512,MTU-3)\rceil$.

| Object | Bytes | MTU 23 | MTU 185 | MTU 247 | MTU 517 |
|---|---:|---:|---:|---:|---:|
| [ML-DSA-65](https://csrc.nist.gov/pubs/fips/204/final) public key | 1952 | 98 | 11 | 8 | 4 |
| ML-DSA-65 signature | 3309 | 166 | 19 | 14 | 7 |
| Centrium Ed25519 + ML-DSA-65 signature | 3373 | 169 | 19 | 14 | 7 |
| [SLH-DSA-SHA2-192s](https://csrc.nist.gov/pubs/fips/205/final) signature | 16224 | 812 | 90 | 67 | 32 |
| One SHA-256 opening | 32 | 2 | 1 | 1 | 1 |

These are ATT writes excluding retries and control traffic. The table cannot predict link-layer packets, transmit power or elapsed milliseconds.

## 2. Four limits and one tractable question

1. **Copying.** Suppose collateral B exists before disconnection. A copyable payer can reproduce a valid local world for each of k isolated honest recipients. If each unconditionally receives v, then $kv>B$ violates conservation. The contradiction holds even without privacy. It assumes unrestricted recipient choice, no fresh shared memory and an irrevocable promise. External insurance, finite recipient capacity, an honest quorum, loss limits or noncopyable state change the problem.
2. **Growth.** An explicit receipt chain costs linear space. This can be inherent in particular tracing models. Other models can compress computation, move data to preparation or reduce what must be recoverable.
3. **Time.** Two devices sharing an old tip cannot distinguish a halted chain from one already past settlement. A phone timer cannot prove timely inclusion. Participants can agree on bytes without a clock, but loss of the last ACK prevents common knowledge of completion.
4. **Post-quantum overhead and power.** Multiplying a full hot signature by the hop count is costly at MTU 23. Presigned commitments let a bounded system replace that signature with an opening at the cost of block space and recipient flexibility.

**Chosen problem.** Each account in an agreed directed acyclic graph has one denomination. Forwarding relinquishes its claim. Clones may exercise every authorized edge. How much must be locked for every honest terminal whose evidence enters the ledger in time to receive the full amount? How much can safely return as partial evidence arrives?

Related combinatorial problems include [maximum-leaf directed trees](https://www.cs.tau.ac.il/~nogaa/PDFS/maxleaf.pdf) and [weighted leaf problems](https://www.sciencedirect.com/science/article/abs/pii/S0020019017301035). We use those concepts explicitly. The question is the exact correspondence with simultaneously payable claims, the conditional bound after partial edge observation and the L1 execution rule. The comparison cannot establish worldwide priority. See [design selection and falsification](DESIGN_REVIEW.md).
