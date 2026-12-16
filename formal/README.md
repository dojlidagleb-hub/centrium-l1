# Check the mathematical model

Run `lean -DwarningAsError=true formal/Frontier.lean` from the workspace root with [Lean 4.22.0](https://github.com/leanprover/lean4/releases/tag/v4.22.0). Only the standard library is required. CI pins the Linux x86-64 archive digest.

| Theorem | Statement |
|---|---|
| `merge_valid` and `merge_least` | Union is valid and the least upper bound of valid observations ordered by inclusion. |
| `conditional_exact` | Budgets covering all continuations coincide with budgets covering all feasible frontiers. |
| `exactly_irrevocable` | The current terminals that persist in every continuation are exactly the sinks of the original graph among those terminals. |
| `minimal_locked` | After paying sinks, budget b suffices exactly when it covers the conditional reserve minus payouts already made. |
| `release_conserves` and `close_conserves` | The reserve decrease returned to the sponsor, new payments and remaining balance sum to the previous balance. |

`Valid` requires an observed prefix to the source of every observed edge. The full-copy model permits disclosing every authorization from any reachable set. Set weight is monotone and natural-valued. Monetary weights are additive. The last three statements take the existence of an optimum as the hypothesis `Optimal`. On a finite graph it follows by enumerating a finite nonempty family.

The `#print axioms` output lists no axioms for the graph results. Arithmetic results use `propext` and `Quot.sound`. No result uses `sorryAx`. The proof applies to the abstract contract. Codecs, block execution, signature verification, physical transmission and delivery before H have separate obligations. See the [specification](../docs/WHITEPAPER.md).
