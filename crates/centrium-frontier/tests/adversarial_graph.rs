//! Independent finite model: enumerate edge subsets, not the source-set algorithm.
use centrium_frontier::{MAX_RESERVE, MAX_VERTICES, Plan, Vertex};
use proptest::prelude::*;

const UNIT: u64 = 1_000_000;

fn plan(n: usize, bits: usize, weights: &[u64]) -> Option<Plan> {
    let mut k = 0;
    let vertices = (0..n)
        .map(|i| {
            let mut outgoing = 0;
            for j in i + 1..n {
                if bits & (1 << k) != 0 {
                    outgoing |= 1 << j;
                }
                k += 1;
            }
            Vertex {
                account: [i as u8; 32],
                weight: weights[i] * UNIT,
                outgoing,
            }
        })
        .collect();
    Plan::new(1, 0, 100, vertices).ok()
}

// F is a subset of directed edges. Generate it in topological order, rejecting
// an edge when there was no prefix to its source. We never call Plan::weight.
fn model(plan: &Plan) -> Vec<(u16, u16, u64)> {
    let n = plan.vertices().len();
    let mut possibilities = vec![(1u16, 1u16)];
    for i in 0..n {
        for j in (i + 1)..n {
            if plan.vertices()[i].outgoing & (1 << j) == 0 {
                continue;
            }
            for k in 0..possibilities.len() {
                let (reached, sources) = possibilities[k];
                if reached & (1 << i) != 0 {
                    possibilities.push((reached | (1 << j), sources | (1 << i)));
                }
            }
        }
    }
    possibilities
        .into_iter()
        .map(|(reached, sources)| {
            let terminals = reached & !sources;
            let payout = plan
                .vertices()
                .iter()
                .enumerate()
                .filter(|(i, _)| terminals & (1 << i) != 0)
                .map(|(_, v)| v.weight)
                .sum();
            (sources, terminals, payout)
        })
        .collect()
}

fn compare(plan: &Plan) {
    let n = plan.vertices().len();
    let worlds = model(plan);
    let mut best = vec![None; 1 << n];
    for &(sources, _, payout) in &worlds {
        let mut subset = sources;
        while subset != 0 {
            let item = &mut best[subset as usize];
            *item = (*item).max(Some(payout));
            subset = (subset - 1) & sources;
        }
    }
    assert_eq!(best[1], Some(plan.reserve()));
    for (sources, terminals, payout) in worlds {
        let bound = plan.envelope(sources).unwrap();
        assert_eq!(Some(bound), best[sources as usize]);
        assert!(payout <= bound && bound <= plan.reserve());
        assert_eq!(terminals & sources, 0);
        assert!(plan.weight(terminals & plan.sinks()) <= payout);
    }
}

#[test]
fn exhaustive_topological_dags_and_reachable_evidence_through_five_vertices() {
    let mut graphs = 0;
    for n in 2..=5 {
        for bits in 0..1 << (n * (n - 1) / 2) {
            for w in [[0, 5, 5, 5, 5], [0, 9, 7, 4, 1]] {
                if let Some(p) = plan(n, bits, &w) {
                    compare(&p);
                    graphs += 1;
                }
            }
        }
    }
    // Each non-root j chooses any nonempty subset of its j predecessors.
    assert_eq!(graphs, 2 * (1 + 3 + 21 + 315));
}

#[test]
fn no_pairwise_compatibility_shortcut_and_no_all_vertices_sum() {
    let p = plan(4, 0b110011, &[0, 5, 5, 5]).unwrap();
    let worlds = model(&p);
    for pair in [0b0110, 0b1010, 0b1100] {
        assert!(worlds.iter().any(|w| w.1 == pair));
    }
    assert!(!worlds.iter().any(|w| w.1 == 0b1110));
    assert_eq!(p.reserve(), 10 * UNIT);
    assert_eq!(plan(3, 0b111, &[0, 5, 5]).unwrap().reserve(), 10 * UNIT);
}

#[test]
fn malformed_graphs_and_signed_reserve_fail_closed() {
    let valid = plan(4, 0b110011, &[0, 9, 7, 4]).unwrap();
    for index in 29..37 {
        let mut wire = valid.encode();
        wire[index] ^= 1;
        assert!(Plan::decode(&wire).is_err());
    }
    let mut vertices = valid.vertices().to_vec();
    vertices[2].account = vertices[1].account;
    assert!(Plan::new(1, 0, 100, vertices).is_err());
    let mut v = valid.vertices().to_vec();
    v[2].outgoing |= 1;
    assert!(Plan::new(1, 0, 100, v).is_err());
    assert!(plan(3, 0b101, &[0, 5, 6]).is_none());
    assert!(plan(3, 0b011, &[0, MAX_RESERVE / UNIT, 1]).is_none());
    assert!(Plan::new(1, 0, 100, vec![valid.vertices()[1]; MAX_VERTICES + 1]).is_err());
}

proptest! {
    #[test]
    fn weighted_envelope_exact(bits in 0u16..1024, mut weights in prop::collection::vec(1u64..10000,4)) {
        weights.sort_unstable_by(|a,b| b.cmp(a));weights.insert(0,0);
        if let Some(p)=plan(5,usize::from(bits),&weights) {compare(&p);}
    }
}
