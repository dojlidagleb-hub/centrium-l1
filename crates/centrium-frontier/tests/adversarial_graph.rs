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
    let feasible: std::collections::HashSet<_> = worlds.iter().copied().collect();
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
        let witness = plan.liability(sources).unwrap();
        assert_eq!(witness.total, bound);
        assert_eq!(witness.inside & sources, sources);
        assert_eq!(witness.inside & plan.sinks(), 0);
        assert!(feasible.contains(&(witness.inside, witness.recipients, bound)));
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

fn boundary(p: &Plan, region: u16) -> u16 {
    let mut neighbors = 0;
    for (i, v) in p.vertices().iter().enumerate() {
        if region & (1 << i) != 0 {
            neighbors |= v.outgoing;
        }
    }
    neighbors & !region
}

// Search path prefixes only. The best positive one-step expansion must
// equal the best over all rooted regions, including unions of paths.
fn path_gain(p: &Plan, prefix: u16, tail: usize) -> u64 {
    let mut best = 0;
    for (i, v) in p.vertices().iter().enumerate() {
        if p.vertices()[tail].outgoing & (1 << i) != 0 {
            let fresh = v.outgoing & !(prefix | boundary(p, prefix));
            best = best.max(p.weight(fresh).saturating_sub(v.weight));
            best = best.max(path_gain(p, prefix | (1 << i), i));
        }
    }
    best
}

fn check_gains(p: &Plan) {
    let mut best = 0;
    let mut premium = 0;
    for s in (1..=p.all()).step_by(2) {
        let mut reached = 1;
        for i in 0..p.vertices().len() {
            if s & reached & (1 << i) != 0 {
                reached |= p.vertices()[i].outgoing;
            }
        }
        if s & !reached != 0 {
            continue;
        }
        let now = p.weight(boundary(p, s));
        let q = p.liability(s).unwrap();
        assert!(q.total >= now);
        premium = premium.max(q.total - now);
        for i in 1..p.vertices().len() {
            if boundary(p, s) & (1 << i) != 0 {
                let expanded = p.weight(boundary(p, s | (1 << i)));
                best = best.max(expanded.saturating_sub(now));
            }
        }
    }
    assert_eq!(best, path_gain(p, 1, 0));
    assert_eq!(best == 0, premium == 0);
}

#[test]
fn path_criterion_detects_growth_and_handles_shared_children() {
    for mask in 0..1024 {
        if let Some(p) = plan(5, mask, &[0, 9, 7, 6, 4]) {
            check_gains(&p);
        }
    }
    // 0 -> {1,2}, 1 -> {2,3}. Only 3 is new when 1 forwards.
    let shared = plan(4, 0b011011, &[0, 9, 7, 4]).unwrap();
    assert_eq!(shared.weight(shared.vertices()[1].outgoing), 11 * UNIT);
    assert_eq!(path_gain(&shared, 1, 0), 0);
    let growth = plan(4, 0b011001, &[0, 9, 7, 4]).unwrap();
    assert_eq!(path_gain(&growth, 1, 0), 2 * UNIT);
    assert_eq!(growth.liability(1).unwrap().recipients, 12);
    assert_eq!(growth.reserve(), 11 * UNIT);
    let chain = plan(3, 0b101, &[0, 5, 5]).unwrap();
    assert_eq!(chain.liability(1).unwrap().inside, 1);
}

#[test]
fn set_cover_reduction_matches_all_three_by_three_incidence_matrices() {
    // Three set nodes and three elements. Each element belongs to at
    // least one set. Try all 7^3 instances and all forced subfamilies.
    let mut count = 0;
    for matrix in 0u16..512 {
        let sets = [matrix & 7, (matrix >> 3) & 7, matrix >> 6];
        let union = |mask: u16| {
            sets.iter()
                .enumerate()
                .filter(|(i, _)| mask & (1 << i) != 0)
                .fold(0u16, |u, (_, s)| u | s)
        };
        if union(7) != 7 {
            continue;
        }
        let mut rows = [0u16; 7];
        rows[0] = 14;
        for i in 0..3 {
            rows[i + 1] = sets[i] << 4;
        }
        let vertices = rows
            .into_iter()
            .enumerate()
            .map(|(i, outgoing)| Vertex {
                account: [i as u8; 32],
                weight: if i == 0 { 0 } else { UNIT },
                outgoing,
            })
            .collect();
        let p = Plan::new(1, 0, 99, vertices).unwrap();
        for forced in 0u16..8 {
            let tau = (0u16..8)
                .filter(|&m| m & forced == forced && union(m) == 7)
                .map(u16::count_ones)
                .min()
                .unwrap();
            assert_eq!(
                p.envelope(1 | forced << 1).unwrap(),
                u64::from(6 - tau) * UNIT
            );
        }
        count += 1;
    }
    assert_eq!(count, 343);
}
