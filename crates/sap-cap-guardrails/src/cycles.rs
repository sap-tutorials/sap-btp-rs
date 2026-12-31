//! Iterative dense-`u32` directed graph cycle detector.
//!
//! Deterministic parity with `packages/kg/kg-cycles.js`:
//! - Sorts edges by `id` ascending up front for order-independent traversal.
//! - Emits self-loops (`source == target`) first in `id` order.
//! - Runs an iterative explicit-stack DFS (never overflows the OS thread stack on deep graphs)
//!   over source nodes in sorted lexicographical order using dense `u32` node IDs.
//! - Selects the weakest edge per cycle by lowest `confidence`, breaking ties by lowest
//!   lexicographical `id`.

use std::collections::{BTreeSet, HashMap};

use serde::{Deserialize, Serialize};

/// Directed edge passed to [`find_graph_cycles`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CycleEdge {
    /// Unique edge identifier (used for deterministic sorting and tie-breaking).
    pub id: String,
    /// Source concept/node identifier.
    pub source: String,
    /// Target concept/node identifier.
    pub target: String,
    /// Optional edge predicate label (preserved in returned cycle paths).
    pub predicate: Option<String>,
    /// Confidence score in `[0.0, 1.0]` (lowest confidence is selected as weakest edge).
    pub confidence: f64,
}

/// Output returned by [`find_graph_cycles`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GraphCyclesResult {
    /// Detected cycle paths, each containing edges in traversal order (length >= 1).
    pub cycles: Vec<Vec<CycleEdge>>,
    /// Sorted, deduplicated IDs of the weakest edge in each detected cycle.
    pub weakest_edges: Vec<String>,
}

/// Pick the weakest edge ID in a non-empty cycle: lowest `confidence`, tie-broken by lowest
/// lexicographical `id` (exact parity with `pickWeakestId` in `packages/kg/kg-cycles.js`).
fn pick_weakest_id<'a>(cycle_edges: &[&'a CycleEdge]) -> &'a str {
    let mut weakest = cycle_edges[0];
    for &candidate in &cycle_edges[1..] {
        let c_conf = candidate.confidence;
        let w_conf = weakest.confidence;
        if c_conf < w_conf || (c_conf == w_conf && candidate.id < weakest.id) {
            weakest = candidate;
        }
    }
    weakest.id.as_str()
}

/// Detect directed cycles and pick the weakest edge per cycle using dense `u32` adjacency and
/// an iterative explicit-stack DFS.
#[must_use]
pub fn find_graph_cycles(edges: &[CycleEdge]) -> GraphCyclesResult {
    if edges.is_empty() {
        return GraphCyclesResult {
            cycles: Vec::new(),
            weakest_edges: Vec::new(),
        };
    }

    // 1. Sort edge references by `id` ascending for deterministic adjacency iteration.
    let mut sorted_edges: Vec<&CycleEdge> = edges.iter().collect();
    sorted_edges.sort_by(|a, b| a.id.cmp(&b.id));

    // 2. Collect all unique source nodes in sorted order, assigning dense u32 IDs `0..num_sources`.
    let mut sorted_sources: Vec<&str> = sorted_edges.iter().map(|e| e.source.as_str()).collect();
    sorted_sources.sort_unstable();
    sorted_sources.dedup();

    let num_sources = sorted_sources.len();
    let mut node_id_by_str: HashMap<&str, u32> = HashMap::with_capacity(num_sources * 2);
    for (idx, &src) in sorted_sources.iter().enumerate() {
        node_id_by_str.insert(src, idx as u32);
    }

    // Assign dense IDs to sink-only targets so every target has an O(1) array slot.
    let mut next_id = num_sources as u32;
    for edge in &sorted_edges {
        if !node_id_by_str.contains_key(edge.target.as_str()) {
            node_id_by_str.insert(edge.target.as_str(), next_id);
            next_id += 1;
        }
    }
    let num_nodes = next_id as usize;

    // 3. Build dense adjacency list `adj[u]` storing indices into `sorted_edges` in ascending `id` order.
    let mut adj: Vec<Vec<usize>> = vec![Vec::new(); num_nodes];
    let mut target_of: Vec<u32> = Vec::with_capacity(sorted_edges.len());
    for (e_idx, edge) in sorted_edges.iter().enumerate() {
        let u = node_id_by_str[edge.source.as_str()];
        let v = node_id_by_str[edge.target.as_str()];
        adj[u as usize].push(e_idx);
        target_of.push(v);
    }

    let mut cycles: Vec<Vec<CycleEdge>> = Vec::new();
    let mut weakest_edge_ids: BTreeSet<String> = BTreeSet::new();

    // 4. Self-loop pass first (length-1 cycles are their own weakest edge).
    for edge in &sorted_edges {
        if edge.source == edge.target {
            cycles.push(vec![(*edge).clone()]);
            weakest_edge_ids.insert(edge.id.clone());
        }
    }

    // 5. Iterative explicit-stack DFS for cycles of length >= 2.
    let mut global_visited = vec![false; num_nodes];
    let mut in_stack_pos: Vec<Option<usize>> = vec![None; num_nodes];
    let mut path_edges: Vec<usize> = Vec::new();
    let mut path_nodes: Vec<u32> = Vec::new();
    // Each frame holds `(node_id, next_outgoing_edge_cursor)`.
    let mut frames: Vec<(u32, usize)> = Vec::new();

    for start_u in 0..num_sources {
        if global_visited[start_u] {
            continue;
        }

        let start = start_u as u32;
        global_visited[start_u] = true;
        in_stack_pos[start_u] = Some(path_nodes.len());
        path_nodes.push(start);
        frames.push((start, 0));

        while let Some((node, cursor)) = frames.last_mut() {
            let u = *node as usize;
            if *cursor < adj[u].len() {
                let e_idx = adj[u][*cursor];
                *cursor += 1;

                let edge = sorted_edges[e_idx];
                if edge.source == edge.target {
                    // Self-loops already emitted in pass 4.
                    continue;
                }

                let next = target_of[e_idx];
                let next_u = next as usize;

                if let Some(start_idx) = in_stack_pos[next_u] {
                    // Back-edge -> cycle found!
                    let mut cycle_refs: Vec<&CycleEdge> =
                        Vec::with_capacity(path_edges.len() - start_idx + 1);
                    for &pe in &path_edges[start_idx..] {
                        cycle_refs.push(sorted_edges[pe]);
                    }
                    cycle_refs.push(edge);

                    let weakest = pick_weakest_id(&cycle_refs);
                    weakest_edge_ids.insert(weakest.to_string());
                    cycles.push(cycle_refs.into_iter().cloned().collect());
                    continue;
                }

                if global_visited[next_u] {
                    // Cross-edge to an already-explored component.
                    continue;
                }

                // Tree edge: descend iteratively.
                path_edges.push(e_idx);
                global_visited[next_u] = true;
                in_stack_pos[next_u] = Some(path_nodes.len());
                path_nodes.push(next);
                frames.push((next, 0));
            } else {
                // Finished all outgoing edges for `node`: backtrack.
                let Some((done_node, _)) = frames.pop() else {
                    break;
                };
                in_stack_pos[done_node as usize] = None;
                path_nodes.pop();
                if !frames.is_empty() {
                    path_edges.pop();
                }
            }
        }
    }

    GraphCyclesResult {
        cycles,
        weakest_edges: weakest_edge_ids.into_iter().collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_edge(id: &str, source: &str, target: &str, confidence: f64) -> CycleEdge {
        CycleEdge {
            id: id.to_string(),
            source: source.to_string(),
            target: target.to_string(),
            predicate: Some("requires".to_string()),
            confidence,
        }
    }

    #[test]
    fn empty_and_dag_return_no_cycles() {
        let empty = find_graph_cycles(&[]);
        assert!(empty.cycles.is_empty());
        assert!(empty.weakest_edges.is_empty());

        let dag = find_graph_cycles(&[
            mk_edge("e1", "a", "b", 0.9),
            mk_edge("e2", "b", "c", 0.8),
            mk_edge("e3", "a", "c", 0.7),
        ]);
        assert!(dag.cycles.is_empty());
        assert!(dag.weakest_edges.is_empty());
    }

    #[test]
    fn detects_self_loops_first_and_picks_weakest_with_id_tiebreak() {
        let edges = vec![
            mk_edge("e3", "c", "a", 0.5),
            mk_edge("e1", "a", "b", 0.5),
            mk_edge("e2", "b", "c", 0.9),
            mk_edge("e0", "x", "x", 0.99),
        ];

        let res = find_graph_cycles(&edges);
        assert_eq!(res.cycles.len(), 2);
        // Self-loop emitted first
        assert_eq!(res.cycles[0].len(), 1);
        assert_eq!(res.cycles[0][0].id, "e0");

        // 3-cycle in traversal order a -> b -> c -> a
        let ids: Vec<&str> = res.cycles[1].iter().map(|e| e.id.as_str()).collect();
        assert_eq!(ids, vec!["e1", "e2", "e3"]);

        // Tie between e1 (0.5) and e3 (0.5) broken by lowest id ("e1")
        assert_eq!(res.weakest_edges, vec!["e0", "e1"]);
    }

    #[test]
    fn deterministic_regardless_of_input_order() {
        let forward = vec![
            mk_edge("e1", "n1", "n2", 0.8),
            mk_edge("e2", "n2", "n3", 0.4),
            mk_edge("e3", "n3", "n1", 0.9),
            mk_edge("e4", "n2", "n1", 0.7),
        ];
        let mut reversed = forward.clone();
        reversed.reverse();

        assert_eq!(find_graph_cycles(&forward), find_graph_cycles(&reversed));
    }

    #[test]
    fn handles_deep_20000_node_cycle_without_stack_overflow() {
        let n = 20_000usize;
        let mut edges = Vec::with_capacity(n);
        for i in 0..n {
            let src = format!("node-{i:05}");
            let dst = format!("node-{:05}", (i + 1) % n);
            let conf = if i == 12_345 { 0.1 } else { 0.9 };
            edges.push(mk_edge(&format!("e-{i:05}"), &src, &dst, conf));
        }

        let res = find_graph_cycles(&edges);
        assert_eq!(res.cycles.len(), 1);
        assert_eq!(res.cycles[0].len(), n);
        assert_eq!(res.weakest_edges, vec!["e-12345"]);
    }

    #[test]
    fn deduplicates_shared_weakest_edge_and_ignores_cross_edges() {
        // Figure-8: a -> b -> a (weakest e1=0.2) and a -> b -> c -> a (weakest e1=0.2),
        // plus cross-edge z -> a into already-explored component (must NOT create a cycle).
        let edges = vec![
            mk_edge("e1", "a", "b", 0.2),
            mk_edge("e2", "b", "a", 0.8),
            mk_edge("e3", "b", "c", 0.7),
            mk_edge("e4", "c", "a", 0.9),
            mk_edge("e5", "z", "a", 0.1),
        ];
        let res = find_graph_cycles(&edges);
        assert_eq!(res.cycles.len(), 2);
        // e1 is weakest in both cycles -> deduplicated to single entry!
        assert_eq!(res.weakest_edges, vec!["e1"]);
    }
}
