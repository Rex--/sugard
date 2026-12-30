//! Gap-tracking algorithms: Tandem inclusive sequence ranges and G7 time-gap finder.

use std::collections::{BTreeSet, HashSet};

/// Insert an inclusive sequence range `[lo, hi]` into `gaps`, sorting and coalescing
/// any overlapping or adjacent ranges.
pub fn add_history_gap(gaps: &mut Vec<(u32, u32)>, lo: u32, hi: u32) {
    if lo > hi {
        return;
    }
    gaps.push((lo, hi));
    gaps.sort_unstable();
    let mut merged: Vec<(u32, u32)> = Vec::with_capacity(gaps.len());
    for (s, e) in gaps.drain(..) {
        if let Some(last) = merged.last_mut() {
            if s <= last.1.saturating_add(1) {
                last.1 = last.1.max(e);
                continue;
            }
        }
        merged.push((s, e));
    }
    *gaps = merged;
}

/// Coalesce an arbitrary list of inclusive `[lo, hi]` sequence ranges into sorted disjoint ranges.
pub fn merge_ranges(ranges: &[(u32, u32)]) -> Vec<(u32, u32)> {
    let mut out = Vec::new();
    for &(lo, hi) in ranges {
        if lo <= hi {
            add_history_gap(&mut out, lo, hi);
        }
    }
    out
}

/// Return all inclusive sub-ranges within `[lo, hi]` not covered by any range in `fetched`.
pub fn missing_ranges_in(lo: u32, hi: u32, fetched: &[(u32, u32)]) -> Vec<(u32, u32)> {
    if lo > hi {
        return Vec::new();
    }
    let mut missing = vec![(lo, hi)];
    for &(flo, fhi) in fetched {
        resolve_history_gap(&mut missing, flo, fhi);
    }
    missing
}

/// Remove an inclusive fetched range `[done_lo, done_hi]` from `gaps`, splitting ranges if needed.
pub fn resolve_history_gap(gaps: &mut Vec<(u32, u32)>, done_lo: u32, done_hi: u32) {
    if done_lo > done_hi || gaps.is_empty() {
        return;
    }
    let mut out = Vec::with_capacity(gaps.len());
    for (s, e) in gaps.drain(..) {
        if done_hi < s || done_lo > e {
            out.push((s, e));
        } else {
            if s < done_lo {
                out.push((s, done_lo - 1));
            }
            if done_hi < e {
                out.push((done_hi + 1, e));
            }
        }
    }
    *gaps = out;
}

/// Compute un-fetched inclusive sub-ranges within `req_lo..=req_hi` after receiving `got_lo..=got_hi`.
pub fn compute_unfetched_gaps(
    req_lo: u32,
    req_hi: u32,
    got_lo: Option<u32>,
    got_hi: Option<u32>,
) -> Vec<(u32, u32)> {
    if req_lo > req_hi {
        return Vec::new();
    }
    let (Some(glo), Some(ghi)) = (got_lo, got_hi) else {
        return vec![(req_lo, req_hi)];
    };
    let clamped_lo = glo.max(req_lo);
    let clamped_hi = ghi.min(req_hi);
    if clamped_lo > clamped_hi {
        return vec![(req_lo, req_hi)];
    }
    let mut missing = Vec::new();
    if clamped_lo > req_lo {
        missing.push((req_lo, clamped_lo - 1));
    }
    if clamped_hi < req_hi {
        missing.push((clamped_hi + 1, req_hi));
    }
    missing
}

/// Return the newest missing `(start_s, end_s)` backfill chunk within `[min_start_s, end_s]`.
///
/// Detects tail gaps, interior holes (newest-first), and leading history gaps,
/// chunking large holes to `max_chunk_s` (default 6h) per wake-up.
pub fn find_backfill_gap(
    logged_ts: &[u32],
    min_start_s: u32,
    end_s: u32,
    max_chunk_s: u32,
    skip_gaps: &HashSet<(u32, u32)>,
) -> Option<(u32, u32)> {
    if end_s.saturating_sub(min_start_s) < 240 {
        return None;
    }

    let chunk = |gs_in: u32, ge_in: u32| -> Option<(u32, u32)> {
        let mut gs = gs_in.max(min_start_s);
        let ge = ge_in.min(end_s);
        if ge.saturating_sub(gs) < 240 {
            return None;
        }
        if max_chunk_s > 0 && ge - gs > max_chunk_s {
            gs = ge - max_chunk_s;
        }
        let pair = (gs, ge);
        if skip_gaps.contains(&pair) {
            None
        } else {
            Some(pair)
        }
    };

    let upper = end_s.saturating_add(300);
    let pts: Vec<u32> = logged_ts
        .iter()
        .copied()
        .filter(|&t| t >= min_start_s && t <= upper)
        .collect::<BTreeSet<u32>>()
        .into_iter()
        .collect();

    if pts.is_empty() {
        return chunk(min_start_s, end_s);
    }

    // 1. Tail gap between newest logged reading and current reading (end_s + 60)
    let last = *pts.last().unwrap();
    if end_s.saturating_add(60).saturating_sub(last) > 450 {
        if let Some(cand) = chunk(last.saturating_add(60), end_s) {
            return Some(cand);
        }
    }

    // 2. Interior holes (newest first) where consecutive readings are > 7.5 min apart
    for idx in (1..pts.len()).rev() {
        if pts[idx].saturating_sub(pts[idx - 1]) > 450 {
            if let Some(cand) = chunk(pts[idx - 1].saturating_add(60), pts[idx].saturating_sub(60))
            {
                return Some(cand);
            }
        }
    }

    // 3. Leading gap before oldest logged reading within [min_start_s, end_s]
    let first = pts[0];
    if first.saturating_sub(min_start_s) > 450 {
        if let Some(cand) = chunk(min_start_s, first.saturating_sub(60)) {
            return Some(cand);
        }
    }

    None
}
