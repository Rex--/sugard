//! Pure `HistoryScheduler` controlling Tandem refresh, forward sync, gap retry, and deep backfill.

use std::time::Duration;

use crate::domain::gaps::{add_history_gap, compute_unfetched_gaps, resolve_history_gap};
use crate::storage::BackfillMode;
use crate::devices::tandem::session::TandemHistorySync;

pub const DEFAULT_PERIODIC_REFRESH: Duration = Duration::from_secs(60);
pub const DEFAULT_FORWARD_SYNC: Duration = Duration::from_secs(300);
pub const MAX_HISTORY_CHUNK: u32 = 128;
pub const MAX_GAP_EMPTY_RETRIES: u32 = 3;
pub const MAX_DEEP_EMPTY_RETRIES: u32 = 3;

/// Next scheduled action returned by `HistoryScheduler::next_action`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HistoryAction {
    Idle,
    RefreshSnapshot,
    FillGap { gap_lo: u32, gap_hi: u32, count: u8 },
    DeepBackfill { chunk_hi: u32, count: u8 },
}

/// Pure scheduler state for Tandem's streaming loop (unit-testable with a fake clock).
#[derive(Debug, Clone)]
pub struct HistoryScheduler {
    pub backfill: BackfillMode,
    pub periodic_interval: Duration,
    pub forward_sync_interval: Duration,
    pub hist_first_seq: Option<u32>,
    pub hist_earliest_seq: Option<u32>,
    pub last_history_seq: Option<u32>,
    pub pending_gaps: Vec<(u32, u32)>,
    pub reached_target: bool,
    pub gap_empty_retries: u32,
    pub deep_empty_retries: u32,
}

impl HistoryScheduler {
    pub fn new(
        backfill: BackfillMode,
        hist_first_seq: Option<u32>,
        hist_earliest_seq: Option<u32>,
        last_history_seq: Option<u32>,
        pending_gaps: Vec<(u32, u32)>,
        reached_target: bool,
    ) -> Self {
        Self {
            backfill,
            periodic_interval: DEFAULT_PERIODIC_REFRESH,
            forward_sync_interval: DEFAULT_FORWARD_SYNC,
            hist_first_seq,
            hist_earliest_seq,
            last_history_seq,
            pending_gaps,
            reached_target,
            gap_empty_retries: 0,
            deep_empty_retries: 0,
        }
    }

    pub fn backfill_known_done(&self) -> bool {
        match (self.hist_first_seq, self.hist_earliest_seq) {
            (Some(f), Some(e)) => e <= f,
            _ => false,
        }
    }

    pub fn need_gap_fill(&self) -> bool {
        self.backfill.is_enabled() && !self.pending_gaps.is_empty()
    }

    pub fn need_deep_backfill(&self) -> bool {
        self.backfill.is_enabled()
            && !self.reached_target
            && matches!((self.hist_first_seq, self.hist_earliest_seq), (Some(f), Some(e)) if e > f)
    }

    /// True while active logs must defer rollover so deep backfill never splits `glucose.jsonl`.
    pub fn should_hold_rollover(&self) -> bool {
        self.backfill.is_enabled()
            && (!self.pending_gaps.is_empty()
                || (!self.reached_target && !self.backfill_known_done()))
    }

    /// Recommended poll interval before next tick.
    pub fn tick_wait(&self, since_periodic: Duration) -> Duration {
        let next_periodic = self.periodic_interval.saturating_sub(since_periodic);
        if self.gap_empty_retries > 0 || self.deep_empty_retries > 0 {
            next_periodic.min(Duration::from_secs(2))
        } else if self.need_gap_fill() || self.need_deep_backfill() {
            next_periodic.min(Duration::from_millis(250))
        } else {
            next_periodic.max(Duration::from_secs(1))
        }
    }

    /// Decide the next highest-priority action given elapsed timers.
    pub fn next_action(&self, since_periodic: Duration) -> HistoryAction {
        if since_periodic >= self.periodic_interval {
            return HistoryAction::RefreshSnapshot;
        }
        if self.need_gap_fill() {
            let (gap_lo, gap_hi) = *self.pending_gaps.last().unwrap();
            let count = ((gap_hi - gap_lo + 1).min(MAX_HISTORY_CHUNK)) as u8;
            return HistoryAction::FillGap {
                gap_lo,
                gap_hi,
                count,
            };
        }
        if self.need_deep_backfill() {
            let first = self.hist_first_seq.unwrap();
            let earliest = self.hist_earliest_seq.unwrap();
            let chunk_hi = earliest.saturating_sub(1);
            let count = ((chunk_hi - first + 1).min(MAX_HISTORY_CHUNK)) as u8;
            return HistoryAction::DeepBackfill { chunk_hi, count };
        }
        HistoryAction::Idle
    }

    pub fn should_forward_sync(&self, since_forward_sync: Duration) -> bool {
        self.backfill.is_enabled() && since_forward_sync >= self.forward_sync_interval
    }

    /// Prune pending gaps strictly older than the pump's oldest retained sequence.
    pub fn prune_expired_gaps(&mut self, first_seq: u32) -> bool {
        self.hist_first_seq = Some(first_seq);
        let before = self.pending_gaps.clone();
        self.pending_gaps = self
            .pending_gaps
            .drain(..)
            .filter_map(|(lo, hi)| {
                if hi < first_seq {
                    None
                } else {
                    Some((lo.max(first_seq), hi))
                }
            })
            .collect();
        self.pending_gaps != before
    }

    /// Explicitly enqueue an inclusive sequence range into `pending_gaps`.
    pub fn queue_gap(&mut self, lo: u32, hi: u32) -> bool {
        if lo > hi {
            return false;
        }
        let before = self.pending_gaps.clone();
        add_history_gap(&mut self.pending_gaps, lo, hi);
        self.pending_gaps != before
    }

    /// Record any un-fetched sub-ranges left behind by an interrupted, empty, or capped forward sync.
    pub fn record_forward_sync(&mut self, sync: &TandemHistorySync) -> Vec<(u32, u32)> {
        let mut added = Vec::new();
        if let Some(ls) = sync.last_seq {
            self.last_history_seq = Some(match self.last_history_seq {
                Some(prev) => prev.max(ls),
                None => ls,
            });
        }
        if let (Some(req_lo), Some(req_hi)) = (sync.requested_lo_seq, sync.requested_hi_seq) {
            for (glo, ghi) in
                compute_unfetched_gaps(req_lo, req_hi, sync.first_seq, sync.last_seq)
            {
                add_history_gap(&mut self.pending_gaps, glo, ghi);
                added.push((glo, ghi));
            }
        }
        added
    }

    pub fn mark_gap_resolved(&mut self, got_lo: u32, got_hi: u32) {
        self.gap_empty_retries = 0;
        resolve_history_gap(&mut self.pending_gaps, got_lo, got_hi);
    }

    /// Record an empty response for the current (newest) pending gap.
    /// After `MAX_GAP_EMPTY_RETRIES` consecutive empty attempts, pops and returns that gap
    /// so it cannot block other pending gaps or hold log rollover open forever.
    pub fn record_gap_empty(&mut self) -> Option<(u32, u32)> {
        self.gap_empty_retries += 1;
        if self.gap_empty_retries >= MAX_GAP_EMPTY_RETRIES {
            self.gap_empty_retries = 0;
            return self.pending_gaps.pop();
        }
        None
    }

    /// Record an empty response during deep backward backfill.
    /// After `MAX_DEEP_EMPTY_RETRIES` consecutive empty attempts, advances `hist_earliest_seq`
    /// to `chunk_lo` (clamped to `hist_first_seq`) and returns `true`.
    pub fn record_deep_empty(&mut self, chunk_lo: u32) -> bool {
        self.deep_empty_retries += 1;
        if self.deep_empty_retries >= MAX_DEEP_EMPTY_RETRIES {
            self.deep_empty_retries = 0;
            let next_earliest = match self.hist_first_seq {
                Some(f) => chunk_lo.max(f),
                None => chunk_lo,
            };
            self.hist_earliest_seq = Some(next_earliest);
            return true;
        }
        false
    }

    pub fn check_reached_cutoff(&self, pump_time_s: u32, min_pump_ts: Option<u32>) -> bool {
        match self.backfill.tandem_limit_minutes() {
            None => false,
            Some(0) => true,
            Some(mins) => {
                let cutoff = pump_time_s.saturating_sub(mins.saturating_mul(60));
                min_pump_ts.map(|ts| ts <= cutoff).unwrap_or(false)
            }
        }
    }
}
