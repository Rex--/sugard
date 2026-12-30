//! Pure `PairingController` replacing mutable pairing-mode locals in the G7 loop.

use std::collections::HashSet;

#[derive(Debug, Clone)]
pub struct SavedTarget {
    pub addr: Option<String>,
    pub name: Option<String>,
    pub code: String,
}

/// Pure state machine managing live G7 sensor-swap pairing requests and cancellation restore.
#[derive(Debug, Default)]
pub struct PairingController {
    pub active: bool,
    pub requested_utc: Option<String>,
    pub rejected_addrs: HashSet<String>,
    prev_target: Option<SavedTarget>,
}

impl PairingController {
    pub fn start(
        &mut self,
        current_target: SavedTarget,
        requested_utc: String,
        exclude_addrs: Vec<String>,
    ) -> bool {
        if self.active && self.requested_utc.as_deref() == Some(requested_utc.as_str()) {
            return false;
        }
        if !self.active {
            self.prev_target = Some(current_target);
        }
        self.active = true;
        self.requested_utc = Some(requested_utc);
        self.rejected_addrs = exclude_addrs.into_iter().map(|a| a.to_uppercase()).collect();
        true
    }

    pub fn cancel(&mut self) -> Option<SavedTarget> {
        if !self.active {
            return None;
        }
        self.active = false;
        self.requested_utc = None;
        self.rejected_addrs.clear();
        self.prev_target.take()
    }

    pub fn reject_wrong_code(&mut self, addr: &str) {
        self.rejected_addrs.insert(addr.to_uppercase());
    }

    pub fn finish_bonded(&mut self) -> Option<String> {
        let old_mac = self.prev_target.take().and_then(|t| t.addr);
        self.active = false;
        self.requested_utc = None;
        self.rejected_addrs.clear();
        old_mac
    }
}
