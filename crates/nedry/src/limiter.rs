//! Limits against tired approvals: one pending request per requester, a number per hour, a pause after denials.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use crate::config::Limits;

#[derive(Default)]
struct State {
    pending: bool,
    recent: VecDeque<Instant>,
    denials: u32,
    paused_until: Option<Instant>,
}

#[derive(Clone, Default)]
pub struct Limiter(Arc<Mutex<BTreeMap<String, State>>>);

pub fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Frees the slot of the pending request when dropped.
pub struct Slot {
    limiter: Limiter,
    who: String,
}

impl Limiter {
    pub fn begin(&self, who: &str, limits: &Limits, now: Instant) -> Result<Slot, String> {
        let mut all = lock(&self.0);
        let state = all.entry(who.to_owned()).or_default();
        if state.pending {
            return Err("another request is already waiting for an answer".into());
        }
        if let Some(until) = state.paused_until {
            if now < until {
                return Err("paused after several denials".into());
            }
            state.paused_until = None;
        }
        let hour = Duration::from_secs(3600);
        while state.recent.front().is_some_and(|t| now.duration_since(*t) >= hour) {
            state.recent.pop_front();
        }
        if state.recent.len() >= limits.per_hour {
            return Err("too many requests in the last hour".into());
        }
        state.recent.push_back(now);
        state.pending = true;
        Ok(Slot { limiter: self.clone(), who: who.to_owned() })
    }

    pub fn approved(&self, who: &str) {
        if let Some(state) = lock(&self.0).get_mut(who) {
            state.denials = 0;
        }
    }

    pub fn denied(&self, who: &str, limits: &Limits, now: Instant) {
        if let Some(state) = lock(&self.0).get_mut(who) {
            state.denials = state.denials.saturating_add(1);
            if state.denials >= limits.denials {
                state.denials = 0;
                state.paused_until = now.checked_add(Duration::from_secs(limits.pause_seconds));
            }
        }
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        if let Some(state) = lock(&self.limiter.0).get_mut(&self.who) {
            state.pending = false;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMITS: Limits = Limits { per_hour: 3, denials: 2, pause_seconds: 300, command_seconds: 1 };

    #[test]
    fn one_pending_and_a_number_per_hour() {
        let (l, t) = (Limiter::default(), Instant::now());
        let first = l.begin("bot", &LIMITS, t).unwrap();
        assert!(l.begin("bot", &LIMITS, t).is_err());
        assert!(l.begin("other", &LIMITS, t).is_ok());
        drop(first);
        drop(l.begin("bot", &LIMITS, t).unwrap());
        drop(l.begin("bot", &LIMITS, t).unwrap());
        assert!(l.begin("bot", &LIMITS, t).is_err());
        assert!(l.begin("bot", &LIMITS, t + Duration::from_secs(3600)).is_ok());
    }

    #[test]
    fn denials_in_a_row_pause() {
        let (l, t) = (Limiter::default(), Instant::now());
        drop(l.begin("bot", &LIMITS, t).unwrap());
        l.denied("bot", &LIMITS, t);
        l.approved("bot");
        l.denied("bot", &LIMITS, t);
        drop(l.begin("bot", &LIMITS, t).unwrap());
        l.denied("bot", &LIMITS, t);
        assert!(l.begin("bot", &LIMITS, t).is_err());
        assert!(l.begin("bot", &LIMITS, t + Duration::from_secs(300)).is_ok());
    }
}
