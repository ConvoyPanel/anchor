//! What this process knows of its connection to the panel, for `anchor status`
//! and for a journal that says when that changes.

use std::{
    sync::Mutex,
    time::{Duration, Instant},
};

/// How often the journal repeats a failure that hasn't changed. Heartbeats go
/// out every minute, and an outage can last for days.
const REPEAT_AFTER: Duration = Duration::from_secs(60 * 60);

#[derive(Default)]
pub struct Contact(Mutex<State>);

#[derive(Clone, Debug, Default)]
struct State {
    /// When the panel last took a heartbeat.
    answered: Option<Instant>,
    /// Why the last one failed, and when the journal last said so.
    failure: Option<(String, Instant)>,
    /// Why the panel's last settings aren't in effect.
    settings: Option<String>,
    /// Whether answers are checked with a pinned panel key.
    pinned: bool,
}

/// A copy of what is known, to report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snapshot {
    /// How long ago the panel last took a heartbeat.
    pub answered: Option<Duration>,
    /// Why the last heartbeat failed, if it did.
    pub error: Option<String>,
    pub settings: Option<String>,
    pub pinned: bool,
}

/// What a heartbeat that went through means for the journal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum News {
    /// The first since Anchor started.
    First,
    /// The first after a failure.
    Again,
    None,
}

impl Contact {
    pub fn answered(&self) -> News {
        let mut state = self.0.lock().expect("contact lock");
        let news = match (state.answered.replace(Instant::now()), &state.failure) {
            (None, _) => News::First,
            (Some(_), Some(_)) => News::Again,
            (Some(_), None) => News::None,
        };
        state.failure = None;

        news
    }

    /// Returns whether the journal should say so: not the same thing every
    /// minute.
    pub fn failed(&self, error: String) -> bool {
        let mut state = self.0.lock().expect("contact lock");
        let known = state
            .failure
            .as_ref()
            .is_some_and(|(last, logged)| *last == error && logged.elapsed() < REPEAT_AFTER);
        if !known {
            state.failure = Some((error, Instant::now()));
        }

        !known
    }

    pub fn settings(&self, error: Option<String>, pinned: bool) {
        let mut state = self.0.lock().expect("contact lock");
        state.settings = error;
        state.pinned = pinned;
    }

    pub fn snapshot(&self) -> Snapshot {
        let state = self.0.lock().expect("contact lock").clone();

        Snapshot {
            answered: state.answered.map(|at| at.elapsed()),
            error: state.failure.map(|(error, _)| error),
            settings: state.settings,
            pinned: state.pinned,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn says_what_changed_and_nothing_twice() {
        let contact = Contact::default();
        assert_eq!(contact.snapshot().answered, None);

        assert!(contact.failed("connection refused".into()));
        assert!(!contact.failed("connection refused".into()));
        assert!(contact.failed("HTTP 502".into()));
        assert_eq!(contact.snapshot().error.as_deref(), Some("HTTP 502"));

        assert_eq!(contact.answered(), News::First);
        assert_eq!(contact.snapshot().error, None);
        assert_eq!(contact.answered(), News::None);
        contact.failed("HTTP 502".into());
        assert!(contact.snapshot().answered.is_some());
        assert_eq!(contact.answered(), News::Again);
    }
}
