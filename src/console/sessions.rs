//! The consoles open on this agent, so the panel can end them.
//!
//! A console's token is checked once, when it opens, and only the panel knows
//! when the user behind it signs out or loses the server. It then asks for the
//! consoles that no longer should be open to be closed.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use tokio::sync::Notify;

use crate::{
    error::{Error, Result},
    protocol::{ConsoleClose, SessionClaims, now},
};

/// How long a close also refuses tokens minted before it. The panel mints
/// console tokens that last a minute, so by then none is left.
const REFUSE_FOR: u64 = 10 * 60;

/// Whose console it is, from its token.
#[derive(Debug)]
struct Holder {
    subject: String,
    session: Option<String>,
    vm_id: u32,
    issued_at: f64,
}

/// Which consoles a close ends: every one that matches all of what the panel
/// named and whose token was minted by `before`, on the panel's clock.
#[derive(Debug)]
struct Closing {
    subject: Option<String>,
    session: Option<String>,
    vm_id: Option<u32>,
    before: f64,
    forget_at: u64,
}

impl Closing {
    fn covers(&self, holder: &Holder) -> bool {
        holder.issued_at <= self.before
            && self
                .subject
                .as_ref()
                .is_none_or(|subject| *subject == holder.subject)
            && self
                .session
                .as_ref()
                .is_none_or(|session| Some(session) == holder.session.as_ref())
            && self.vm_id.is_none_or(|vm_id| vm_id == holder.vm_id)
    }
}

#[derive(Debug, Default)]
struct State {
    next: u64,
    open: HashMap<u64, (Holder, Arc<Notify>)>,
    /// Kept a while, for a token that was minted before the close and has not
    /// been used yet.
    closings: Vec<Closing>,
}

#[derive(Clone, Debug, Default)]
pub struct Sessions(Arc<Mutex<State>>);

impl Sessions {
    /// Count a console as open for as long as the result is held, unless the
    /// panel has already closed what its token was for.
    pub fn open(&self, claims: &SessionClaims) -> Result<OpenSession> {
        let holder = Holder {
            subject: claims.sub.clone(),
            session: claims.session.clone(),
            vm_id: claims.console.vm_id(),
            issued_at: claims.iat,
        };
        let now = now();
        let closed = Arc::new(Notify::new());

        let mut state = self.0.lock().expect("console sessions lock");
        state.closings.retain(|closing| closing.forget_at > now);
        if state.closings.iter().any(|closing| closing.covers(&holder)) {
            return Err(Error::InvalidSession);
        }
        let id = state.next;
        state.next += 1;
        state.open.insert(id, (holder, Arc::clone(&closed)));

        Ok(OpenSession {
            id,
            closed,
            sessions: self.clone(),
        })
    }

    /// End the consoles `close` names, and return how many there were.
    /// `issued_at` is the close token's own `iat`.
    pub fn close(&self, close: ConsoleClose, issued_at: f64) -> Result<usize> {
        if close.subject.is_none() && close.session.is_none() && close.vm_id.is_none() {
            return Err(Error::InvalidConsoleClose);
        }

        let now = now();
        let closing = Closing {
            subject: close.subject,
            session: close.session,
            vm_id: close.vm_id,
            // Never past the request itself: a console opened after the panel
            // asked is not one it meant.
            before: close
                .before
                .map_or(issued_at, |before| before.min(issued_at)),
            forget_at: now + REFUSE_FOR,
        };

        let mut state = self.0.lock().expect("console sessions lock");
        state.closings.retain(|closing| closing.forget_at > now);
        let mut closed = 0;
        for (holder, notify) in state.open.values() {
            if closing.covers(holder) {
                notify.notify_one();
                closed += 1;
            }
        }
        state.closings.push(closing);

        Ok(closed)
    }
}

/// One open console. Dropping it takes it off the list.
#[derive(Debug)]
pub struct OpenSession {
    id: u64,
    closed: Arc<Notify>,
    sessions: Sessions,
}

impl OpenSession {
    /// Resolves once the panel has closed this console.
    pub async fn closed(&self) {
        self.closed.notified().await;
    }
}

impl Drop for OpenSession {
    fn drop(&mut self) {
        self.sessions
            .0
            .lock()
            .expect("console sessions lock")
            .open
            .remove(&self.id);
    }
}

#[cfg(test)]
mod tests {
    use futures_util::FutureExt;

    use super::*;
    use crate::protocol::{Audience, ConsoleTarget, PROTOCOL_MAX};

    fn claims(subject: &str, session: Option<&str>, vm_id: u32, iat: f64) -> SessionClaims {
        SessionClaims {
            iss: "https://panel.example.com".into(),
            sub: subject.into(),
            aud: Audience::One("anchor_1".into()),
            exp: iat + 60.0,
            iat,
            jti: "session_1".into(),
            protocol: PROTOCOL_MAX,
            console: ConsoleTarget::QemuTerminal { vm_id },
            session: session.map(str::to_owned),
            relay: None,
        }
    }

    fn close(subject: Option<&str>, session: Option<&str>, vm_id: Option<u32>) -> ConsoleClose {
        ConsoleClose {
            subject: subject.map(str::to_owned),
            session: session.map(str::to_owned),
            vm_id,
            before: None,
        }
    }

    #[test]
    fn closes_only_the_consoles_that_match_everything_named() {
        let cases = [
            // A user removed from one server.
            (close(Some("ada"), None, Some(100)), vec![0, 1]),
            // One sign-in ended.
            (close(None, Some("laptop"), None), vec![0, 2]),
            // A server suspended.
            (close(None, None, Some(100)), vec![0, 1, 3]),
            // A user suspended.
            (close(Some("ada"), None, None), vec![0, 1, 2]),
            (close(Some("nobody"), None, None), vec![]),
        ];

        for (request, expected) in cases {
            let sessions = Sessions::default();
            let open = [
                claims("ada", Some("laptop"), 100, 10.0),
                claims("ada", Some("phone"), 100, 10.0),
                claims("ada", Some("laptop"), 200, 10.0),
                // From a panel that names no sign-in.
                claims("grace", None, 100, 10.0),
            ]
            .map(|claims| sessions.open(&claims).unwrap());

            let described = format!("{request:?}");
            assert_eq!(sessions.close(request, 20.0).unwrap(), expected.len());
            let closed: Vec<_> = open
                .iter()
                .enumerate()
                .filter(|(_, session)| session.closed().now_or_never().is_some())
                .map(|(index, _)| index)
                .collect();
            assert_eq!(closed, expected, "{described}");
        }
    }

    /// The panel minted the token, the user signed out, and only then did the
    /// browser connect.
    #[test]
    fn refuses_a_token_minted_before_the_close() {
        let sessions = Sessions::default();
        sessions
            .close(close(Some("ada"), None, None), 20.5)
            .unwrap();

        assert!(matches!(
            sessions.open(&claims("ada", None, 100, 20.0)),
            Err(Error::InvalidSession)
        ));
        // Signed in again since.
        assert!(sessions.open(&claims("ada", None, 100, 21.0)).is_ok());
        assert!(sessions.open(&claims("grace", None, 100, 20.0)).is_ok());
    }

    /// A close the panel had to retry must not end what was opened since.
    #[test]
    fn leaves_consoles_opened_after_the_time_named() {
        let sessions = Sessions::default();
        let _early = sessions.open(&claims("ada", None, 100, 10.0)).unwrap();
        let late = sessions.open(&claims("ada", None, 100, 30.0)).unwrap();
        let mut retried = close(Some("ada"), None, None);
        retried.before = Some(20.0);

        assert_eq!(sessions.close(retried, 60.0).unwrap(), 1);
        assert!(late.closed().now_or_never().is_none());

        // Nor may it name a time that hasn't come yet.
        let mut future = close(Some("ada"), None, None);
        future.before = Some(1e12);
        sessions.close(future, 60.0).unwrap();
        assert!(sessions.open(&claims("ada", None, 100, 61.0)).is_ok());
    }

    #[test]
    fn refuses_a_close_that_names_nothing() {
        let sessions = Sessions::default();
        let open = sessions.open(&claims("ada", None, 100, 10.0)).unwrap();

        assert!(matches!(
            sessions.close(close(None, None, None), 20.0),
            Err(Error::InvalidConsoleClose)
        ));
        assert!(open.closed().now_or_never().is_none());
    }

    #[test]
    fn forgets_a_console_that_ended() {
        let sessions = Sessions::default();
        drop(sessions.open(&claims("ada", None, 100, 10.0)).unwrap());

        assert_eq!(
            sessions
                .close(close(Some("ada"), None, None), 20.0)
                .unwrap(),
            0
        );
    }
}
