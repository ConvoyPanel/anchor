//! Heartbeats the panel asks for, instead of waiting for the next one.

use tokio::sync::{mpsc, oneshot};
use url::Url;

use super::settings::Rejection;
use crate::{Error, Result};

/// One request for a heartbeat, on its way to the heartbeat task.
pub struct Request {
    /// The address to send it to, when that isn't the one in effect.
    pub panel_url: Option<Url>,
    pub answer: oneshot::Sender<Result<Settled>>,
}

/// The settings in effect after a heartbeat the panel asked for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settled {
    pub revision: Option<String>,
    pub error: Option<Rejection>,
    /// The settings that came with the reply need a restart, which has begun.
    pub restarting: bool,
}

/// The way from the API to the heartbeat task, which owns the settings.
#[derive(Clone)]
pub struct CheckIns(mpsc::Sender<Request>);

impl CheckIns {
    /// The panel sends one at a time. More than a few waiting means the
    /// heartbeat is stuck, and another won't help.
    const WAITING: usize = 4;

    pub fn channel() -> (Self, mpsc::Receiver<Request>) {
        let (sender, receiver) = mpsc::channel(Self::WAITING);
        (Self(sender), receiver)
    }

    /// Send a heartbeat now, and wait for what came of it.
    pub async fn request(&self, panel_url: Option<Url>) -> Result<Settled> {
        let busy = || Error::CheckIn("Anchor is still busy with another check-in".into());
        let (answer, answered) = oneshot::channel();
        self.0
            .try_send(Request { panel_url, answer })
            .map_err(|_| busy())?;

        answered.await.map_err(|_| busy())?
    }
}
