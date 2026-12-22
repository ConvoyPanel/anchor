mod agent;
mod relay;
mod sessions;

use std::time::Duration;

use tokio::time::{MissedTickBehavior, interval};

pub use agent::serve as serve_agent;
pub use relay::serve as serve_relay;
pub use sessions::{OpenSession, Sessions};

/// The longest a console session lasts. Its token is checked only when it
/// opens. The panel closes the consoles of a user who signs out or loses a
/// server (see [`Sessions`]), and this limit is for when it can't: a panel from
/// before it did, or one that can't reach the agent.
pub const MAX_SESSION: Duration = Duration::from_secs(12 * 60 * 60);

fn heartbeat() -> tokio::time::Interval {
    let mut interval = interval(Duration::from_secs(30));
    interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
    interval
}
