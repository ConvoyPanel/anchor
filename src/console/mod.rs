mod agent;
mod relay;

use std::time::Duration;

use tokio::time::{MissedTickBehavior, interval};

pub use agent::serve as serve_agent;
pub use relay::serve as serve_relay;

/// The longest a console session lasts. Its token is checked only when it
/// opens, so without a limit a user who lost access to a server, or was
/// removed altogether, kept any console they still had open.
pub const MAX_SESSION: Duration = Duration::from_secs(12 * 60 * 60);

fn heartbeat() -> tokio::time::Interval {
    let mut interval = interval(Duration::from_secs(30));
    interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
    interval
}
