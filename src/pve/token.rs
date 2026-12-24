//! The Proxmox API token an agent creates when it enrolls.
//!
//! The panel manages a node through the Proxmox API, which the agent forwards
//! its calls to, so the agent needs a token for it. Enrollment already runs as
//! root on that node, so Anchor creates the token with `pveum` and keeps it in
//! its own configuration. The token never leaves the host.
//!
//! Every token Anchor creates is `root@pam!convoy-anchor-<node>-<8 hex>`,
//! without privilege separation. Tokens live in `/etc/pve/user.cfg`, which
//! every node of a cluster shares, so the node's name is in the token's: it is
//! how one node's enrollment tells its own earlier tokens from the ones the
//! other nodes' agents are using right now. Only those, and the token the
//! previous configuration on this host held, are ever removed.

use std::{fmt, time::Duration};

use serde::Deserialize;
use tokio::process::Command;

use crate::{
    config::ProxmoxToken,
    error::{Error, Result},
    templates::{
        Cancel,
        command::{self, Stop},
    },
};

/// Absolute, like the report's paths: enrollment runs before there is a
/// configuration that could name it.
pub const PVEUM_PATH: &str = "/usr/sbin/pveum";

/// The user every token belongs to. `--privsep 0` gives the token this user's
/// permissions, which is what the panel needs to manage the node through it.
const USER: &str = "root@pam";

/// Only tokens whose name starts with this are ever removed.
const NAME_PREFIX: &str = "convoy-anchor-";

/// Adding a token is one write to the cluster filesystem and takes well under
/// a second on a healthy node. The runner kills `pveum` when this elapses, so a
/// hung `pveum` costs the token, not the enrollment.
const PVEUM_TIMEOUT: Duration = Duration::from_secs(30);

/// A token as `pveum` created it: the full id, `user@realm!name`, exactly as
/// `pveum` printed it, and the secret.
#[derive(Clone)]
pub struct ApiToken {
    pub id: String,
    pub secret: String,
    /// The short name, which is what `pveum user token remove` takes.
    name: String,
}

impl ApiToken {
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The token as the configuration keeps it.
    pub fn credential(&self) -> ProxmoxToken {
        ProxmoxToken {
            id: self.id.clone(),
            secret: self.secret.clone(),
        }
    }
}

/// The secret must not reach a log through `Debug`.
impl fmt::Debug for ApiToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ApiToken")
            .field("id", &self.id)
            .field("secret", &"<redacted>")
            .finish()
    }
}

/// Runs `pveum` with the given arguments and hands back its stdout.
///
/// A trait so the token logic can be tested against recorded `pveum` output
/// instead of a real node.
pub trait Pveum {
    async fn run(&self, args: &[&str]) -> Result<String>;
}

/// The real `pveum` on this node.
pub struct SystemPveum {
    program: String,
    timeout: Duration,
}

impl Default for SystemPveum {
    fn default() -> Self {
        Self {
            program: PVEUM_PATH.to_owned(),
            timeout: PVEUM_TIMEOUT,
        }
    }
}

impl Pveum for SystemPveum {
    async fn run(&self, args: &[&str]) -> Result<String> {
        let program = self.program.as_str();
        let mut invocation = Command::new(program);
        invocation.args(args);
        // Ctrl-C is for enrollment, which has to know what pveum did.
        invocation.process_group(0);

        // Nothing cancels this; the timeout does that job.
        let never = Cancel::never();
        let mut stdout = String::new();
        let outcome = tokio::time::timeout(
            self.timeout,
            command::run(program, invocation, &never, Stop::Kill, |line| {
                stdout.push_str(line);
                stdout.push('\n');
            }),
        )
        .await;

        match outcome {
            Ok(Ok(())) => Ok(stdout),
            // The runner speaks in template errors; this one is pveum's.
            Ok(Err(Error::Template(detail))) => Err(Error::Pveum(detail)),
            Ok(Err(other)) => Err(Error::Pveum(other.to_string())),
            Err(_) => Err(Error::Pveum(format!(
                "{program} {} did not finish within {} seconds",
                args.join(" "),
                self.timeout.as_secs()
            ))),
        }
    }
}

/// Creates a new token on `root@pam` for the agent to call the API with.
///
/// `node` is this node's Proxmox name, put in the token's so that a later
/// enrollment of this node can find it. Without one the token is named as
/// before, `convoy-anchor-<8 hex>`.
pub async fn mint(pveum: &impl Pveum, node: Option<&str>) -> Result<ApiToken> {
    let name = new_name(node);
    let stdout = pveum
        .run(&[
            "user",
            "token",
            "add",
            USER,
            &name,
            "--privsep",
            "0",
            "--output-format",
            "json",
        ])
        .await?;

    match parse_added(&stdout, &name) {
        Ok((id, secret)) => Ok(ApiToken { id, secret, name }),
        Err(error) => {
            // pveum exited cleanly, so the token exists, but without a secret
            // it is no use to anyone. Removing it is best-effort: a later
            // enrollment's cleanup removes it anyway.
            let _ = pveum.run(&["user", "token", "remove", USER, &name]).await;
            Err(error)
        }
    }
}

/// Removes a token no configuration ended up holding.
pub async fn revoke(pveum: &impl Pveum, token: &ApiToken) -> Result<()> {
    pveum
        .run(&["user", "token", "remove", USER, &token.name])
        .await
        .map(drop)
}

/// Removes the tokens earlier enrollments of this node left on `root@pam`,
/// once `current` is in the configuration.
///
/// That is the token `earlier` names, the full id the previous configuration
/// on this host held, and any `convoy-anchor-<node>-<8 hex>` token for this
/// node. Never another node's: the cluster shares one token list, and every
/// other node's agent is using its own token from it. A token from an
/// enrollment that failed before it wrote a configuration, under the old
/// naming, stays behind; removing it by name would mean guessing whose it is.
///
/// Returns what could not be done, for the caller to warn about: none of it
/// undoes an enrollment the panel accepted.
pub async fn retire_previous(
    pveum: &impl Pveum,
    current: &ApiToken,
    node: Option<&str>,
    earlier: Option<&str>,
) -> Vec<Error> {
    let earlier = earlier.and_then(earlier_name);
    if node.is_none() && earlier.is_none() {
        return Vec::new();
    }

    let listed = match pveum
        .run(&["user", "token", "list", USER, "--output-format", "json"])
        .await
        .and_then(|stdout| parse_listed(&stdout))
    {
        Ok(listed) => listed,
        Err(error) => {
            return vec![Error::Pveum(format!(
                "could not list the API tokens on {USER} to remove ones from earlier enrollments: {error}"
            ))];
        }
    };

    let mut failures = Vec::new();
    for name in previous(&listed, current.name(), node, earlier) {
        if let Err(error) = pveum.run(&["user", "token", "remove", USER, name]).await {
            failures.push(Error::Pveum(format!(
                "could not remove the API token {USER}!{name} from an earlier enrollment: {error}"
            )));
        }
    }

    failures
}

/// `convoy-anchor-`, this node's name where there is a usable one, and eight
/// random hex digits.
fn new_name(node: Option<&str>) -> String {
    let random = uuid::Uuid::new_v4().simple().to_string();

    match node.filter(|node| usable_node_name(node)) {
        Some(node) => format!("{NAME_PREFIX}{node}-{}", &random[..8]),
        None => format!("{NAME_PREFIX}{}", &random[..8]),
    }
}

/// A node name that can go in a token name: Proxmox allows letters, digits,
/// `.`, `-` and `_` there, and a node name is a host name.
fn usable_node_name(node: &str) -> bool {
    !node.is_empty()
        && node.len() <= 63
        && node
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_'))
}

/// The short name of the token a previous configuration held, if it is one
/// of Anchor's on `root@pam`.
fn earlier_name(id: &str) -> Option<&str> {
    id.strip_prefix(USER)
        .and_then(|rest| rest.strip_prefix('!'))
        .filter(|name| name.starts_with(NAME_PREFIX))
}

/// Whether `name` is `convoy-anchor-<node>-<8 hex>` for exactly this node.
///
/// Exactly eight hex digits after the node's name, so `pve1` does not claim
/// `pve1-b`'s tokens: what follows `convoy-anchor-pve1-` in one of those is
/// `b-` and eight more digits.
fn is_nodes_token(name: &str, node: &str) -> bool {
    name.strip_prefix(NAME_PREFIX)
        .and_then(|rest| rest.strip_prefix(node))
        .and_then(|rest| rest.strip_prefix('-'))
        .is_some_and(|random| {
            random.len() == 8
                && random
                    .chars()
                    .all(|c| c.is_ascii_digit() || matches!(c, 'a'..='f'))
        })
}

#[derive(Deserialize)]
struct Added {
    #[serde(rename = "full-tokenid")]
    full_tokenid: String,
    value: String,
}

/// The full token id and secret from `pveum user token add --output-format
/// json`.
fn parse_added(stdout: &str, name: &str) -> Result<(String, String)> {
    // serde's messages can quote the input, and this input holds the secret.
    let added: Added = serde_json::from_str(stdout.trim()).map_err(|_| {
        Error::Pveum(format!(
            "pveum did not print the token {USER}!{name} in the JSON form expected"
        ))
    })?;

    if !added.full_tokenid.ends_with(&format!("!{name}")) || added.value.is_empty() {
        return Err(Error::Pveum(format!(
            "pveum did not print the token {USER}!{name} in the JSON form expected"
        )));
    }

    Ok((added.full_tokenid, added.value))
}

#[derive(Deserialize)]
struct Listed {
    tokenid: String,
}

/// The short token names from `pveum user token list --output-format json`.
fn parse_listed(stdout: &str) -> Result<Vec<String>> {
    let stdout = stdout.trim();
    if stdout.is_empty() {
        return Ok(Vec::new());
    }

    serde_json::from_str::<Vec<Listed>>(stdout)
        .map(|listed| listed.into_iter().map(|token| token.tokenid).collect())
        .map_err(|error| Error::Pveum(format!("could not read pveum's token list: {error}")))
}

/// The listed tokens earlier enrollments of this node created, and never
/// the one just written to the configuration.
fn previous<'a>(
    listed: &'a [String],
    current: &str,
    node: Option<&str>,
    earlier: Option<&str>,
) -> Vec<&'a str> {
    listed
        .iter()
        .map(String::as_str)
        .filter(|name| *name != current)
        .filter(|name| {
            Some(*name) == earlier || node.is_some_and(|node| is_nodes_token(name, node))
        })
        .collect()
}

#[cfg(test)]
pub(crate) mod fake {
    use std::sync::Mutex;

    use super::*;

    /// Answers each `pveum` call with `respond`, and records the call.
    pub struct FakePveum<F> {
        respond: F,
        calls: Mutex<Vec<String>>,
    }

    impl<F: Fn(&[&str]) -> Result<String>> FakePveum<F> {
        pub fn new(respond: F) -> Self {
            Self {
                respond,
                calls: Mutex::new(Vec::new()),
            }
        }

        pub fn calls(&self) -> Vec<String> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl<F: Fn(&[&str]) -> Result<String>> Pveum for FakePveum<F> {
        async fn run(&self, args: &[&str]) -> Result<String> {
            self.calls.lock().unwrap().push(args.join(" "));
            (self.respond)(args)
        }
    }

    /// What `pveum user token add` printed on PVE 9.2 for the token named in
    /// `args`, with `secret` in place of the real one.
    pub fn added(args: &[&str], secret: &str) -> String {
        format!(
            r#"{{"full-tokenid":"root@pam!{}","info":{{"privsep":"0"}},"value":"{secret}"}}"#,
            args[4]
        )
    }
}

#[cfg(test)]
mod tests {
    use super::{fake::*, *};

    const SECRET: &str = "0b5fd8ae-6a3c-4f0e-9b1d-2c7e8f4a5d6b";

    /// Captured from `pveum user token add root@pam <name> --privsep 0
    /// --output-format json` on PVE 9.2.25, with the secret replaced.
    const ADDED: &str = r#"{"full-tokenid":"root@pam!convoy-anchor-test-fixture1","info":{"privsep":"0"},"value":"0b5fd8ae-6a3c-4f0e-9b1d-2c7e8f4a5d6b"}
"#;

    /// Captured from `pveum user token list root@pam --output-format json` on
    /// PVE 9.2.25. The entries in between stand in for tokens Anchor did not
    /// create; `comment` is only present when one was set.
    const LISTED: &str = r#"[{"comment":"Convoy panel","expire":0,"privsep":0,"tokenid":"convoy"},{"expire":0,"privsep":0,"tokenid":"convoy-anchor-test-fixture1"},{"comment":"backups","expire":0,"privsep":1,"tokenid":"pbs"},{"comment":"fixture two","expire":4102444800,"privsep":1,"tokenid":"convoy-anchor-test-fixture2"}]
"#;

    fn token(name: &str) -> ApiToken {
        ApiToken {
            id: format!("root@pam!{name}"),
            secret: SECRET.to_owned(),
            name: name.to_owned(),
        }
    }

    #[test]
    fn reads_the_id_and_secret_pveum_printed() {
        let (id, secret) = parse_added(ADDED, "convoy-anchor-test-fixture1").unwrap();

        assert_eq!(id, "root@pam!convoy-anchor-test-fixture1");
        assert_eq!(secret, SECRET);
    }

    #[test]
    fn refuses_output_for_a_different_token_or_without_a_secret() {
        assert!(parse_added(ADDED, "convoy-anchor-12345678").is_err());
        assert!(parse_added(r#"{"full-tokenid":"root@pam!a","value":""}"#, "a").is_err());
        assert!(parse_added("", "a").is_err());
    }

    #[test]
    fn keeps_the_secret_out_of_parse_errors() {
        let error = parse_added(ADDED, "convoy-anchor-12345678").unwrap_err();
        assert!(!error.to_string().contains(SECRET), "{error}");

        // A shape serde would describe by quoting the value it choked on.
        let malformed = format!(r#"{{"full-tokenid":"root@pam!a","value":["{SECRET}"]}}"#);
        let error = parse_added(&malformed, "a").unwrap_err();
        assert!(!error.to_string().contains(SECRET), "{error}");
    }

    #[test]
    fn reads_the_short_names_from_the_token_list() {
        assert_eq!(
            parse_listed(LISTED).unwrap(),
            [
                "convoy",
                "convoy-anchor-test-fixture1",
                "pbs",
                "convoy-anchor-test-fixture2"
            ]
        );
        assert!(parse_listed("[]").unwrap().is_empty());
        assert!(parse_listed("").unwrap().is_empty());
        assert!(parse_listed("not json").is_err());
    }

    #[test]
    fn selects_only_this_nodes_tokens_and_the_one_it_held() {
        let listed: Vec<String> = [
            "convoy",
            "convoy-anchor-1a2b3c4d",
            "convoy-anchor-deadbeef",
            "convoy-anchor-pve1-0a1b2c3d",
            "convoy-anchor-pve1-b-0a1b2c3d",
            "convoy-anchor-pve2-0a1b2c3d",
            "convoy-anchor-pve1-0A1B2C3D",
            "convoy-anchor-pve1-0a1b2c3d4",
            "convoy-anchor-pve1-cafef00d",
            "Convoy-Anchor-0badf00d",
            "my-convoy-anchor-token",
            "convoy-anchor",
            "pbs",
        ]
        .map(str::to_owned)
        .to_vec();

        assert_eq!(
            previous(
                &listed,
                "convoy-anchor-pve1-cafef00d",
                Some("pve1"),
                Some("convoy-anchor-1a2b3c4d")
            ),
            ["convoy-anchor-1a2b3c4d", "convoy-anchor-pve1-0a1b2c3d"]
        );
        // Another node's agent is using `convoy-anchor-deadbeef` right now.
        assert!(previous(&listed, "convoy-anchor-pve1-cafef00d", None, None).is_empty());
    }

    #[test]
    fn only_removes_an_earlier_token_that_is_anchors_on_root() {
        assert_eq!(
            earlier_name("root@pam!convoy-anchor-1a2b3c4d"),
            Some("convoy-anchor-1a2b3c4d")
        );
        assert_eq!(earlier_name("root@pam!convoy"), None);
        assert_eq!(earlier_name("admin@pve!convoy-anchor-1a2b3c4d"), None);
        assert_eq!(earlier_name("root@pam"), None);
    }

    #[test]
    fn names_a_token_with_the_node_and_eight_hex_digits() {
        let name = new_name(Some("pve1"));
        let random = name.strip_prefix("convoy-anchor-pve1-").unwrap();

        assert_eq!(random.len(), 8);
        assert!(is_nodes_token(&name, "pve1"), "{name}");
        assert_ne!(new_name(Some("pve1")), name);
    }

    #[test]
    fn leaves_out_a_node_name_a_token_cannot_carry() {
        for node in [None, Some(""), Some("pve 1"), Some("pve!1")] {
            let name = new_name(node);
            let random = name.strip_prefix(NAME_PREFIX).unwrap();

            assert_eq!(random.len(), 8, "{name}");
            assert!(random.chars().all(|c| c.is_ascii_hexdigit()), "{name}");
        }
    }

    #[test]
    fn keeps_the_id_and_secret_and_debugs_without_the_secret() {
        let token = token("convoy-anchor-1a2b3c4d");
        let credential = token.credential();

        assert_eq!(credential.id, "root@pam!convoy-anchor-1a2b3c4d");
        assert_eq!(credential.secret, SECRET);
        assert_eq!(
            credential.authorization(),
            format!("PVEAPIToken=root@pam!convoy-anchor-1a2b3c4d={SECRET}")
        );
        assert!(!format!("{token:?}").contains(SECRET));
        assert!(!format!("{credential:?}").contains(SECRET));
    }

    #[tokio::test]
    async fn mints_a_token_without_privilege_separation() {
        let pveum = FakePveum::new(|args: &[&str]| Ok(added(args, SECRET)));

        let token = mint(&pveum, Some("pve1")).await.unwrap();

        assert!(token.name().starts_with("convoy-anchor-pve1-"));
        assert_eq!(token.id, format!("root@pam!{}", token.name()));
        assert_eq!(token.secret, SECRET);
        assert_eq!(
            pveum.calls(),
            [format!(
                "user token add root@pam {} --privsep 0 --output-format json",
                token.name()
            )]
        );
    }

    #[tokio::test]
    async fn removes_a_minted_token_it_cannot_read_back() {
        let pveum = FakePveum::new(|args: &[&str]| match args[2] {
            "add" => Ok("Use of uninitialized value\n".to_owned()),
            _ => Ok(String::new()),
        });

        assert!(mint(&pveum, None).await.is_err());

        let calls = pveum.calls();
        let name = calls[0].split(' ').nth(4).unwrap();
        assert_eq!(calls[1], format!("user token remove root@pam {name}"));
    }

    #[tokio::test]
    async fn does_not_try_to_remove_a_token_pveum_failed_to_add() {
        let pveum = FakePveum::new(|_: &[&str]| Err(Error::Pveum("pveum failed".into())));

        assert!(mint(&pveum, None).await.is_err());
        assert_eq!(pveum.calls().len(), 1);
    }

    #[tokio::test]
    async fn retires_only_the_token_this_host_held_before() {
        let pveum = FakePveum::new(|args: &[&str]| match args[2] {
            "list" => Ok(LISTED.to_owned()),
            _ => Ok(String::new()),
        });

        let failures = retire_previous(
            &pveum,
            &token("convoy-anchor-pve1-cafef00d"),
            Some("pve1"),
            Some("root@pam!convoy-anchor-test-fixture1"),
        )
        .await;

        assert!(failures.is_empty());
        assert_eq!(
            pveum.calls(),
            [
                "user token list root@pam --output-format json",
                "user token remove root@pam convoy-anchor-test-fixture1",
            ]
        );
    }

    /// The token list is the cluster's. Enrolling one node must not take the
    /// token another node's agent is using.
    #[tokio::test]
    async fn leaves_the_other_nodes_tokens_alone() {
        let pveum = FakePveum::new(|args: &[&str]| {
            match args[2] {
            "list" => Ok(r#"[{"tokenid":"convoy-anchor-pve2-aaaaaaaa"},{"tokenid":"convoy-anchor-bbbbbbbb"},{"tokenid":"convoy-anchor-pve1-cccccccc"}]"#.to_owned()),
            _ => Ok(String::new()),
        }
        });

        let failures = retire_previous(
            &pveum,
            &token("convoy-anchor-pve1-dddddddd"),
            Some("pve1"),
            None,
        )
        .await;

        assert!(failures.is_empty());
        assert_eq!(
            pveum.calls(),
            [
                "user token list root@pam --output-format json",
                "user token remove root@pam convoy-anchor-pve1-cccccccc",
            ]
        );
    }

    #[tokio::test]
    async fn asks_nothing_without_a_node_or_an_earlier_token() {
        let pveum = FakePveum::new(|_: &[&str]| Ok(LISTED.to_owned()));

        let failures = retire_previous(&pveum, &token("convoy-anchor-cccccccc"), None, None).await;

        assert!(failures.is_empty());
        assert!(pveum.calls().is_empty());
    }

    #[tokio::test]
    async fn carries_on_past_a_token_it_could_not_remove() {
        let pveum = FakePveum::new(|args: &[&str]| {
            match (args[2], args[4]) {
            ("list", _) => Ok(
                r#"[{"tokenid":"convoy-anchor-pve1-aaaaaaaa"},{"tokenid":"convoy-anchor-pve1-bbbbbbbb"}]"#
                    .to_owned(),
            ),
            ("remove", "convoy-anchor-pve1-aaaaaaaa") => Err(Error::Pveum("no such token".into())),
            _ => Ok(String::new()),
        }
        });

        let failures = retire_previous(
            &pveum,
            &token("convoy-anchor-pve1-cccccccc"),
            Some("pve1"),
            None,
        )
        .await;

        assert_eq!(failures.len(), 1);
        assert!(
            failures[0]
                .to_string()
                .contains("root@pam!convoy-anchor-pve1-aaaaaaaa")
        );
        assert_eq!(
            pveum.calls().last().unwrap(),
            "user token remove root@pam convoy-anchor-pve1-bbbbbbbb"
        );
    }

    #[tokio::test]
    async fn removes_nothing_when_the_list_cannot_be_read() {
        let pveum = FakePveum::new(|_: &[&str]| Err(Error::Pveum("pveum failed".into())));

        let failures = retire_previous(
            &pveum,
            &token("convoy-anchor-pve1-cccccccc"),
            Some("pve1"),
            None,
        )
        .await;

        assert_eq!(failures.len(), 1);
        assert_eq!(pveum.calls().len(), 1);
    }

    async fn script(dir: &std::path::Path, body: &str) -> String {
        use std::os::unix::fs::PermissionsExt;

        let path = dir.join("pveum");
        tokio::fs::write(&path, format!("#!/bin/sh\n{body}\n"))
            .await
            .unwrap();
        tokio::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
            .await
            .unwrap();

        path.display().to_string()
    }

    #[tokio::test]
    async fn gives_up_on_a_pveum_that_never_finishes() {
        let dir = tempfile::tempdir().unwrap();
        let pveum = SystemPveum {
            program: script(dir.path(), "exec sleep 120").await,
            timeout: Duration::from_millis(200),
        };

        let outcome = tokio::time::timeout(Duration::from_secs(20), pveum.run(&["user"]))
            .await
            .expect("the runner's own timeout must fire first");

        let error = outcome.unwrap_err();
        assert!(error.to_string().contains("did not finish"), "{error}");
    }

    #[tokio::test]
    async fn names_the_reason_pveum_could_not_run() {
        let dir = tempfile::tempdir().unwrap();

        let missing = SystemPveum {
            program: dir.path().join("pveum").display().to_string(),
            timeout: PVEUM_TIMEOUT,
        };
        let error = missing.run(&["user"]).await.unwrap_err();
        assert!(error.to_string().contains("could not execute"), "{error}");

        let failing = SystemPveum {
            program: script(dir.path(), "echo 'no quorum' >&2\nexit 255").await,
            timeout: PVEUM_TIMEOUT,
        };
        let error = failing.run(&["user"]).await.unwrap_err();
        assert!(error.to_string().contains("no quorum"), "{error}");
    }

    #[tokio::test]
    async fn hands_back_what_pveum_printed() {
        let dir = tempfile::tempdir().unwrap();
        let pveum = SystemPveum {
            program: script(dir.path(), "echo '[]'").await,
            timeout: PVEUM_TIMEOUT,
        };

        assert_eq!(pveum.run(&["user"]).await.unwrap(), "[]\n");
    }
}
