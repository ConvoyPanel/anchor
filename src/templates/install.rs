use std::{
    error::Error as _,
    io::SeekFrom,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use futures_util::StreamExt;
use reqwest::{
    StatusCode,
    dns::{Addrs, Name, Resolve, Resolving},
    header::{CONTENT_RANGE, ETAG, HeaderValue, IF_RANGE, RANGE},
};
use sha2::{Digest, Sha256};
use tokio::{
    io::{AsyncSeekExt, AsyncWriteExt},
    process::Command,
};

use super::{
    Cancel, JobStatus, Jobs,
    command::{Stop, run as run_command},
    space::{readable, space},
    unfinished::Unfinished,
    vmid,
};
use crate::{Error, Result, addresses, protocol::InstallSpec, tls};

/// How many times a download is re-attempted before the job fails. Artifacts
/// are gigabytes over a CDN; a single dropped connection should not cost the
/// admin a re-import.
const DOWNLOAD_ATTEMPTS: u32 = 3;

/// How long a download may go without receiving a byte before the attempt is
/// abandoned and retried. A server that keeps the connection open and sends
/// nothing would otherwise hold the job, and its concurrency permit, forever.
const READ_TIMEOUT: Duration = Duration::from_secs(120);

const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

pub async fn run(jobs: &Jobs, id: &str, spec: &InstallSpec, cancel: &Cancel) -> Result<()> {
    validate(spec)?;
    let source = Source::new(addresses::own().await);
    source.check(&spec.url)?;

    // Fail before the download, not after it. A VMID that is already taken is
    // the common conflict, and finding out at `qmrestore` time means having
    // spent several gigabytes of transfer to learn it.
    ensure_vmid_available(jobs, spec).await?;

    let dir = PathBuf::from(&jobs.config().agent.template_temp_dir).join(id);
    tokio::fs::create_dir_all(&dir).await?;

    // `qmrestore` sniffs the archive format from the file name, so keep the
    // vzdump naming convention coport established rather than inventing one.
    let archive = dir.join(format!(
        "vzdump-qemu-{}-1970_01_01-00_00_00.vma.zst",
        spec.vmid
    ));

    let outcome = install(jobs, id, spec, cancel, &source, &archive).await;

    // The artifact is worthless once restored and enormous while it is not, so
    // it goes whatever happened — including a cancellation part-way through.
    if let Err(error) = tokio::fs::remove_dir_all(&dir).await {
        tracing::warn!(job = id, %error, "could not remove template scratch directory");
    }

    outcome
}

async fn install(
    jobs: &Jobs,
    id: &str,
    spec: &InstallSpec,
    cancel: &Cancel,
    source: &Source,
    archive: &Path,
) -> Result<()> {
    jobs.advance(id, JobStatus::Downloading);
    let digest = download(jobs, id, spec, cancel, source, archive).await?;

    // Hashing happens in the download loop, so verification is a comparison
    // rather than a second full read of a multi-gigabyte file.
    jobs.advance(id, JobStatus::Verifying);
    if !digest.eq_ignore_ascii_case(&spec.sha256) {
        return Err(Error::Template(format!(
            "checksum mismatch for {}: expected {}, got {digest}",
            spec.name, spec.sha256
        )));
    }

    cancel.check()?;
    jobs.advance(id, JobStatus::Restoring);
    if spec.overwrite {
        destroy_existing(jobs, spec, cancel).await?;
    }
    restore(jobs, id, spec, cancel, archive).await
}

/// Restore the archive and, for an import, make the guest a template.
///
/// The VMID is free when this starts: it was checked before the download, or
/// freed by `destroy_existing`. So a guest there after a step fails is the one
/// this restore made, and it is removed. A `qmrestore` that fails or is
/// canceled leaves a stub config behind, and a canceled `qm template` a guest
/// that is not quite a template. Either would hold the VMID against the
/// panel's next attempt, which may only overwrite a template. [`Unfinished`]
/// does the same after a crash, when this never gets that far.
async fn restore(
    jobs: &Jobs,
    id: &str,
    spec: &InstallSpec,
    cancel: &Cancel,
    archive: &Path,
) -> Result<()> {
    let guest = Path::new(&jobs.config().agent.qemu_config_dir).join(format!("{}.conf", spec.vmid));
    let free = !tokio::fs::try_exists(&guest).await.unwrap_or(true);

    let unfinished = if free {
        Unfinished::record(&jobs.config().agent, id, spec).await
    } else {
        None
    };

    let outcome = restore_and_finalize(jobs, id, spec, cancel, archive).await;
    if let Err(error) = &outcome
        // Another guest took the VMID in the moment between the check and
        // `qmrestore`, which refused it. That guest is not ours to remove.
        && free
        && !error.to_string().contains("already exists")
        && tokio::fs::try_exists(&guest).await.unwrap_or(false)
    {
        remove_failed_guest(jobs, spec.vmid).await;
    }
    if let Some(unfinished) = unfinished {
        unfinished.finish().await;
    }

    outcome
}

async fn remove_failed_guest(jobs: &Jobs, vmid: u32) {
    tracing::info!(vmid, "removing the guest a failed restore left behind");
    // Not under the job's cancel: a canceled job is when this is needed most.
    let removed = qm(
        jobs,
        &["destroy", &vmid.to_string(), "--skiplock", "1"],
        &Cancel::never(),
    )
    .await;
    if let Err(error) = removed {
        tracing::warn!(vmid, %error, "could not remove the guest a failed restore left behind");
    }
}

async fn restore_and_finalize(
    jobs: &Jobs,
    id: &str,
    spec: &InstallSpec,
    cancel: &Cancel,
    archive: &Path,
) -> Result<()> {
    qmrestore(jobs, id, spec, cancel, archive).await?;

    // Cofoundry vzdumps a stopped VM, not a template -- coport's users clone by
    // hand so it never mattered there. Convoy only offers guests that report
    // `template: 1`, so without this an import would appear to succeed and then
    // be invisible in the panel.
    //
    // A migration restores the tenant's own guest and must NOT do this: a
    // templated guest cannot be started, so the migration would report success
    // and leave the customer with a machine that will not boot.
    if !spec.finalize_as_template {
        return Ok(());
    }

    cancel.check()?;
    jobs.advance(id, JobStatus::Finalizing);
    qm(jobs, &["template", &spec.vmid.to_string()], cancel).await
}

fn validate(spec: &InstallSpec) -> Result<()> {
    let url = url::Url::parse(&spec.url)
        .map_err(|error| Error::Template(format!("invalid template url: {error}")))?;

    // Plain HTTP is allowed: the checksum arrives inside a token the panel
    // signed, so a tampered transfer fails verification regardless of
    // transport, and self-hosted mirrors on a LAN are a real case. Anything
    // that is not an HTTP fetch is not.
    if !matches!(url.scheme(), "http" | "https") {
        return Err(Error::Template(format!(
            "template url must be http or https, got {}",
            url.scheme()
        )));
    }

    if spec.sha256.len() != 64 || !spec.sha256.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(Error::Template(
            "template sha256 must be 64 hex characters".into(),
        ));
    }

    Ok(())
}

/// Where a download may come from.
///
/// The URL is inside a token the panel signed, but Anchor fetches it as root
/// from inside the node's network. So it must not lead to a service that
/// trusts this node because of where the request comes from: one on the node
/// itself, or a cloud's metadata service, which is on a link-local address.
/// Private and VPN addresses are fine. That is where most source nodes are.
#[derive(Clone, Debug)]
struct Source {
    /// This node's own addresses.
    own: Arc<[IpAddr]>,
}

impl Source {
    fn new(own: Vec<IpAddr>) -> Self {
        Self { own: own.into() }
    }

    /// Refuse a URL that names such an address. One that names a host is
    /// checked where it is resolved.
    fn check(&self, url: &str) -> Result<()> {
        let address = match url::Url::parse(url).ok().as_ref().and_then(url::Url::host) {
            Some(url::Host::Ipv4(address)) => IpAddr::V4(address),
            Some(url::Host::Ipv6(address)) => IpAddr::V6(address),
            _ => return Ok(()),
        };

        match self.refusal(address) {
            Some(reason) => Err(Error::Download(format!(
                "Anchor doesn't download from {address}: {reason}"
            ))),
            None => Ok(()),
        }
    }

    fn refusal(&self, address: IpAddr) -> Option<&'static str> {
        let address = address.to_canonical();
        let special = match address {
            IpAddr::V4(address) => {
                address.is_loopback()
                    || address.is_link_local()
                    || address.is_multicast()
                    || address.is_broadcast()
                    || address.octets()[0] == 0
            }
            IpAddr::V6(address) => {
                address.is_loopback()
                    || address.is_unspecified()
                    || address.is_unicast_link_local()
                    || address.is_multicast()
            }
        };

        if special {
            Some("it is a loopback, link-local or multicast address")
        } else if self.own.contains(&address) {
            Some("it is this node's own address")
        } else {
            None
        }
    }
}

/// Resolves a download's host, leaving out the addresses [`Source`] refuses.
/// Done here rather than before the request, so that the address checked is the
/// one connected to.
impl Resolve for Source {
    fn resolve(&self, name: Name) -> Resolving {
        let source = self.clone();
        Box::pin(async move {
            let host = name.as_str();
            let mut refused = None;
            let mut allowed: Vec<SocketAddr> = Vec::new();
            for address in tokio::net::lookup_host((host, 0)).await? {
                match source.refusal(address.ip()) {
                    Some(reason) => refused = Some((address.ip(), reason)),
                    None => allowed.push(address),
                }
            }

            match refused {
                Some((address, reason)) if allowed.is_empty() => {
                    Err(format!("{host} leads to {address}, and {reason}").into())
                }
                _ => Ok(Box::new(allowed.into_iter()) as Addrs),
            }
        })
    }
}

async fn ensure_vmid_available(jobs: &Jobs, spec: &InstallSpec) -> Result<()> {
    if spec.overwrite {
        return Ok(());
    }

    if vmid::taken(&jobs.config().agent.pve_dir)
        .await?
        .contains(&spec.vmid)
    {
        return Err(Error::Template(format!(
            "VMID {} is already in use on this cluster",
            spec.vmid
        )));
    }

    Ok(())
}

/// What a download has written so far, carried from one attempt to the next
/// so a retry can pick up where the last one stopped.
struct Partial {
    /// Bytes both written to the file and hashed. The file may hold more, from
    /// a write that failed half way; the next attempt cuts it back to this.
    received: u64,
    hasher: Sha256,
    /// The validator of the representation the bytes came from, sent back as
    /// `If-Range` so a file that changed in between is fetched again whole
    /// rather than spliced.
    etag: Option<HeaderValue>,
    total: Option<u64>,
}

impl Partial {
    fn new() -> Self {
        Self {
            received: 0,
            hasher: Sha256::new(),
            etag: None,
            total: None,
        }
    }
}

/// Stream the artifact to disk, hashing as it goes, and return the hex digest.
///
/// A retry asks for the rest with `Range` rather than starting again: a
/// migration moves a whole guest disk, and a dropped connection at 95% should
/// cost the last 5%, not another full transfer.
async fn download(
    jobs: &Jobs,
    id: &str,
    spec: &InstallSpec,
    cancel: &Cancel,
    source: &Source,
    archive: &Path,
) -> Result<String> {
    let client = client(spec, source)?;
    let mut partial = Partial::new();
    let mut last_error = None;

    for attempt in 1..=DOWNLOAD_ATTEMPTS {
        match attempt_download(&client, jobs, id, spec, cancel, archive, &mut partial).await {
            Ok(()) => return Ok(hex::encode(partial.hasher.finalize())),
            // A canceled job must not be retried into life again.
            Err(Error::TemplateCanceled) => return Err(Error::TemplateCanceled),
            Err(error @ Error::Download(_)) => return Err(error),
            Err(error) => {
                tracing::warn!(
                    job = id,
                    attempt,
                    received = partial.received,
                    %error,
                    "template download attempt failed"
                );
                last_error = Some(error);
                if attempt < DOWNLOAD_ATTEMPTS {
                    tokio::select! {
                        () = cancel.canceled() => return Err(Error::TemplateCanceled),
                        () = tokio::time::sleep(Duration::from_secs(1 << (attempt - 1))) => {}
                    }
                }
            }
        }
    }

    Err(last_error.unwrap_or_else(|| Error::Template("download failed".into())))
}

/// The client to download `spec.url` with.
///
/// A migration names the source node's cluster CA, because the source agent
/// serves its Proxmox certificate and only that CA vouches for it -- under a
/// name that is not the address the panel handed out. A template import names
/// none and gets the system's roots, as a CDN needs.
///
/// Redirects are not followed: only the URL in the token was approved, and an
/// agent never answers with one.
fn client(spec: &InstallSpec, source: &Source) -> Result<reqwest::Client> {
    let builder = reqwest::Client::builder()
        .connect_timeout(CONNECT_TIMEOUT)
        .read_timeout(READ_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .dns_resolver(Arc::new(source.clone()));

    let builder = match &spec.ca {
        None => builder,
        Some(ca) => builder
            .use_preconfigured_tls(tls::cluster_client_config(ca).map_err(|error| {
                Error::Template(format!("cannot verify the download: {error}"))
            })?),
    };

    Ok(builder.build()?)
}

async fn attempt_download(
    client: &reqwest::Client,
    jobs: &Jobs,
    id: &str,
    spec: &InstallSpec,
    cancel: &Cancel,
    archive: &Path,
    partial: &mut Partial,
) -> Result<()> {
    cancel.check()?;

    let mut request = client.get(&spec.url);
    if partial.received > 0 {
        request = request.header(RANGE, format!("bytes={}-", partial.received));
        if let Some(etag) = &partial.etag {
            request = request.header(IF_RANGE, etag.clone());
        }
    }
    let response = request
        .send()
        .await
        .map_err(|error| download_error(spec, error))?;

    let status = response.status();
    let resumed = match status {
        StatusCode::PARTIAL_CONTENT
            if partial.received > 0
                && range_start(response.headers().get(CONTENT_RANGE)) == Some(partial.received) =>
        {
            true
        }
        StatusCode::PARTIAL_CONTENT => {
            // A range this download did not ask for. Start again from the
            // first byte next time rather than splice it in.
            *partial = Partial::new();
            return Err(Error::Template(format!(
                "{} answered with a range that does not continue the download",
                redacted(&spec.url)
            )));
        }
        status if status.is_success() => false,
        status if status.is_redirection() => {
            return Err(Error::Download(format!(
                "{} answered with a redirect, which Anchor doesn't follow",
                redacted(&spec.url)
            )));
        }
        status => {
            return Err(Error::Template(format!(
                "HTTP {status} fetching {}",
                redacted(&spec.url)
            )));
        }
    };

    if resumed {
        if let Some(total) = range_total(response.headers().get(CONTENT_RANGE)) {
            partial.total = Some(total);
        }
    } else {
        // The whole file again: from a server that ignores ranges, or because
        // the file changed since the last attempt.
        *partial = Partial::new();
        partial.total = response.content_length().or(spec.size);
        partial.etag = response
            .headers()
            .get(ETAG)
            .filter(|etag| !etag.as_bytes().starts_with(b"W/"))
            .cloned();
    }

    let limit = size_limit(spec, partial, archive).await?;

    let mut file = tokio::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(archive)
        .await?;
    file.set_len(partial.received).await?;
    file.seek(SeekFrom::Start(partial.received)).await?;

    let mut stream = response.bytes_stream();
    let canceled = cancel.canceled();
    tokio::pin!(canceled);

    loop {
        let chunk = tokio::select! {
            biased;
            () = &mut canceled => return Err(Error::TemplateCanceled),
            chunk = stream.next() => chunk,
        };

        let Some(chunk) = chunk else { break };
        let chunk = chunk.map_err(|error| download_error(spec, error))?;
        if limit.is_some_and(|limit| partial.received + chunk.len() as u64 > limit) {
            return Err(Error::Download(format!(
                "{} sent more than the {} bytes there should be",
                redacted(&spec.url),
                limit.unwrap_or_default()
            )));
        }
        file.write_all(&chunk).await?;
        partial.hasher.update(&chunk);
        partial.received += chunk.len() as u64;
        jobs.record_download(id, partial.received, partial.total);
    }

    file.flush().await?;

    Ok(())
}

/// The most bytes the whole file may have, after checking that they fit.
///
/// There is no fixed maximum, because a migration can move a guest of several
/// terabytes. The panel says how large the file is, or else the server does.
/// Without either, it may take what is free now.
async fn size_limit(spec: &InstallSpec, partial: &Partial, archive: &Path) -> Result<Option<u64>> {
    if let (Some(expected), Some(total)) = (spec.size, partial.total)
        && expected != total
    {
        return Err(Error::Download(format!(
            "{} has {total} bytes, but the panel asked for a file of {expected}",
            redacted(&spec.url)
        )));
    }

    let dir = archive.parent().unwrap_or(archive);
    let free = match space(dir).await {
        Ok(space) => space.free,
        Err(error) => {
            tracing::warn!(dir = %dir.display(), %error, "could not tell how much room there is for a download");
            return Ok(partial.total);
        }
    };
    if let Some(total) = partial.total {
        let left = total.saturating_sub(partial.received);
        if left > free {
            return Err(Error::Download(format!(
                "the download needs {} in {}, and {} is free there",
                readable(left),
                dir.display(),
                readable(free)
            )));
        }
    }

    Ok(Some(
        partial
            .total
            .unwrap_or_else(|| partial.received.saturating_add(free)),
    ))
}

/// The first byte a `Content-Range: bytes <first>-<last>/<total>` covers.
fn range_start(header: Option<&HeaderValue>) -> Option<u64> {
    let range = header?.to_str().ok()?.strip_prefix("bytes ")?;
    range.split_once('-')?.0.trim().parse().ok()
}

/// The full length a `Content-Range` names, when it names one.
fn range_total(header: Option<&HeaderValue>) -> Option<u64> {
    let range = header?.to_str().ok()?.strip_prefix("bytes ")?;
    range.split_once('/')?.1.trim().parse().ok()
}

/// A download failure in words, without the URL. A migration's URL carries
/// the token that lets anyone holding it read the guest's whole disk for
/// hours, and this message goes to the journal and back to the panel.
fn download_error(spec: &InstallSpec, error: reqwest::Error) -> Error {
    let error = error.without_url();
    let mut message = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        let text = cause.to_string();
        if !message.contains(&text) {
            message.push_str(": ");
            message.push_str(&text);
        }
        source = cause.source();
    }

    Error::Template(format!(
        "could not download from {}: {message}",
        redacted(&spec.url)
    ))
}

/// `url` without its query and fragment, which is where a token goes, and
/// without a user name and password, which are credentials too.
fn redacted(url: &str) -> String {
    match url::Url::parse(url) {
        Ok(mut url) => {
            url.set_query(None);
            url.set_fragment(None);
            // Only fails for a URL that cannot have credentials at all.
            let _ = url.set_username("");
            let _ = url.set_password(None);
            url.to_string()
        }
        Err(_) => "the download URL".to_owned(),
    }
}

/// Clear the way for an overwrite.
///
/// `qmrestore -force` will not replace a guest that has been converted into a
/// template, which is exactly what every previous install of this template
/// left behind — so an update would fail on its own last result. Destroying
/// first is explicit about that, and it fails loudly (rather than silently
/// corrupting anything) when the template still has linked clones.
///
/// Only a template is ever destroyed. An overwrite exists to update an
/// imported template, so a guest that is not one is somebody's server, and a
/// VMID that pointed at it by mistake must not cost them their disks.
async fn destroy_existing(jobs: &Jobs, spec: &InstallSpec, cancel: &Cancel) -> Result<()> {
    if !vmid::taken(&jobs.config().agent.pve_dir)
        .await?
        .contains(&spec.vmid)
    {
        return Ok(());
    }

    ensure_template(Path::new(&jobs.config().agent.qemu_config_dir), spec.vmid).await?;

    tracing::info!(
        vmid = spec.vmid,
        template = spec.name,
        "destroying the template occupying this VMID before restoring over it"
    );

    qm(
        jobs,
        &[
            "destroy",
            &spec.vmid.to_string(),
            "--purge",
            "1",
            "--destroy-unreferenced-disks",
            "1",
        ],
        cancel,
    )
    .await
}

/// Refuse to overwrite anything but a template on this node.
async fn ensure_template(qemu_config_dir: &Path, vmid: u32) -> Result<()> {
    let path = qemu_config_dir.join(format!("{vmid}.conf"));
    let config = match tokio::fs::read_to_string(&path).await {
        Ok(config) => config,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(Error::Template(format!(
                "VMID {vmid} is taken by a guest that is not on this node, so it cannot be overwritten here"
            )));
        }
        Err(error) => {
            return Err(Error::Template(format!(
                "could not read {} to check VMID {vmid} is a template: {error}",
                path.display()
            )));
        }
    };

    if !is_template(&config) {
        return Err(Error::Template(format!(
            "VMID {vmid} is a guest, not a template, so Anchor will not destroy it to restore over it"
        )));
    }

    Ok(())
}

/// Whether a guest config says `template: 1`. Only the live config counts:
/// snapshots follow it as `[sections]`.
fn is_template(config: &str) -> bool {
    config
        .lines()
        .map(str::trim)
        .take_while(|line| !line.starts_with('['))
        .filter_map(|line| line.split_once(':'))
        .any(|(key, value)| key.trim() == "template" && value.trim() == "1")
}

async fn qmrestore(
    jobs: &Jobs,
    id: &str,
    spec: &InstallSpec,
    cancel: &Cancel,
    archive: &Path,
) -> Result<()> {
    let program = jobs.config().agent.qmrestore_path.clone();
    let mut command = Command::new(&program);
    command
        .arg(archive)
        .arg(spec.vmid.to_string())
        .arg("-storage")
        .arg(&spec.storage);
    if spec.overwrite {
        command.arg("-force").arg("1");
    }

    run_command(&program, command, cancel, Stop::Terminate, |line| {
        if let Some(percent) = parse_progress(line) {
            jobs.record_progress(id, percent);
        }
    })
    .await
}

async fn qm(jobs: &Jobs, args: &[&str], cancel: &Cancel) -> Result<()> {
    let program = jobs.config().agent.qm_path.clone();
    let mut command = Command::new(&program);
    command.args(args);

    run_command(&program, command, cancel, Stop::Terminate, |_| {}).await
}

/// Pull the percentage out of a `qmrestore` progress line, e.g.
/// `progress 42% (read 123456 bytes, duration 3 sec)`.
fn parse_progress(line: &str) -> Option<u8> {
    let rest = line.split_once("progress ")?.1;
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    if digits.is_empty() || !rest[digits.len()..].starts_with('%') {
        return None;
    }

    digits.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec() -> InstallSpec {
        InstallSpec {
            name: "debian-12-amd64".into(),
            url: "https://example.com/debian-12.vma.zst".into(),
            sha256: "a".repeat(64),
            size: None,
            vmid: 4001,
            storage: "local".into(),
            overwrite: false,
            finalize_as_template: true,
            ca: None,
        }
    }

    /// For the tests' servers, which are on loopback by IP address. Only
    /// `run` checks an address in the URL.
    fn anywhere() -> Source {
        Source::new(Vec::new())
    }

    #[test]
    fn downloads_only_from_other_hosts() {
        let source = Source::new(vec![
            "100.64.0.9".parse().unwrap(),
            "2001:db8::9".parse().unwrap(),
        ]);

        for refused in [
            "http://127.0.0.1:8006/",
            "https://0.0.0.0/",
            "http://169.254.169.254/latest/meta-data/",
            "https://100.64.0.9:2115/artifacts/x",
            "https://[::1]/",
            "https://[fe80::1]/",
            "https://[::ffff:127.0.0.1]/",
            "https://[2001:db8::9]/",
        ] {
            assert!(
                matches!(source.check(refused), Err(Error::Download(_))),
                "{refused}"
            );
        }
        for allowed in [
            "https://100.64.0.7:2115/artifacts/x",
            "https://10.0.0.3/a",
            "http://203.0.113.4/a",
            "https://[2001:db8::7]:2115/a",
            "https://mirror.example.com/a",
        ] {
            assert!(source.check(allowed).is_ok(), "{allowed}");
        }
    }

    /// The name is checked where it is resolved, so one that leads back to
    /// this node gets no further.
    #[tokio::test]
    async fn a_name_for_this_node_is_not_connected_to() {
        let mut spec = spec();
        spec.url = "http://localhost:9/a".into();

        let error = client(&spec, &anywhere())
            .unwrap()
            .get(&spec.url)
            .send()
            .await
            .map_err(|error| download_error(&spec, error))
            .unwrap_err();

        assert!(error.to_string().contains("loopback"), "{error}");
    }

    /// Serve `router` on loopback and download `/a` from it for `size`.
    async fn fetch(router: axum::Router, size: Option<u64>) -> (Error, u64) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("archive.vma.zst");
        let jobs = Jobs::new(Arc::new(crate::panel::settings::testing::config(
            crate::config::Mode::Agent,
        )));
        let mut spec = spec();
        spec.url = format!("http://{address}/a");
        spec.size = size;

        let error = download(&jobs, "job", &spec, &Cancel::never(), &anywhere(), &archive)
            .await
            .unwrap_err();
        let written = std::fs::metadata(&archive).map_or(0, |file| file.len());

        (error, written)
    }

    #[tokio::test]
    async fn does_not_follow_a_redirect() {
        let router = axum::Router::new()
            .route(
                "/a",
                axum::routing::get(|| async { axum::response::Redirect::temporary("/b") }),
            )
            .route("/b", axum::routing::get(|| async { "secret" }));

        let (error, written) = fetch(router, None).await;

        assert!(error.to_string().contains("redirect"), "{error}");
        assert_eq!(written, 0);
    }

    #[tokio::test]
    async fn a_file_of_another_size_is_not_downloaded() {
        let router =
            axum::Router::new().route("/a", axum::routing::get(|| async { vec![0u8; 4096] }));

        let (error, written) = fetch(router, Some(1000)).await;

        assert!(error.to_string().contains("4096 bytes"), "{error}");
        assert_eq!(written, 0);
    }

    /// A chunked reply announces no length, and could go on until the disk is
    /// full.
    #[tokio::test]
    async fn stops_at_the_size_the_panel_named() {
        let endless = || async {
            axum::body::Body::from_stream(futures_util::stream::repeat_with(|| {
                Ok::<_, std::io::Error>(vec![0u8; 4096])
            }))
        };
        let router = axum::Router::new().route("/a", axum::routing::get(endless));

        let (error, written) = fetch(router, Some(10_000)).await;

        assert!(error.to_string().contains("more than the 10000"), "{error}");
        assert!(written <= 10_000);
    }

    #[tokio::test]
    async fn a_file_larger_than_the_free_space_is_not_downloaded() {
        let dir = tempfile::tempdir().unwrap();
        let mut partial = Partial::new();
        partial.total = Some(u64::MAX / 2);

        let error = size_limit(&spec(), &partial, &dir.path().join("a"))
            .await
            .unwrap_err();

        assert!(matches!(error, Error::Download(_)));
        assert!(error.to_string().contains("is free there"), "{error}");
    }

    #[test]
    fn reads_qmrestore_progress() {
        assert_eq!(
            parse_progress("progress 42% (read 123456 bytes, duration 3 sec)"),
            Some(42)
        );
        assert_eq!(parse_progress("progress 100%"), Some(100));
    }

    #[test]
    fn ignores_lines_that_are_not_progress() {
        assert_eq!(parse_progress("restore vma archive: zstd -q -d -c"), None);
        assert_eq!(parse_progress("progress reporting enabled"), None);
        assert_eq!(parse_progress("no percentage here"), None);
    }

    #[test]
    fn rejects_non_http_urls() {
        let mut spec = spec();
        spec.url = "file:///etc/shadow".into();

        assert!(validate(&spec).is_err());
    }

    #[test]
    fn rejects_a_malformed_checksum() {
        let mut spec = spec();
        spec.sha256 = "not-a-digest".into();

        assert!(validate(&spec).is_err());
    }

    #[test]
    fn accepts_a_well_formed_spec() {
        assert!(validate(&spec()).is_ok());
    }

    /// The download half of a migration: the source agent serves a
    /// certificate the cluster CA signed for the node's own name, and the
    /// destination reaches it at an address that name does not cover.
    #[tokio::test]
    async fn downloads_from_an_agent_with_the_cluster_ca() {
        use crate::tls::{Certificates, TlsListener, testing::Ca};

        let dir = tempfile::tempdir().unwrap();
        let ca = Ca::new("PVE Cluster Manager CA");
        ca.issue(&["pve1.cluster.invalid"])
            .install(dir.path(), "pve-ssl");
        let certificates = Certificates::load(dir.path()).await.unwrap();
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = tcp.local_addr().unwrap();
        let listener = TlsListener::new(
            tcp,
            std::sync::Arc::new(certificates.server_config().unwrap()),
            crate::server::Gate::new(),
        )
        .unwrap();
        let router =
            axum::Router::new().route("/artifacts/a", axum::routing::get(|| async { "artifact" }));
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

        let mut spec = spec();
        spec.url = format!("https://{address}/artifacts/a");
        spec.ca = Some(ca.pem.clone());
        let body = client(&spec, &anywhere())
            .unwrap()
            .get(&spec.url)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert_eq!(body, "artifact");

        // The system roots do not know the cluster CA, so without it the same
        // download is refused.
        spec.ca = None;
        assert!(
            client(&spec, &anywhere())
                .unwrap()
                .get(&spec.url)
                .send()
                .await
                .is_err()
        );
    }

    #[test]
    fn a_ca_that_is_not_a_certificate_fails_the_job() {
        let mut spec = spec();
        spec.ca = Some("not a certificate".into());

        assert!(matches!(
            client(&spec, &anywhere()),
            Err(Error::Template(_))
        ));
    }

    /// A migration download that drops part way is picked up with `Range`,
    /// not started again from the first byte.
    #[tokio::test]
    async fn a_retry_resumes_where_the_dropped_download_stopped() {
        use std::sync::{Arc, Mutex};

        use axum::{
            body::{Body, Bytes},
            http::{HeaderMap, StatusCode, header},
            response::Response,
        };

        let body: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        let half = body.len() / 2;
        // The `Range` and `If-Range` of each request.
        type Seen = Arc<Mutex<Vec<(Option<String>, Option<String>)>>>;
        let seen: Seen = Arc::default();

        let router = axum::Router::new().route(
            "/a",
            axum::routing::get({
                let body = body.clone();
                let seen = Arc::clone(&seen);
                move |headers: HeaderMap| {
                    let body = body.clone();
                    let seen = Arc::clone(&seen);
                    async move {
                        let value = |name| {
                            headers
                                .get(name)
                                .and_then(|value: &HeaderValue| value.to_str().ok())
                                .map(str::to_owned)
                        };
                        let range = value(header::RANGE);
                        seen.lock()
                            .unwrap()
                            .push((range.clone(), value(header::IF_RANGE)));

                        let Some(range) = range else {
                            // Half the body, then the connection drops.
                            let first = Bytes::from(body[..half].to_vec());
                            let chunks = futures_util::stream::unfold(0, move |step| {
                                let first = first.clone();
                                async move {
                                    match step {
                                        0 => Some((Ok::<_, std::io::Error>(first), 1)),
                                        1 => {
                                            tokio::time::sleep(Duration::from_millis(100)).await;
                                            Some((Err(std::io::Error::other("dropped")), 2))
                                        }
                                        _ => None,
                                    }
                                }
                            });
                            return Response::builder()
                                .header(header::CONTENT_LENGTH, body.len())
                                .header(header::ETAG, "\"v1\"")
                                .body(Body::from_stream(chunks))
                                .unwrap();
                        };

                        let start: usize = range
                            .strip_prefix("bytes=")
                            .and_then(|range| range.strip_suffix('-'))
                            .unwrap()
                            .parse()
                            .unwrap();
                        Response::builder()
                            .status(StatusCode::PARTIAL_CONTENT)
                            .header(
                                header::CONTENT_RANGE,
                                format!("bytes {start}-{}/{}", body.len() - 1, body.len()),
                            )
                            .header(header::ETAG, "\"v1\"")
                            .body(Body::from(body[start..].to_vec()))
                            .unwrap()
                    }
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("archive.vma.zst");
        let jobs = Jobs::new(std::sync::Arc::new(
            crate::panel::settings::testing::config(crate::config::Mode::Agent),
        ));
        let mut spec = spec();
        spec.url = format!("http://{address}/a?token=secret-token");

        let digest = download(&jobs, "job", &spec, &Cancel::never(), &anywhere(), &archive)
            .await
            .unwrap();

        assert_eq!(digest, hex::encode(Sha256::digest(&body)));
        assert_eq!(std::fs::read(&archive).unwrap(), body);
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 2, "{seen:?}");
        assert_eq!(seen[0], (None, None));
        let (range, if_range) = &seen[1];
        let resumed_at: usize = range
            .as_deref()
            .and_then(|range| range.strip_prefix("bytes="))
            .and_then(|range| range.strip_suffix('-'))
            .unwrap()
            .parse()
            .unwrap();
        assert!(resumed_at > 0, "{seen:?}");
        assert_eq!(if_range.as_deref(), Some("\"v1\""));
    }

    /// A migration URL's token reads the guest's whole disk. Errors go to the
    /// journal and back to the panel, so they must not carry it.
    #[tokio::test]
    async fn a_failed_download_does_not_repeat_the_token() {
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = closed.local_addr().unwrap();
        drop(closed);

        let mut spec = spec();
        spec.url = format!("http://{address}/artifacts/x?token=secret-token");
        let error = client(&spec, &anywhere())
            .unwrap()
            .get(&spec.url)
            .send()
            .await
            .map_err(|error| download_error(&spec, error))
            .unwrap_err();

        let message = error.to_string();
        assert!(!message.contains("secret-token"), "{message}");
        assert!(message.contains("/artifacts/x"), "{message}");
        assert_eq!(
            redacted("https://a.example.com/x?token=t#f"),
            "https://a.example.com/x"
        );
        assert_eq!(
            redacted("https://mirror:hunter2@a.example.com/x"),
            "https://a.example.com/x"
        );
    }

    /// The other way a download fails: the server answers, but not with the
    /// file. This message is a migration's failure reason in the panel.
    #[tokio::test]
    async fn a_refused_download_does_not_repeat_the_token() {
        let router = axum::Router::new().route(
            "/artifacts/x",
            axum::routing::get(|| async { StatusCode::FORBIDDEN }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

        let dir = tempfile::tempdir().unwrap();
        let jobs = Jobs::new(std::sync::Arc::new(
            crate::panel::settings::testing::config(crate::config::Mode::Agent),
        ));
        let mut spec = spec();
        spec.url = format!("http://{address}/artifacts/x?token=secret-token");

        let error = attempt_download(
            &client(&spec, &anywhere()).unwrap(),
            &jobs,
            "job",
            &spec,
            &Cancel::never(),
            &dir.path().join("archive.vma.zst"),
            &mut Partial::new(),
        )
        .await
        .unwrap_err();

        let message = error.to_string();
        assert!(!message.contains("secret-token"), "{message}");
        assert!(message.contains("403"), "{message}");
        assert!(message.contains("/artifacts/x"), "{message}");
    }

    #[tokio::test]
    async fn an_overwrite_only_ever_destroys_a_template() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("4001.conf"), "name: debian\ntemplate: 1\n").unwrap();
        std::fs::write(
            dir.path().join("4002.conf"),
            "name: customer\nmemory: 2048\n[snap]\ntemplate: 1\n",
        )
        .unwrap();

        assert!(ensure_template(dir.path(), 4001).await.is_ok());

        let error = ensure_template(dir.path(), 4002).await.unwrap_err();
        assert!(error.to_string().contains("not a template"), "{error}");

        let error = ensure_template(dir.path(), 4003).await.unwrap_err();
        assert!(error.to_string().contains("not on this node"), "{error}");
    }

    /// A node with stand-in `qmrestore` and `qm`, and the guest configs they
    /// work on. `qm` keeps its arguments, and `qm destroy` removes the config.
    #[cfg(unix)]
    struct RestoreNode {
        dir: tempfile::TempDir,
        jobs: Jobs,
    }

    #[cfg(unix)]
    impl RestoreNode {
        fn new(qmrestore: &str, qm: &str) -> Self {
            use std::os::unix::fs::PermissionsExt;

            let dir = tempfile::tempdir().unwrap();
            let guests = dir.path().join("qemu-server");
            std::fs::create_dir_all(&guests).unwrap();
            let tool = |name: &str, body: String| {
                let path = dir.path().join(name);
                std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
                path.display().to_string()
            };
            let guests_dir = guests.display();
            let calls = dir.path().join("qm.calls").display().to_string();
            let qmrestore = tool(
                "qmrestore",
                qmrestore.replace("$GUESTS", &guests_dir.to_string()),
            );
            let qm = tool(
                "qm",
                format!(
                    "echo \"$*\" >> {calls}\n\
                     if [ \"$1\" = destroy ]; then rm -f {guests_dir}/$2.conf; fi\n{qm}"
                ),
            );

            let mut config = crate::panel::settings::testing::config(crate::config::Mode::Agent);
            config.agent.qmrestore_path = qmrestore;
            config.agent.qm_path = qm;
            config.agent.qemu_config_dir = guests_dir.to_string();
            config.agent.template_temp_dir = dir.path().join("tmp").display().to_string();
            config.agent.pvesm_path = tool("pvesm", String::new());

            Self {
                jobs: Jobs::new(std::sync::Arc::new(config)),
                dir,
            }
        }

        async fn restore(&self, finalize_as_template: bool) -> Result<()> {
            let mut spec = spec();
            spec.vmid = 9000;
            spec.finalize_as_template = finalize_as_template;
            restore(
                &self.jobs,
                "job",
                &spec,
                &Cancel::never(),
                &self.dir.path().join("archive.vma.zst"),
            )
            .await
        }

        fn guest_exists(&self) -> bool {
            self.dir.path().join("qemu-server/9000.conf").exists()
        }

        fn records(&self) -> usize {
            std::fs::read_dir(self.dir.path().join("tmp"))
                .map(|dir| dir.count())
                .unwrap_or_default()
        }

        fn qm_calls(&self) -> String {
            std::fs::read_to_string(self.dir.path().join("qm.calls")).unwrap_or_default()
        }
    }

    /// A failed restore leaves a stub config, which would keep the VMID from
    /// the panel's next attempt.
    #[cfg(unix)]
    #[tokio::test]
    async fn removes_the_guest_a_failed_restore_left_behind() {
        let node = RestoreNode::new(
            "echo 'memory: 128' > $GUESTS/9000.conf\necho 'interrupted by signal' >&2\nexit 1",
            "",
        );

        assert!(node.restore(false).await.is_err());

        assert!(!node.guest_exists());
        assert_eq!(node.qm_calls(), "destroy 9000 --skiplock 1\n");
        assert_eq!(node.records(), 0);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn removes_a_guest_that_could_not_be_made_a_template() {
        let node = RestoreNode::new(
            "echo 'name: debian' > $GUESTS/9000.conf",
            "if [ \"$1\" = template ]; then echo 'disk busy' >&2; exit 1; fi",
        );

        assert!(node.restore(true).await.is_err());

        assert!(!node.guest_exists());
        assert!(node.qm_calls().ends_with("destroy 9000 --skiplock 1\n"));
    }

    /// Another guest took the VMID after the check, and `qmrestore` refused
    /// to touch it.
    #[cfg(unix)]
    #[tokio::test]
    async fn leaves_a_guest_that_took_the_vmid_first() {
        let node = RestoreNode::new(
            "echo 'name: customer' > $GUESTS/9000.conf\n\
             echo \"unable to restore VM 9000 - VM 9000 already exists on node 'pve1'\" >&2\nexit 1",
            "",
        );

        assert!(node.restore(false).await.is_err());

        assert!(node.guest_exists());
        assert_eq!(node.qm_calls(), "");
    }

    /// What a crash during `qmrestore` has to leave for the next start.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_restore_is_on_record_while_it_runs() {
        let node = RestoreNode::new("ls $GUESTS/../tmp > $GUESTS/../seen", "");

        node.restore(false).await.unwrap();

        let seen = std::fs::read_to_string(node.dir.path().join("seen")).unwrap();
        assert_eq!(seen, "job.restore.json\n");
        assert_eq!(node.records(), 0);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn keeps_a_restored_template() {
        let node = RestoreNode::new("echo 'name: debian' > $GUESTS/9000.conf", "");

        node.restore(true).await.unwrap();

        assert!(node.guest_exists());
        assert_eq!(node.qm_calls(), "template 9000\n");
    }
}
