mod artifacts;
pub(crate) mod command;
pub(crate) mod cut_off;
mod export;
mod install;
pub(crate) mod space;
pub(crate) mod unfinished;
mod vmid;

use std::{
    collections::HashMap,
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use serde::Serialize;
use tokio::sync::{Semaphore, watch};

pub use artifacts::{Artifact, Artifacts};

use crate::{
    Error, Result,
    config::Config,
    protocol::{ExportSpec, InstallSpec},
};

/// Where an install has got to.
///
/// The phases are ordered, and `progress` is read against whichever one is
/// current — the panel renders "downloading 62%" then "restoring 20%" rather
/// than trying to blend two very differently-paced operations into one bar.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum JobStatus {
    Pending,
    Downloading,
    /// An export's `vzdump` is running. The only phase exports add; they share
    /// `Verifying` with installs, because on both sides it means the same
    /// thing — a whole archive being read through sha256.
    Dumping,
    Verifying,
    Restoring,
    Finalizing,
    Completed,
    Failed,
    /// `cancelled` on the wire, which is what the panel reads.
    #[serde(rename = "cancelled")]
    Canceled,
}

impl JobStatus {
    fn is_terminal(self) -> bool {
        matches!(self, Self::Completed | Self::Failed | Self::Canceled)
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct Job {
    pub id: String,
    pub name: String,
    pub vmid: u32,
    pub storage: String,
    pub status: JobStatus,
    /// Percent complete *within the current phase*, 0–100.
    pub progress: u8,
    /// Bytes fetched so far, and the artifact's total size when the server
    /// declared one. Useful for a rate readout the percentage cannot give.
    pub downloaded: u64,
    pub total: Option<u64>,
    pub error: Option<String>,
    pub started_at: u64,
    pub finished_at: Option<u64>,
    /// What a finished export produced. Flattened, so a completed export's
    /// status body carries `artifact`, `sha256`, `size` and `path` at the top
    /// level exactly as the migration contract specifies, and an install's
    /// body is byte-for-byte what it always was.
    #[serde(flatten)]
    pub export: Option<ExportResult>,
}

/// The four things the panel needs from a finished export: an id to ask for,
/// a digest the destination will check, a size to show, and the path on this
/// node for an admin who has to go looking.
#[derive(Clone, Debug, Serialize)]
pub struct ExportResult {
    pub artifact: String,
    pub sha256: String,
    pub size: u64,
    pub path: String,
}

impl Job {
    fn pending(id: String, name: String, vmid: u32, storage: String, total: Option<u64>) -> Self {
        Self {
            id,
            name,
            vmid,
            storage,
            status: JobStatus::Pending,
            progress: 0,
            downloaded: 0,
            total,
            error: None,
            started_at: now(),
            finished_at: None,
            export: None,
        }
    }

    fn for_install(id: String, spec: &InstallSpec) -> Self {
        Self::pending(
            id,
            spec.name.clone(),
            spec.vmid,
            spec.storage.clone(),
            spec.size,
        )
    }

    fn for_export(id: String, spec: &ExportSpec, config: &Config) -> Self {
        Self::pending(
            id,
            format!("export of VM {}", spec.vmid),
            spec.vmid,
            // An export with no storage writes into a directory Anchor owns, so
            // name that directory rather than leaving the field blank.
            spec.storage
                .clone()
                .unwrap_or_else(|| config.agent.export_dir.clone()),
            // Nothing is being downloaded, and vzdump does not announce a final
            // size up front; the archive's size arrives with the artifact.
            None,
        )
    }
}

/// A job's live record plus the handle used to interrupt it.
struct Entry {
    job: Job,
    cancel: Cancel,
}

/// A request to stop one job, which stays made once it is made.
///
/// A flag rather than a notification: a job checks it between phases and
/// while it waits for its turn, so a cancel that arrives while nothing is
/// listening is not lost. Every future from [`Cancel::canceled`] sees one
/// made before it existed.
#[derive(Clone, Debug)]
pub struct Cancel(Arc<watch::Sender<bool>>);

impl Cancel {
    pub fn new() -> Self {
        Self(Arc::new(watch::channel(false).0))
    }

    /// One nobody will ever pull, for a call that is not a job.
    pub fn never() -> Self {
        Self::new()
    }

    pub fn cancel(&self) {
        self.0.send_replace(true);
    }

    pub fn is_canceled(&self) -> bool {
        *self.0.borrow()
    }

    /// Resolves once the job has been canceled, at once if it already was.
    pub async fn canceled(&self) {
        let mut receiver = self.0.subscribe();
        // The sender lives as long as `self`, so this only returns once the
        // flag is set.
        let _ = receiver.wait_for(|canceled| *canceled).await;
    }

    /// `Err(TemplateCanceled)` once the job has been canceled, for the
    /// checks between phases.
    pub fn check(&self) -> Result<()> {
        if self.is_canceled() {
            return Err(Error::TemplateCanceled);
        }

        Ok(())
    }
}

impl Default for Cancel {
    fn default() -> Self {
        Self::new()
    }
}

/// How long a finished job stays in the registry. The panel polls a job until
/// it is finished and then stops asking, so this only has to outlast that.
const JOB_RETENTION: Duration = Duration::from_secs(24 * 60 * 60);

/// In-memory registry of template installs.
///
/// Deliberately not persisted: an Anchor restart loses in-flight jobs, the
/// panel's poller sees the id disappear and marks its own record failed, and
/// the admin re-runs the import. Persisting would buy resumability the
/// downloads do not have anyway — a half-written artifact is discarded, not
/// resumed — at the cost of reconciling on-disk state with a cluster that moved
/// underneath it.
#[derive(Clone)]
pub struct Jobs {
    entries: Arc<Mutex<HashMap<String, Entry>>>,
    /// Set once Anchor is shutting down. No new job starts after it.
    closing: Arc<std::sync::atomic::AtomicBool>,
    /// Bounds how many multi-GB downloads, `qmrestore`s and `vzdump`s run at
    /// once; queued jobs sit in `Pending` until a permit frees up.
    permits: Arc<Semaphore>,
    artifacts: Artifacts,
    config: Arc<Config>,
}

impl Jobs {
    pub fn new(config: Arc<Config>) -> Self {
        Self {
            entries: Arc::new(Mutex::new(HashMap::new())),
            closing: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            permits: Arc::new(Semaphore::new(config.agent.template_concurrency)),
            artifacts: Artifacts::new(
                config.agent.export_dir.clone(),
                Duration::from_secs(config.agent.export_ttl_secs),
            ),
            config,
        }
    }

    /// The artifacts finished exports left behind, for the download and
    /// discard endpoints and for the sweeper `serve` spawns.
    pub fn artifacts(&self) -> &Artifacts {
        &self.artifacts
    }

    /// Clear scratch space left by a previous run.
    ///
    /// Nothing survives a restart, so a job directory still in the temp
    /// directory is an orphaned partial download holding onto gigabytes of the
    /// dump volume. Only the job directories go: anything else in there is not
    /// Anchor's, whatever an admin pointed `template_temp_dir` at.
    pub async fn sweep_temp_dir(&self) {
        let dir = Path::new(&self.config.agent.template_temp_dir);
        let removed = remove_leftovers(dir).await;
        if removed > 0 {
            tracing::info!(dir = %dir.display(), removed, "cleared template scratch space from a previous run");
        }
    }

    /// Queue an install and return its initial record.
    pub fn start(&self, spec: InstallSpec) -> Result<Job> {
        if !self.config.agent.templates_enabled {
            return Err(Error::TemplatesDisabled);
        }
        self.ensure_open()?;

        let (job, cancel) = self.register(Job::for_install(new_id(), &spec));
        let id = job.id.clone();
        let jobs = self.clone();
        tokio::spawn(async move {
            let Some(permit) = jobs.wait_for_turn(&cancel).await else {
                jobs.finish(&id, Err(Error::TemplateCanceled));
                return;
            };
            let outcome = install::run(&jobs, &id, &spec, &cancel).await;
            drop(permit);
            jobs.finish(&id, outcome);
        });

        Ok(job)
    }

    /// Queue an export and return its initial record.
    ///
    /// The same registry, the same permits and the same cancellation as an
    /// install, so `Status` and `Cancel` do not have to know which kind of job
    /// they were handed.
    pub fn start_export(&self, spec: ExportSpec) -> Result<Job> {
        if !self.config.agent.templates_enabled {
            return Err(Error::TemplatesDisabled);
        }
        if !self.config.agent.exports_enabled {
            return Err(Error::ExportsDisabled);
        }
        self.ensure_open()?;

        let (job, cancel) = self.register(Job::for_export(new_id(), &spec, &self.config));
        let id = job.id.clone();
        let jobs = self.clone();
        tokio::spawn(async move {
            let Some(permit) = jobs.wait_for_turn(&cancel).await else {
                jobs.finish(&id, Err(Error::TemplateCanceled));
                return;
            };
            let outcome = export::run(&jobs, &id, &spec, &cancel).await;
            drop(permit);
            jobs.finish(&id, outcome);
        });

        Ok(job)
    }

    /// Wait for a concurrency permit, or `None` if the job is canceled while
    /// it waits: a queued job can sit here for hours behind a large one.
    async fn wait_for_turn(&self, cancel: &Cancel) -> Option<tokio::sync::OwnedSemaphorePermit> {
        tokio::select! {
            biased;
            () = cancel.canceled() => None,
            permit = Arc::clone(&self.permits).acquire_owned() => {
                Some(permit.expect("semaphore is not closed"))
            }
        }
    }

    fn ensure_open(&self) -> Result<()> {
        if self.closing.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(Error::ShuttingDown);
        }

        Ok(())
    }

    /// Record a job as `Pending` without starting it. Split out of `start` so
    /// the state machine can be exercised without a worker racing the test.
    ///
    /// Also forgets jobs that finished more than a day ago, so the registry
    /// does not grow for as long as the agent runs.
    fn register(&self, job: Job) -> (Job, Cancel) {
        let cancel = Cancel::new();
        let forget_before = now().saturating_sub(JOB_RETENTION.as_secs());

        let mut entries = self.entries.lock().expect("jobs lock");
        entries.retain(|_, entry| {
            entry
                .job
                .finished_at
                .is_none_or(|finished| finished >= forget_before)
        });
        entries.insert(
            job.id.clone(),
            Entry {
                job: job.clone(),
                cancel: cancel.clone(),
            },
        );

        (job, cancel)
    }

    pub fn get(&self, id: &str) -> Result<Job> {
        self.entries
            .lock()
            .expect("jobs lock")
            .get(id)
            .map(|entry| entry.job.clone())
            .ok_or(Error::UnknownJob)
    }

    /// Ask a running job to stop. Terminal jobs are left alone — canceling an
    /// install that already finished must not rewrite its outcome.
    pub fn cancel(&self, id: &str) -> Result<Job> {
        let entries = self.entries.lock().expect("jobs lock");
        let entry = entries.get(id).ok_or(Error::UnknownJob)?;
        if !entry.job.status.is_terminal() {
            entry.cancel.cancel();
        }

        Ok(entry.job.clone())
    }

    /// Refuse new jobs from now on. Called as soon as Anchor starts shutting
    /// down, so nothing starts that the shutdown would have to cancel.
    pub fn refuse_new(&self) {
        self.closing
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Cancel every job still running and wait for them to finish, for up to
    /// `grace`.
    ///
    /// Canceling is what lets `vzdump` and `qmrestore` clean up: each is sent
    /// SIGTERM, unlocks its guest and frees what it allocated, and only then
    /// exits. Leaving them to be killed with the process would leave a
    /// migrating guest locked and a half-restored one behind. The unit's
    /// `KillMode=mixed` sends the shutdown signal to Anchor alone, so each
    /// tool is signaled once, from here.
    pub async fn close(&self, grace: Duration) {
        self.refuse_new();

        let running: Vec<Cancel> = self
            .entries
            .lock()
            .expect("jobs lock")
            .values()
            .filter(|entry| !entry.job.status.is_terminal())
            .map(|entry| entry.cancel.clone())
            .collect();
        if running.is_empty() {
            return;
        }

        tracing::warn!(
            jobs = running.len(),
            "canceling running jobs before Anchor stops"
        );
        for cancel in &running {
            cancel.cancel();
        }

        let deadline = tokio::time::Instant::now() + grace;
        while self.running() > 0 {
            if tokio::time::Instant::now() >= deadline {
                tracing::warn!(
                    jobs = self.running(),
                    "jobs were still running when Anchor stopped"
                );
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    fn running(&self) -> usize {
        self.entries
            .lock()
            .expect("jobs lock")
            .values()
            .filter(|entry| !entry.job.status.is_terminal())
            .count()
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    /// What a restart would throw away right now, in words for the log, or
    /// `None` when nothing.
    ///
    /// Neither registry survives a restart: a running job dies with the
    /// process, and an export nobody has fetched yet is deleted by the next
    /// start. Either would fail a migration part-way through.
    pub fn restart_blocker(&self) -> Option<String> {
        let running = self
            .entries
            .lock()
            .expect("jobs lock")
            .values()
            .filter(|entry| !entry.job.status.is_terminal())
            .count();
        let exports = self.artifacts.len();

        match (running, exports) {
            (0, 0) => None,
            (running, 0) => Some(format!("{running} running job(s)")),
            (0, exports) => Some(format!("{exports} export(s) not yet fetched or discarded")),
            (running, exports) => Some(format!(
                "{running} running job(s) and {exports} export(s) not yet fetched or discarded"
            )),
        }
    }

    /// Move a job into a new phase, resetting the phase-relative progress.
    fn advance(&self, id: &str, status: JobStatus) {
        self.update(id, |job| {
            job.status = status;
            job.progress = 0;
        });
    }

    fn record_download(&self, id: &str, downloaded: u64, total: Option<u64>) {
        self.update(id, |job| {
            job.downloaded = downloaded;
            if total.is_some() {
                job.total = total;
            }
            job.progress = match job.total {
                Some(total) if total > 0 => ((downloaded.min(total) * 100) / total)
                    .try_into()
                    .unwrap_or(100),
                // Without a content-length there is nothing to be a percentage
                // of; `downloaded` still moves, so the UI has something to show.
                _ => 0,
            };
        });
    }

    fn record_progress(&self, id: &str, percent: u8) {
        self.update(id, |job| job.progress = percent.min(100));
    }

    fn record_artifact(&self, id: &str, artifact: &Artifact) {
        self.update(id, |job| {
            job.export = Some(ExportResult {
                artifact: artifact.id.clone(),
                sha256: artifact.sha256.clone(),
                size: artifact.size,
                path: artifact.path.display().to_string(),
            });
            job.total = Some(artifact.size);
        });
    }

    fn finish(&self, id: &str, outcome: Result<()>) {
        self.update(id, |job| {
            job.finished_at = Some(now());
            match &outcome {
                Ok(()) => {
                    job.status = JobStatus::Completed;
                    job.progress = 100;
                }
                Err(Error::TemplateCanceled) => job.status = JobStatus::Canceled,
                Err(error) => {
                    job.status = JobStatus::Failed;
                    job.error = Some(error.to_string());
                }
            }
        });

        if let Err(error) = &outcome
            && !matches!(error, Error::TemplateCanceled)
        {
            tracing::warn!(job = id, %error, "job failed");
        }
    }

    fn update(&self, id: &str, apply: impl FnOnce(&mut Job)) {
        if let Some(entry) = self.entries.lock().expect("jobs lock").get_mut(id) {
            apply(&mut entry.job);
        }
    }
}

fn new_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

/// Remove what an earlier run left in `dir` and return how many entries went.
///
/// Anchor names everything it creates in its scratch and export directories
/// with a hyphenated UUID, a job's or an artifact's, so those are the only
/// entries removed. An admin can point either setting at a directory that
/// holds other things, such as a storage's `dump` directory full of backups,
/// and a startup must never delete those. A symlink is removed, never
/// followed.
pub(crate) async fn remove_leftovers(dir: &Path) -> usize {
    let mut entries = match tokio::fs::read_dir(dir).await {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return 0,
        Err(error) => {
            tracing::warn!(dir = %dir.display(), %error, "could not read a directory to clear what an earlier run left");
            return 0;
        }
    };

    let mut removed = 0;
    loop {
        let entry = match entries.next_entry().await {
            Ok(Some(entry)) => entry,
            Ok(None) => break,
            Err(error) => {
                tracing::warn!(dir = %dir.display(), %error, "could not read a directory to clear what an earlier run left");
                break;
            }
        };
        let name = entry.file_name();
        if !name.to_str().is_some_and(artifacts::is_valid_id) {
            continue;
        }

        let path = entry.path();
        let outcome = match entry.file_type().await {
            Ok(kind) if kind.is_dir() => tokio::fs::remove_dir_all(&path).await,
            Ok(_) => tokio::fs::remove_file(&path).await,
            Err(error) => Err(error),
        };
        match outcome {
            Ok(()) => removed += 1,
            Err(error) => {
                tracing::warn!(path = %path.display(), %error, "could not remove what an earlier run left");
            }
        }
    }

    removed
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{AgentConfig, Mode};
    use url::Url;

    fn config() -> Arc<Config> {
        Arc::new(Config {
            mode: Mode::Agent,
            listen_addr: "127.0.0.1:2115".parse().unwrap(),
            installation_id: "anchor_1".into(),
            secret: "12345678901234567890123456789012".into(),
            panel_url: Url::parse("https://panel.example.com").unwrap(),
            public_url: None,
            tls: Default::default(),
            revision: None,
            panel_key: None,
            tls_verify: true,
            panel_tls_sha256: None,
            panel_certificates: Vec::new(),
            agent: AgentConfig::default(),
        })
    }

    fn spec() -> InstallSpec {
        InstallSpec {
            name: "debian-12-amd64".into(),
            url: "https://example.com/debian-12.vma.zst".into(),
            sha256: "0".repeat(64),
            size: Some(1000),
            vmid: 4001,
            storage: "local".into(),
            overwrite: false,
            finalize_as_template: true,
            ca: None,
        }
    }

    #[tokio::test]
    async fn refuses_to_queue_when_templates_are_disabled() {
        let mut config = (*config()).clone();
        config.agent.templates_enabled = false;

        let error = Jobs::new(Arc::new(config)).start(spec()).unwrap_err();

        assert!(matches!(error, Error::TemplatesDisabled));
    }

    /// A restart would kill a running job and delete an export nobody has
    /// fetched, so the panel's settings wait for both.
    #[tokio::test]
    async fn a_restart_waits_for_jobs_and_unfetched_exports() {
        let jobs = Jobs::new(config());
        assert_eq!(jobs.restart_blocker(), None);

        let (job, _cancel) = jobs.register(Job::for_install(new_id(), &spec()));
        assert_eq!(jobs.restart_blocker().as_deref(), Some("1 running job(s)"));

        jobs.finish(&job.id, Ok(()));
        assert_eq!(jobs.restart_blocker(), None);

        let id = Artifacts::allocate_id();
        jobs.artifacts()
            .register("/nonexistent".into(), "0".repeat(64), 1, id.clone(), None);
        assert!(jobs.restart_blocker().unwrap().contains("1 export(s)"));

        jobs.artifacts().discard(&id).await.unwrap();
        assert_eq!(jobs.restart_blocker(), None);
    }

    #[tokio::test]
    async fn unknown_jobs_are_not_found() {
        let jobs = Jobs::new(config());

        assert!(matches!(jobs.get("nope"), Err(Error::UnknownJob)));
        assert!(matches!(jobs.cancel("nope"), Err(Error::UnknownJob)));
    }

    #[tokio::test]
    async fn download_progress_is_a_percentage_of_the_declared_size() {
        let jobs = Jobs::new(config());
        let (job, _cancel) = jobs.register(Job::for_install(new_id(), &spec()));

        jobs.record_download(&job.id, 250, Some(1000));

        let job = jobs.get(&job.id).unwrap();
        assert_eq!(job.progress, 25);
        assert_eq!(job.downloaded, 250);
    }

    #[tokio::test]
    async fn a_size_less_download_still_reports_bytes() {
        let jobs = Jobs::new(config());
        let mut spec = spec();
        spec.size = None;
        let (job, _cancel) = jobs.register(Job::for_install(new_id(), &spec));

        jobs.record_download(&job.id, 4096, None);

        let job = jobs.get(&job.id).unwrap();
        assert_eq!(job.progress, 0);
        assert_eq!(job.downloaded, 4096);
    }

    fn export_spec() -> ExportSpec {
        ExportSpec {
            vmid: 100,
            mode: crate::protocol::ExportMode::Stop,
            compress: crate::protocol::Compression::Zstd,
            storage: None,
        }
    }

    #[tokio::test]
    async fn refuses_to_queue_an_export_when_exports_are_disabled() {
        let mut config = (*config()).clone();
        config.agent.exports_enabled = false;

        let error = Jobs::new(Arc::new(config))
            .start_export(export_spec())
            .unwrap_err();

        assert!(matches!(error, Error::ExportsDisabled));
    }

    /// Exports ride on the install switch too: a node that will not touch
    /// guest images at all should not be dumping them out either.
    #[tokio::test]
    async fn refuses_to_queue_an_export_when_templates_are_disabled() {
        let mut config = (*config()).clone();
        config.agent.templates_enabled = false;

        let error = Jobs::new(Arc::new(config))
            .start_export(export_spec())
            .unwrap_err();

        assert!(matches!(error, Error::TemplatesDisabled));
    }

    /// The contract's status body, exactly: four keys at the top level.
    #[tokio::test]
    async fn a_finished_export_reports_the_contracts_four_fields() {
        let jobs = Jobs::new(config());
        let (job, _cancel) =
            jobs.register(Job::for_export(new_id(), &export_spec(), jobs.config()));
        let artifact = jobs.artifacts().register(
            std::path::PathBuf::from("/var/lib/vz/dump/vzdump-qemu-100.vma.zst"),
            "c".repeat(64),
            4096,
            Artifacts::allocate_id(),
            None,
        );

        jobs.record_artifact(&job.id, &artifact);

        let body = serde_json::to_value(jobs.get(&job.id).unwrap()).unwrap();
        assert_eq!(body["artifact"], artifact.id);
        assert_eq!(body["sha256"], "c".repeat(64));
        assert_eq!(body["size"], 4096);
        assert_eq!(body["path"], "/var/lib/vz/dump/vzdump-qemu-100.vma.zst");
    }

    /// The install side's status body must not gain keys it never had.
    #[tokio::test]
    async fn an_install_job_serializes_no_export_fields() {
        let jobs = Jobs::new(config());
        let (job, _cancel) = jobs.register(Job::for_install(new_id(), &spec()));

        let body = serde_json::to_value(jobs.get(&job.id).unwrap()).unwrap();

        for key in ["artifact", "sha256", "size", "path"] {
            assert!(body.get(key).is_none(), "{key} leaked into an install body");
        }
    }

    #[tokio::test]
    async fn a_failed_job_keeps_its_error() {
        let jobs = Jobs::new(config());
        let (job, _cancel) = jobs.register(Job::for_install(new_id(), &spec()));

        jobs.finish(&job.id, Err(Error::Template("boom".into())));

        let job = jobs.get(&job.id).unwrap();
        assert_eq!(job.status, JobStatus::Failed);
        assert!(job.error.unwrap().contains("boom"));
    }

    #[test]
    fn a_canceled_job_keeps_the_status_the_panel_reads() {
        assert_eq!(
            serde_json::to_value(JobStatus::Canceled).unwrap(),
            "cancelled"
        );
    }

    /// A cancel that arrives while the job waits for its turn is kept, and
    /// the job never starts.
    #[tokio::test]
    async fn a_queued_job_can_be_canceled() {
        let mut config = (*config()).clone();
        config.agent.template_concurrency = 1;
        let jobs = Jobs::new(Arc::new(config));
        // Hold the only permit, so the next job queues behind it.
        let _busy = Arc::clone(&jobs.permits).acquire_owned().await.unwrap();

        let job = jobs.start(spec()).unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(jobs.get(&job.id).unwrap().status, JobStatus::Pending);

        jobs.cancel(&job.id).unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;

        assert_eq!(jobs.get(&job.id).unwrap().status, JobStatus::Canceled);
    }

    #[tokio::test]
    async fn closing_cancels_running_jobs_and_refuses_new_ones() {
        let mut config = (*config()).clone();
        config.agent.template_concurrency = 1;
        let jobs = Jobs::new(Arc::new(config));
        let _busy = Arc::clone(&jobs.permits).acquire_owned().await.unwrap();
        let job = jobs.start(spec()).unwrap();

        jobs.close(Duration::from_secs(5)).await;

        assert_eq!(jobs.get(&job.id).unwrap().status, JobStatus::Canceled);
        assert!(matches!(jobs.start(spec()), Err(Error::ShuttingDown)));
    }

    #[tokio::test]
    async fn forgets_jobs_that_finished_long_ago() {
        let jobs = Jobs::new(config());
        let (old, _) = jobs.register(Job::for_install(new_id(), &spec()));
        jobs.update(&old.id, |job| {
            job.status = JobStatus::Completed;
            job.finished_at = Some(now() - JOB_RETENTION.as_secs() - 1);
        });
        let (running, _) = jobs.register(Job::for_install(new_id(), &spec()));

        jobs.register(Job::for_install(new_id(), &spec()));

        assert!(matches!(jobs.get(&old.id), Err(Error::UnknownJob)));
        assert!(jobs.get(&running.id).is_ok());
    }

    /// An admin can point `template_temp_dir` at a directory with other
    /// things in it. Only job directories go.
    #[tokio::test]
    async fn clearing_scratch_space_leaves_what_anchor_did_not_create() {
        let dir = tempfile::tempdir().unwrap();
        let job_dir = dir.path().join(new_id());
        std::fs::create_dir_all(&job_dir).unwrap();
        std::fs::write(job_dir.join("partial.vma.zst"), b"partial").unwrap();
        let backup = dir
            .path()
            .join("vzdump-qemu-101-2026_12_01-00_00_00.vma.zst");
        std::fs::write(&backup, b"backup").unwrap();
        let mut config = (*config()).clone();
        config.agent.template_temp_dir = dir.path().display().to_string();

        Jobs::new(Arc::new(config)).sweep_temp_dir().await;

        assert!(!job_dir.exists());
        assert!(backup.exists());
    }
}
