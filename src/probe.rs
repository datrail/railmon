//! Stopping a probe so that nothing it started stays attached.
//!
//! AgentSight runs `sslsniff` in a process group of its own and stops it when
//! it is itself asked to stop (SIGTERM). Killed instead, it leaves `sslsniff`
//! attached until that next writes, which for an idle agent is never, and
//! AgentSight can't read a Codex binary right while another probe is attached
//! to it (eunomia-bpf/agentsight#292). AgentSight also prints a line as it
//! stops, and hangs if its stdout is closed, so that is read to the end.

use std::process::ExitStatus;
use std::sync::Mutex;
use std::time::Duration;
use tokio::io::{BufReader, Lines};
use tokio::process::{Child, ChildStdout};
use tokio::task::JoinHandle;

/// How long a probe may take to stop before it is killed. AgentSight and its
/// `sslsniff` need about a second.
const GRACE: Duration = Duration::from_secs(5);

/// The probes still being stopped, for `all_stopped`.
static STOPPING: Mutex<Vec<JoinHandle<()>>> = Mutex::new(Vec::new());

/// A running probe and its output; dropping it stops the probe in the
/// background.
pub struct Probe {
    running: Option<(Child, Lines<BufReader<ChildStdout>>)>,
}

impl Probe {
    pub fn new(child: Child, lines: Lines<BufReader<ChildStdout>>) -> Self {
        Self {
            running: Some((child, lines)),
        }
    }

    pub async fn next_line(&mut self) -> std::io::Result<Option<String>> {
        match self.running.as_mut() {
            Some((_, lines)) => lines.next_line().await,
            None => Ok(None),
        }
    }

    pub async fn wait(&mut self) -> Option<ExitStatus> {
        self.running.as_mut()?.0.wait().await.ok()
    }
}

impl Drop for Probe {
    fn drop(&mut self) {
        let Some((child, lines)) = self.running.take() else {
            return;
        };
        // No id once it has been waited for: the PID may be another process's.
        let (Some(pid), Ok(runtime)) = (child.id(), tokio::runtime::Handle::try_current()) else {
            return;
        };
        let task = runtime.spawn(stop(child, pid, lines.into_inner(), GRACE));
        let mut stopping = STOPPING.lock().unwrap_or_else(|error| error.into_inner());
        stopping.retain(|task| !task.is_finished());
        stopping.push(task);
    }
}

/// Waits for every probe being stopped. Called before a new probe starts, so
/// it doesn't read a binary the old one is still attached to, and before
/// RailMon exits, which would close a stopping probe's stdout.
pub async fn all_stopped() {
    let tasks = std::mem::take(&mut *STOPPING.lock().unwrap_or_else(|error| error.into_inner()));
    for task in tasks {
        let _ = task.await;
    }
}

async fn stop(mut child: Child, pid: u32, mut stdout: BufReader<ChildStdout>, grace: Duration) {
    let started = Process::children_of(pid);
    signal(pid, libc::SIGTERM);
    let stopped = async {
        tokio::select! {
            _ = child.wait() => {}
            _ = async {
                let _ = tokio::io::copy(&mut stdout, &mut tokio::io::sink()).await;
                std::future::pending::<()>().await
            } => {}
        }
        // Again for a probe that was asked before it could pass that on.
        for process in started.iter().filter(|process| process.is_running()) {
            signal(process.pid, libc::SIGTERM);
        }
        while started.iter().any(Process::is_running) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    if tokio::time::timeout(grace, stopped).await.is_err() {
        log::warn!("probe {pid} did not stop within {grace:?}; killing it");
        let _ = child.kill().await;
        for process in started.iter().filter(|process| process.is_running()) {
            signal(process.pid, libc::SIGKILL);
        }
    }
}

fn signal(pid: u32, signal: libc::c_int) {
    // SAFETY: a plain kill(2). The callers pass a child not reaped yet, or a
    // process whose start time was just checked.
    unsafe { libc::kill(pid as libc::pid_t, signal) };
}

/// One process, told from a later one with its PID by its start time.
struct Process {
    pid: u32,
    start_time_ticks: u64,
}

impl Process {
    fn children_of(pid: u32) -> Vec<Self> {
        // Listed by the thread that started them.
        let Ok(threads) = std::fs::read_dir(format!("/proc/{pid}/task")) else {
            return Vec::new();
        };
        threads
            .flatten()
            .filter_map(|thread| std::fs::read_to_string(thread.path().join("children")).ok())
            .flat_map(|children| {
                children
                    .split_whitespace()
                    .filter_map(|child| child.parse().ok())
                    .collect::<Vec<u32>>()
            })
            .filter_map(|pid| {
                let (_, start_time_ticks) = state_and_start(pid)?;
                Some(Self {
                    pid,
                    start_time_ticks,
                })
            })
            .collect()
    }

    /// Not when it has exited and only waits to be reaped.
    fn is_running(&self) -> bool {
        state_and_start(self.pid)
            .is_some_and(|(state, start)| state != 'Z' && start == self.start_time_ticks)
    }
}

/// Fields 3 and 22 of `/proc/<pid>/stat`; the command before them may hold
/// spaces and parentheses.
fn state_and_start(pid: u32) -> Option<(char, u64)> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let fields: Vec<&str> = stat.rsplit_once(')')?.1.split_whitespace().collect();
    Some((
        fields.first()?.chars().next()?,
        fields.get(19)?.parse().ok()?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;
    use std::process::Stdio;
    use tokio::io::AsyncBufReadExt;

    /// Starts a shell stand-in for AgentSight and reads the PIDs on its first line.
    async fn start(script: &str) -> (Probe, Vec<u32>) {
        let mut child = tokio::process::Command::new("sh")
            .args(["-c", script])
            .stdout(Stdio::piped())
            .spawn()
            .expect("start the stand-in");
        let stdout = child.stdout.take().expect("piped");
        let mut probe = Probe::new(child, BufReader::new(stdout).lines());
        let line = probe.next_line().await.expect("read").expect("a line");
        let pids = line
            .split_whitespace()
            .map(|pid| pid.parse().expect("a pid"))
            .collect();
        (probe, pids)
    }

    fn running(pid: u32) -> bool {
        state_and_start(pid).is_some_and(|(state, _)| state != 'Z')
    }

    /// Runs `stop` with a short grace, as dropping the probe does with GRACE.
    async fn stop_within(mut probe: Probe, grace: Duration) {
        let (child, lines) = probe.running.take().expect("running");
        let pid = child.id().expect("not reaped");
        stop(child, pid, lines.into_inner(), grace).await;
    }

    #[tokio::test]
    async fn dropping_a_probe_lets_it_stop_its_own_child() {
        let dir = tempfile::tempdir().expect("tempdir");
        let asked = dir.path().join("asked");
        let (probe, pids) = start(&format!(
            "setsid sleep 60 >/dev/null & child=$!
             trap 'echo > {}; kill $child; exit 0' TERM
             echo $$ $child; wait",
            asked.display()
        ))
        .await;
        drop(probe);
        all_stopped().await;
        assert!(Path::new(&asked).exists(), "asked, not killed");
        assert_eq!(pids.iter().filter(|pid| running(**pid)).count(), 0);
    }

    /// AgentSight prints as it stops. With its output closed, the write fails.
    #[tokio::test]
    async fn output_written_while_stopping_is_read() {
        let dir = tempfile::tempdir().expect("tempdir");
        let written = dir.path().join("written");
        // More than a pipe holds.
        let (probe, _) = start(&format!(
            "trap 'head -c 300000 /dev/zero && echo > {}; exit 0' TERM
             echo $$; while :; do sleep 0.05; done",
            written.display()
        ))
        .await;
        drop(probe);
        all_stopped().await;
        assert!(Path::new(&written).exists(), "the last output was not read");
    }

    #[tokio::test]
    async fn a_child_its_probe_left_behind_is_stopped() {
        let (probe, pids) = start(
            "setsid sleep 60 >/dev/null & echo $$ $!; trap 'exit 0' TERM; while :; do sleep 0.05; done",
        )
        .await;
        stop_within(probe, Duration::from_secs(5)).await;
        assert_eq!(pids.iter().filter(|pid| running(**pid)).count(), 0);
    }

    #[tokio::test]
    async fn a_probe_that_ignores_the_request_is_killed_with_its_child() {
        let (probe, pids) = start(
            "trap '' TERM; setsid sleep 60 >/dev/null & echo $$ $!; while :; do sleep 0.05; done",
        )
        .await;
        stop_within(probe, Duration::from_millis(300)).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(pids.iter().filter(|pid| running(**pid)).count(), 0);
    }
}
