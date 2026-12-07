//! Background sampling. Runs on its own thread so no Win32 call ever blocks the UI
//! thread; results are pushed to the UI as Tauri events.

use std::sync::Arc;
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::thread::JoinHandle;
use std::time::Duration;

use portlens_core::time::now_unix_ms;
use tauri::{AppHandle, Emitter};

use crate::events;
use crate::state::AppState;

enum Control {
    Reconfigure,
    Stop,
}

pub struct SchedulerHandle {
    tx: Sender<Control>,
    thread: Option<JoinHandle<()>>,
}

impl SchedulerHandle {
    /// Wakes the worker so a changed interval applies immediately.
    pub fn reconfigure(&self) {
        let _ = self.tx.send(Control::Reconfigure);
    }

    pub fn stop(mut self) {
        let _ = self.tx.send(Control::Stop);
        if let Some(t) = self.thread.take()
            && t.join().is_err()
        {
            tracing::error!(target: "scheduler", "metrics worker panicked");
        }
    }
}

pub fn start(app: AppHandle, state: Arc<AppState>) -> SchedulerHandle {
    let (tx, rx) = mpsc::channel::<Control>();
    let thread = std::thread::Builder::new()
        .name("portlens-metrics".into())
        .spawn(move || {
            let mut failing = false;
            loop {
                match state.system.sample(now_unix_ms()) {
                    Ok(m) => {
                        failing = false;
                        if let Err(e) = app.emit(events::SYSTEM_METRICS, m) {
                            tracing::warn!(target: "scheduler", error = %e, "emit failed");
                        }
                    }
                    Err(err) => {
                        // Report once per failure streak instead of flooding the log/UI.
                        if !failing {
                            tracing::warn!(target: "scheduler", code = %err.code, detail = ?err.detail, "metrics sample failed");
                            let _ = app.emit(events::SYSTEM_METRICS_ERROR, &err);
                        }
                        failing = true;
                    }
                }
                let secs = state.settings.read().metrics_refresh_secs.max(1);
                match rx.recv_timeout(Duration::from_secs(u64::from(secs))) {
                    Err(RecvTimeoutError::Timeout) | Ok(Control::Reconfigure) => {}
                    Ok(Control::Stop) | Err(RecvTimeoutError::Disconnected) => break,
                }
            }
        });

    let thread = match thread {
        Ok(t) => Some(t),
        Err(e) => {
            tracing::error!(target: "scheduler", error = %e, "could not start metrics worker");
            None
        }
    };
    SchedulerHandle { tx, thread }
}
