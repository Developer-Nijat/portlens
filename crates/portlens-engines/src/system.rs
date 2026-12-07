//! System engine: machine facts and periodic CPU/RAM sampling.
//!
//! CPU utilisation needs two samples. The engine keeps the previous `CpuTimes` and the
//! latest computed metrics; only the scheduler calls [`SystemEngine::sample`], so the
//! sampling interval stays regular, while UI requests read [`SystemEngine::latest`].

use std::sync::Arc;

use parking_lot::Mutex;
use portlens_core::error::AppResult;
use portlens_core::ports::SystemInfoProvider;
use portlens_core::system::{CpuTimes, SystemInfo, SystemMetrics, cpu_percent_between};

pub struct SystemEngine {
    provider: Arc<dyn SystemInfoProvider>,
    state: Mutex<SamplerState>,
}

#[derive(Default)]
struct SamplerState {
    prev_cpu: Option<CpuTimes>,
    latest: Option<SystemMetrics>,
}

impl SystemEngine {
    pub fn new(provider: Arc<dyn SystemInfoProvider>) -> Self {
        Self {
            provider,
            state: Mutex::new(SamplerState::default()),
        }
    }

    /// Collects static machine information. The computer name is optional by design;
    /// every other field is required, and a failure is returned rather than guessed.
    pub fn system_info(&self, now_ms: i64) -> AppResult<SystemInfo> {
        let uptime_ms = self.provider.uptime_ms()?;
        Ok(SystemInfo {
            os: self.provider.os_info()?,
            hardware: self.provider.hardware_info()?,
            computer_name: self.provider.computer_name()?,
            boot_time_ms: now_ms.saturating_sub(i64::try_from(uptime_ms).unwrap_or(i64::MAX)),
            privileges: self.provider.privileges()?,
            collected_at_ms: now_ms,
        })
    }

    /// Takes a new sample. The first call returns `cpu_percent: None`.
    pub fn sample(&self, now_ms: i64) -> AppResult<SystemMetrics> {
        let cpu = self.provider.cpu_times()?;
        let memory = self.provider.memory_status()?;
        let uptime_ms = self.provider.uptime_ms()?;

        let mut st = self.state.lock();
        let cpu_percent = st.prev_cpu.and_then(|prev| cpu_percent_between(prev, cpu));
        st.prev_cpu = Some(cpu);
        let metrics = SystemMetrics {
            collected_at_ms: now_ms,
            cpu_percent,
            memory,
            uptime_ms,
        };
        st.latest = Some(metrics);
        Ok(metrics)
    }

    /// Most recent sample, if the scheduler has produced one.
    pub fn latest(&self) -> Option<SystemMetrics> {
        self.state.lock().latest
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::FakeSystem;
    use portlens_core::error::ErrorCode;

    #[test]
    fn first_sample_has_no_cpu_then_delta_is_used() {
        let fake = Arc::new(FakeSystem::default());
        let engine = SystemEngine::new(fake.clone());

        let first = engine.sample(1_000).unwrap();
        assert_eq!(
            first.cpu_percent, None,
            "a single sample cannot yield a percentage"
        );

        // +200 total (kernel incl. idle +100, user +100), idle +150 => 25% busy
        fake.advance_cpu(150, 100, 100);
        let second = engine.sample(2_000).unwrap();
        assert_eq!(second.cpu_percent, Some(25.0));
        assert_eq!(engine.latest(), Some(second));
    }

    #[test]
    fn latest_is_none_before_sampling() {
        let engine = SystemEngine::new(Arc::new(FakeSystem::default()));
        assert!(engine.latest().is_none());
    }

    #[test]
    fn boot_time_is_now_minus_uptime() {
        let engine = SystemEngine::new(Arc::new(FakeSystem::default()));
        let info = engine.system_info(10_000_000).unwrap();
        assert_eq!(info.boot_time_ms, 10_000_000 - FakeSystem::UPTIME_MS as i64);
        assert_eq!(info.collected_at_ms, 10_000_000);
    }

    #[test]
    fn provider_failure_is_propagated_not_hidden() {
        let fake = Arc::new(FakeSystem::default());
        fake.fail_cpu();
        let engine = SystemEngine::new(fake);
        let err = engine.sample(1).unwrap_err();
        assert_eq!(err.code, ErrorCode::SystemQueryFailed);
        assert!(
            engine.latest().is_none(),
            "no metrics are fabricated on failure"
        );
    }
}
