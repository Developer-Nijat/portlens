//! Windows Defender Firewall through `INetFwPolicy2` (COM).
//!
//! Reading profiles and rules works for a standard user. Changes are made only by
//! [`apply`], which runs inside the elevated helper (`portlens-fw-helper.exe`). The app
//! starts that helper with `ShellExecuteExW("runas")`: the helper path is fixed (next to
//! the app executable) and its only argument is one encoded, validated [`HelperOp`].

use std::path::PathBuf;

use portlens_core::error::{AppError, AppResult, ErrorCode};
use portlens_core::firewall::{
    DECLINED_MESSAGE, FirewallRule, FwAction, FwDirection, FwProfile, HelperOp, HelperOutcome,
    PORTLENS_GROUP, ProfileStatus, RawFirewall, RuleSpec, is_portlens_rule, protocol_label,
};
use portlens_core::ports::FirewallProvider;
use windows::Win32::Foundation::{
    E_ACCESSDENIED, ERROR_CANCELLED, ERROR_FILE_NOT_FOUND, VARIANT_BOOL, WAIT_OBJECT_0,
    WAIT_TIMEOUT,
};
use windows::Win32::NetworkManagement::WindowsFirewall::{
    INetFwPolicy2, INetFwRule, NET_FW_ACTION_ALLOW, NET_FW_ACTION_BLOCK, NET_FW_IP_PROTOCOL_ANY,
    NET_FW_PROFILE_TYPE2, NET_FW_RULE_DIR_IN, NET_FW_RULE_DIR_OUT, NetFwPolicy2, NetFwRule,
};
use windows::Win32::System::Com::{CLSCTX_INPROC_SERVER, CoCreateInstance, IDispatch};
use windows::Win32::System::Ole::IEnumVARIANT;
use windows::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};
use windows::Win32::System::Variant::VARIANT;
use windows::Win32::UI::Shell::{
    SEE_MASK_FLAG_NO_UI, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
    ShellExecuteExW,
};
use windows::core::{BSTR, HRESULT, HSTRING, Interface, PCWSTR, w};

use super::handle::OwnedHandle;
use super::startup::ComGuard;

use crate::FIREWALL_HELPER_EXE as HELPER_EXE;
/// Includes the time the user needs to answer the administrator prompt.
const HELPER_TIMEOUT_MS: u32 = 180_000;
/// Upper bound on enumerated rules (a normal PC has a few hundred to a few thousand).
const MAX_RULES: usize = 20_000;

fn hresult_of(e: &windows::core::Error) -> HRESULT {
    e.code()
}

fn read_error(api: &'static str, e: &windows::core::Error) -> AppError {
    let code = if hresult_of(e) == E_ACCESSDENIED {
        ErrorCode::FirewallAccessDenied
    } else {
        ErrorCode::SystemQueryFailed
    };
    AppError::new(code, format!("{api} failed"))
        .with_detail(format!("{api}: HRESULT 0x{:08X}", e.code().0))
}

fn policy() -> windows::core::Result<INetFwPolicy2> {
    // SAFETY: COM is initialized on this thread by the caller's ComGuard.
    unsafe { CoCreateInstance(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER) }
}

fn text(r: windows::core::Result<BSTR>) -> Option<String> {
    r.ok().map(|b| b.to_string()).filter(|s| !s.is_empty())
}

fn read_rule(rule: &INetFwRule) -> Option<FirewallRule> {
    // SAFETY: property getters on a live COM object; results are owned BSTRs/values.
    unsafe {
        let name = rule.Name().ok()?.to_string();
        let grouping = text(rule.Grouping());
        let direction = if rule.Direction().ok()? == NET_FW_RULE_DIR_OUT {
            FwDirection::Outbound
        } else {
            FwDirection::Inbound
        };
        let action = if rule.Action().ok()? == NET_FW_ACTION_ALLOW {
            FwAction::Allow
        } else {
            FwAction::Block
        };
        Some(FirewallRule {
            owned: is_portlens_rule(&name, grouping.as_deref()),
            description: text(rule.Description()),
            application: text(rule.ApplicationName()),
            service: text(rule.ServiceName()),
            protocol: protocol_label(rule.Protocol().unwrap_or(NET_FW_IP_PROTOCOL_ANY.0)),
            local_ports: text(rule.LocalPorts()),
            remote_ports: text(rule.RemotePorts()),
            local_addresses: text(rule.LocalAddresses()),
            remote_addresses: text(rule.RemoteAddresses()),
            direction,
            action,
            enabled: rule.Enabled().is_ok_and(|b: VARIANT_BOOL| b.as_bool()),
            profiles: FwProfile::from_mask(rule.Profiles().unwrap_or(0x7fff_ffff)),
            grouping,
            name,
        })
    }
}

fn fw_action(
    r: windows::core::Result<windows::Win32::NetworkManagement::WindowsFirewall::NET_FW_ACTION>,
) -> Option<FwAction> {
    r.ok().map(|a| {
        if a == NET_FW_ACTION_ALLOW {
            FwAction::Allow
        } else {
            FwAction::Block
        }
    })
}

fn read_profiles(policy: &INetFwPolicy2) -> Vec<ProfileStatus> {
    // SAFETY: getters on a live COM object.
    let current = unsafe { policy.CurrentProfileTypes() }.unwrap_or(0);
    FwProfile::ALL
        .into_iter()
        .map(|p| {
            let t = NET_FW_PROFILE_TYPE2(p.bit());
            // SAFETY: getters on a live COM object with a valid profile type.
            unsafe {
                ProfileStatus {
                    profile: p,
                    active: current & p.bit() != 0,
                    enabled: policy.get_FirewallEnabled(t).ok().map(|b| b.as_bool()),
                    default_inbound: fw_action(policy.get_DefaultInboundAction(t)),
                    default_outbound: fw_action(policy.get_DefaultOutboundAction(t)),
                    block_all_inbound: policy
                        .get_BlockAllInboundTraffic(t)
                        .ok()
                        .map(|b| b.as_bool()),
                }
            }
        })
        .collect()
}

pub(crate) fn read_all() -> AppResult<RawFirewall> {
    let _com = ComGuard::new();
    let policy = policy().map_err(|e| read_error("CoCreateInstance(NetFwPolicy2)", &e))?;
    let profiles = read_profiles(&policy);
    // SAFETY: getters on a live COM object.
    let rules = unsafe { policy.Rules() }.map_err(|e| read_error("INetFwPolicy2::Rules", &e))?;
    // SAFETY: as above; the enumerator is a fresh COM object we own.
    let enumerator: IEnumVARIANT = unsafe { rules._NewEnum() }
        .and_then(|u| u.cast())
        .map_err(|e| read_error("INetFwRules::_NewEnum", &e))?;
    let mut out = Vec::new();
    let mut unreadable = 0u32;
    loop {
        let mut item = [VARIANT::default()];
        let mut fetched = 0u32;
        // SAFETY: `item` is a one-element buffer of initialized VARIANTs; Next writes at most
        // one element and reports how many. The VARIANT is cleared when dropped.
        let hr = unsafe { enumerator.Next(&mut item, &mut fetched) };
        if hr.is_err() || fetched == 0 {
            break;
        }
        match IDispatch::try_from(&item[0]).and_then(|d| d.cast::<INetFwRule>()) {
            Ok(rule) => match read_rule(&rule) {
                Some(r) => out.push(r),
                None => unreadable += 1,
            },
            Err(_) => unreadable += 1,
        }
        if out.len() + unreadable as usize >= MAX_RULES {
            break;
        }
    }
    Ok(RawFirewall {
        profiles,
        rules: out,
        unreadable_rules: unreadable,
    })
}

fn find_rule(name: &str) -> AppResult<Option<FirewallRule>> {
    let _com = ComGuard::new();
    let policy = policy().map_err(|e| read_error("CoCreateInstance(NetFwPolicy2)", &e))?;
    // SAFETY: getters on a live COM object.
    let rules = unsafe { policy.Rules() }.map_err(|e| read_error("INetFwPolicy2::Rules", &e))?;
    // SAFETY: as above; the BSTR lives for the call.
    match unsafe { rules.Item(&BSTR::from(name)) } {
        Ok(rule) => Ok(read_rule(&rule)),
        Err(e) if e.code() == ERROR_FILE_NOT_FOUND.to_hresult() => Ok(None),
        Err(e) => Err(read_error("INetFwRules::Item", &e)),
    }
}

fn outcome_of(e: &windows::core::Error) -> HelperOutcome {
    if e.code() == E_ACCESSDENIED {
        HelperOutcome::AccessDenied
    } else if e.code() == ERROR_FILE_NOT_FOUND.to_hresult() {
        HelperOutcome::NotFound
    } else {
        HelperOutcome::Failed
    }
}

fn create(spec: &RuleSpec) -> windows::core::Result<()> {
    let policy = policy()?;
    // SAFETY: COM calls on live objects created here; BSTRs live for each call.
    unsafe {
        let rules = policy.Rules()?;
        let rule: INetFwRule = CoCreateInstance(&NetFwRule, None, CLSCTX_INPROC_SERVER)?;
        rule.SetName(&BSTR::from(spec.name.as_str()))?;
        rule.SetDescription(&BSTR::from(spec.description.as_str()))?;
        rule.SetGrouping(&BSTR::from(PORTLENS_GROUP))?;
        rule.SetDirection(match spec.direction {
            FwDirection::Inbound => NET_FW_RULE_DIR_IN,
            FwDirection::Outbound => NET_FW_RULE_DIR_OUT,
        })?;
        rule.SetAction(NET_FW_ACTION_BLOCK)?;
        rule.SetProfiles(FwProfile::mask(&spec.profiles))?;
        if let Some(app) = &spec.application {
            rule.SetApplicationName(&BSTR::from(app.as_str()))?;
        }
        // The protocol must be set before ports.
        rule.SetProtocol(
            spec.protocol
                .map_or(NET_FW_IP_PROTOCOL_ANY.0, |p| p.number()),
        )?;
        if let Some(port) = spec.local_port {
            rule.SetLocalPorts(&BSTR::from(port.to_string().as_str()))?;
        }
        if let Some(addr) = &spec.remote_address {
            rule.SetRemoteAddresses(&BSTR::from(addr.as_str()))?;
        }
        rule.SetEnabled(VARIANT_BOOL::from(true))?;
        rules.Add(&rule)
    }
}

/// Performs one operation. Runs in the elevated helper; refuses anything that is not a
/// PortLens rule. Never called by the app process itself.
pub fn apply(op: &HelperOp) -> HelperOutcome {
    if op.validate().is_err() {
        return HelperOutcome::Invalid;
    }
    let _com = ComGuard::new();
    let Ok(policy) = policy() else {
        return HelperOutcome::Failed;
    };
    // SAFETY: getter on a live COM object.
    let rules = match unsafe { policy.Rules() } {
        Ok(r) => r,
        Err(e) => return outcome_of(&e),
    };
    let name = BSTR::from(op.rule_name());
    // SAFETY: lookup by name on a live COM object.
    let existing = unsafe { rules.Item(&name) };
    let result = match op {
        HelperOp::Create { spec } => {
            if existing.is_ok() {
                return HelperOutcome::AlreadyExists;
            }
            create(spec)
        }
        HelperOp::SetEnabled { enabled, .. } => {
            let rule = match existing {
                Ok(r) => r,
                Err(e) => return outcome_of(&e),
            };
            if !read_rule(&rule).is_some_and(|r| r.owned) {
                return HelperOutcome::NotOwned;
            }
            // SAFETY: setter on the live rule object.
            unsafe { rule.SetEnabled(VARIANT_BOOL::from(*enabled)) }
        }
        HelperOp::Remove { .. } => {
            let rule = match existing {
                Ok(r) => r,
                Err(e) => return outcome_of(&e),
            };
            if !read_rule(&rule).is_some_and(|r| r.owned) {
                return HelperOutcome::NotOwned;
            }
            // SAFETY: removal by name on a live COM object; ownership checked above.
            unsafe { rules.Remove(&name) }
        }
    };
    match result {
        Ok(()) => HelperOutcome::Done,
        Err(e) => outcome_of(&e),
    }
}

pub(crate) struct WindowsFirewall {
    helper: Option<PathBuf>,
}

impl WindowsFirewall {
    pub(crate) fn new() -> Self {
        Self {
            helper: std::env::current_exe()
                .ok()
                .map(|p| p.with_file_name(HELPER_EXE)),
        }
    }

    fn run_helper(&self, op: &HelperOp) -> AppResult<HelperOutcome> {
        let path = self
            .helper
            .as_ref()
            .filter(|p| p.is_file())
            .ok_or_else(|| {
                AppError::new(
                    ErrorCode::FirewallRuleCreationFailed,
                    "The PortLens firewall helper is missing",
                )
                .with_detail(format!(
                    "{HELPER_EXE} was not found next to the PortLens executable"
                ))
            })?;
        let file = HSTRING::from(path.as_os_str());
        let params = HSTRING::from(format!("--op {}", op.encode()));
        let mut info = SHELLEXECUTEINFOW {
            cbSize: u32::try_from(size_of::<SHELLEXECUTEINFOW>()).unwrap_or(0),
            fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI,
            lpVerb: w!("runas"),
            lpFile: PCWSTR(file.as_ptr()),
            lpParameters: PCWSTR(params.as_ptr()),
            nShow: 0, // SW_HIDE: the helper has no window.
            ..Default::default()
        };
        // SAFETY: `info` is fully initialized and its strings outlive the call. Windows
        // shows the administrator prompt; on success it returns a process handle we own.
        if let Err(e) = unsafe { ShellExecuteExW(&mut info) } {
            return Err(if e.code() == ERROR_CANCELLED.to_hresult() {
                AppError::new(ErrorCode::FirewallAccessDenied, DECLINED_MESSAGE)
            } else {
                AppError::new(
                    ErrorCode::FirewallAccessDenied,
                    "The firewall helper could not be started with administrator rights",
                )
                .with_detail(format!("ShellExecuteExW: HRESULT 0x{:08X}", e.code().0))
            });
        }
        let process = OwnedHandle::new(info.hProcess);
        // SAFETY: waiting on a process handle we own.
        let waited = unsafe { WaitForSingleObject(process.raw(), HELPER_TIMEOUT_MS) };
        if waited == WAIT_TIMEOUT {
            return Err(AppError::new(
                ErrorCode::FirewallRuleCreationFailed,
                "The firewall helper did not finish in time",
            ));
        }
        if waited != WAIT_OBJECT_0 {
            return Err(AppError::new(
                ErrorCode::FirewallRuleCreationFailed,
                "Waiting for the firewall helper failed",
            ));
        }
        let mut code = 0u32;
        // SAFETY: the process has exited; `code` is a valid out pointer.
        unsafe { GetExitCodeProcess(process.raw(), &mut code) }.map_err(|e| {
            AppError::new(
                ErrorCode::FirewallRuleCreationFailed,
                "The firewall helper's result is unknown",
            )
            .with_detail(format!("GetExitCodeProcess: HRESULT 0x{:08X}", e.code().0))
        })?;
        Ok(HelperOutcome::from_code(code))
    }
}

impl FirewallProvider for WindowsFirewall {
    fn read(&self) -> AppResult<RawFirewall> {
        read_all()
    }

    fn rule(&self, name: &str) -> AppResult<Option<FirewallRule>> {
        find_rule(name)
    }

    fn helper_available(&self) -> bool {
        self.helper.as_ref().is_some_and(|p| p.is_file())
    }

    fn apply_elevated(&self, op: &HelperOp) -> AppResult<HelperOutcome> {
        op.validate().map_err(AppError::invalid_input)?;
        self.run_helper(op)
    }
}
