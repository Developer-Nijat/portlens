//! Windows Defender Firewall: DTOs and the typed operations PortLens may perform (PRD 6.7).
//!
//! PortLens reads every rule but only ever changes rules it created itself. Those carry the
//! group [`PORTLENS_GROUP`] and a name starting with [`RULE_NAME_PREFIX`]. A change is never
//! made by the app process: it is handed, as one [`HelperOp`], to a separate helper that
//! Windows runs with administrator approval, and the app verifies the result by reading
//! the rule back.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::privacy::Availability;

/// Rule group of every rule PortLens creates; the helper refuses to touch any other group.
pub const PORTLENS_GROUP: &str = "PortLens";
pub const RULE_NAME_PREFIX: &str = "PortLens - ";
pub const MAX_RULE_NAME: usize = 200;
/// Message of the error returned when the user declines the administrator prompt.
pub const DECLINED_MESSAGE: &str = "Administrator approval was declined; nothing was changed";
const MAX_FIELD: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub enum FwProfile {
    Domain,
    Private,
    Public,
}

impl FwProfile {
    pub const ALL: [Self; 3] = [Self::Domain, Self::Private, Self::Public];

    /// `NET_FW_PROFILE_TYPE2` bit.
    pub const fn bit(self) -> i32 {
        match self {
            Self::Domain => 1,
            Self::Private => 2,
            Self::Public => 4,
        }
    }

    pub fn from_mask(mask: i32) -> Vec<Self> {
        Self::ALL
            .into_iter()
            .filter(|p| mask & p.bit() != 0)
            .collect()
    }

    pub fn mask(profiles: &[Self]) -> i32 {
        profiles.iter().fold(0, |m, p| m | p.bit())
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Domain => "Domain",
            Self::Private => "Private",
            Self::Public => "Public",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub enum FwAction {
    Allow,
    Block,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub enum FwDirection {
    Inbound,
    Outbound,
}

impl FwDirection {
    pub const fn as_db_str(self) -> &'static str {
        match self {
            Self::Inbound => "in",
            Self::Outbound => "out",
        }
    }
    pub const fn label(self) -> &'static str {
        match self {
            Self::Inbound => "inbound",
            Self::Outbound => "outbound",
        }
    }
}

/// Protocol of a port-based rule PortLens creates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub enum PortProtocol {
    Tcp,
    Udp,
}

impl PortProtocol {
    /// IANA protocol number used by the firewall API.
    pub const fn number(self) -> i32 {
        match self {
            Self::Tcp => 6,
            Self::Udp => 17,
        }
    }
    pub const fn label(self) -> &'static str {
        match self {
            Self::Tcp => "TCP",
            Self::Udp => "UDP",
        }
    }
}

/// Display name of a rule's protocol number (256 = any).
pub fn protocol_label(n: i32) -> String {
    match n {
        6 => "TCP".into(),
        17 => "UDP".into(),
        1 => "ICMPv4".into(),
        58 => "ICMPv6".into(),
        256 => "Any".into(),
        other => format!("Protocol {other}"),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub struct ProfileStatus {
    pub profile: FwProfile,
    /// The network this PC is connected to uses this profile now.
    pub active: bool,
    /// `None` when Windows did not report the value.
    pub enabled: Option<bool>,
    pub default_inbound: Option<FwAction>,
    pub default_outbound: Option<FwAction>,
    pub block_all_inbound: Option<bool>,
}

/// One rule as Windows reports it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub struct FirewallRule {
    pub name: String,
    pub description: Option<String>,
    pub application: Option<String>,
    pub service: Option<String>,
    pub protocol: String,
    pub local_ports: Option<String>,
    pub remote_ports: Option<String>,
    pub local_addresses: Option<String>,
    pub remote_addresses: Option<String>,
    pub direction: FwDirection,
    pub action: FwAction,
    pub enabled: bool,
    pub profiles: Vec<FwProfile>,
    pub grouping: Option<String>,
    /// Created by PortLens (its group and name prefix); only these can be changed.
    pub owned: bool,
}

/// True for a rule PortLens created (group and name prefix both match).
pub fn is_portlens_rule(name: &str, grouping: Option<&str>) -> bool {
    grouping == Some(PORTLENS_GROUP) && name.starts_with(RULE_NAME_PREFIX)
}

/// What the platform returns from one read.
#[derive(Debug, Clone, Default)]
pub struct RawFirewall {
    pub profiles: Vec<ProfileStatus>,
    pub rules: Vec<FirewallRule>,
    /// Rules that could not be read (skipped, counted).
    pub unreadable_rules: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub struct FirewallSnapshot {
    pub availability: Availability,
    /// Reason when not available.
    pub detail: Option<String>,
    pub profiles: Vec<ProfileStatus>,
    pub rules: Vec<FirewallRule>,
    pub unreadable_rules: u32,
    #[ts(type = "number")]
    pub collected_at_ms: i64,
}

/// What the user asks to block. A program is named by its running process instance (the
/// path comes from the process snapshot), never by a path from the UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum BlockTarget {
    #[serde(rename_all = "camelCase")]
    Application {
        pid: u32,
        #[ts(type = "number | null")]
        created_at_ms: Option<i64>,
    },
    #[serde(rename_all = "camelCase")]
    RemoteAddress { address: String },
    #[serde(rename_all = "camelCase")]
    LocalPort { protocol: PortProtocol, port: u16 },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BlockRequest {
    pub target: BlockTarget,
    pub direction: FwDirection,
    /// Empty = all profiles.
    pub profiles: Vec<FwProfile>,
}

/// A block target with the program path resolved by the app.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolvedTarget {
    Application { path: String },
    RemoteAddress { address: IpAddr },
    LocalPort { protocol: PortProtocol, port: u16 },
}

/// The exact rule the helper creates. Built by the app, shown to the user for
/// confirmation, validated again by the helper.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RuleSpec {
    pub name: String,
    pub description: String,
    pub application: Option<String>,
    /// `None` = any protocol.
    pub protocol: Option<PortProtocol>,
    pub local_port: Option<u16>,
    pub remote_address: Option<String>,
    pub direction: FwDirection,
    pub profiles: Vec<FwProfile>,
}

fn file_name(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

/// Lower-case base-36, for short unique rule-name suffixes.
fn base36(mut n: u64) -> String {
    const DIGITS: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyz";
    let mut out = Vec::new();
    loop {
        out.push(DIGITS[(n % 36) as usize]);
        n /= 36;
        if n == 0 {
            break;
        }
    }
    out.reverse();
    String::from_utf8(out).unwrap_or_default()
}

impl RuleSpec {
    /// Builds the block rule for a resolved target. `now_ms` makes the name unique.
    pub fn block(
        target: &ResolvedTarget,
        direction: FwDirection,
        profiles: &[FwProfile],
        now_ms: i64,
    ) -> Self {
        let profiles = if profiles.is_empty() {
            FwProfile::ALL.to_vec()
        } else {
            let mut p = profiles.to_vec();
            p.sort_by_key(|x| x.bit());
            p.dedup();
            p
        };
        let (what, application, protocol, local_port, remote_address) = match target {
            ResolvedTarget::Application { path } => (
                file_name(path).to_string(),
                Some(path.clone()),
                None,
                None,
                None,
            ),
            ResolvedTarget::RemoteAddress { address } => (
                address.to_string(),
                None,
                None,
                None,
                Some(address.to_string()),
            ),
            ResolvedTarget::LocalPort { protocol, port } => (
                format!("{} port {port}", protocol.label()),
                None,
                Some(*protocol),
                Some(*port),
                None,
            ),
        };
        let suffix = base36(u64::try_from(now_ms).unwrap_or(0));
        let mut name = format!(
            "{RULE_NAME_PREFIX}Block {what} {} [{suffix}]",
            direction.label()
        );
        if name.chars().count() > MAX_RULE_NAME {
            name = name.chars().take(MAX_RULE_NAME).collect();
        }
        Self {
            name,
            description: format!(
                "Created by PortLens at the user's request. Blocks {} traffic for {what}.",
                direction.label()
            ),
            application,
            protocol,
            local_port,
            remote_address,
            direction,
            profiles,
        }
    }

    /// Checks everything the helper relies on. Run by the app and again by the helper.
    pub fn validate(&self) -> Result<(), String> {
        validate_name(&self.name)?;
        if self.description.len() > MAX_FIELD {
            return Err("description too long".into());
        }
        if self.profiles.is_empty() {
            return Err("at least one profile is required".into());
        }
        let targets = usize::from(self.application.is_some())
            + usize::from(self.local_port.is_some())
            + usize::from(self.remote_address.is_some());
        if targets != 1 {
            return Err("exactly one of application, local port or remote address".into());
        }
        if let Some(app) = &self.application {
            let lower = app.to_lowercase();
            let absolute = app.len() > 3 && app.as_bytes()[1] == b':' && app.as_bytes()[2] == b'\\';
            if !absolute
                || !lower.ends_with(".exe")
                || app.len() > MAX_FIELD
                || app.contains(['*', '?', '"', '<', '>', '|'])
                || app.contains("\\..\\")
            {
                return Err("application must be an absolute path to an .exe file".into());
            }
            if self.protocol.is_some() {
                return Err("application rules apply to every protocol".into());
            }
        }
        if let Some(port) = self.local_port {
            if port == 0 {
                return Err("port must be 1 to 65535".into());
            }
            if self.protocol.is_none() {
                return Err("a port rule needs TCP or UDP".into());
            }
            if self.direction != FwDirection::Inbound {
                return Err("local port rules are inbound".into());
            }
        }
        if let Some(addr) = &self.remote_address {
            let ip: IpAddr = addr
                .parse()
                .map_err(|_| "remote address must be one IPv4 or IPv6 address".to_string())?;
            if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
                return Err(
                    "loopback, multicast and unspecified addresses cannot be blocked".into(),
                );
            }
            if ip.to_string() != *addr {
                return Err("remote address must be in canonical form".into());
            }
            if self.protocol.is_some() {
                return Err("address rules apply to every protocol".into());
            }
        }
        Ok(())
    }
}

fn validate_name(name: &str) -> Result<(), String> {
    if !name.starts_with(RULE_NAME_PREFIX) {
        return Err(format!("rule name must start with '{RULE_NAME_PREFIX}'"));
    }
    if name.chars().count() > MAX_RULE_NAME || name.contains(['|', '\0', '\r', '\n']) {
        return Err("invalid rule name".into());
    }
    Ok(())
}

/// Parses and checks a remote address typed by the user.
pub fn parse_block_address(s: &str) -> Result<IpAddr, String> {
    let ip: IpAddr = s
        .trim()
        .parse()
        .map_err(|_| "Enter one IPv4 or IPv6 address (no ranges or host names)".to_string())?;
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
        return Err("Loopback, multicast and unspecified addresses cannot be blocked".into());
    }
    Ok(ip)
}

/// The only operations the elevated helper performs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "camelCase", deny_unknown_fields)]
pub enum HelperOp {
    Create { spec: RuleSpec },
    SetEnabled { name: String, enabled: bool },
    Remove { name: String },
}

impl HelperOp {
    pub fn validate(&self) -> Result<(), String> {
        match self {
            Self::Create { spec } => spec.validate(),
            Self::SetEnabled { name, .. } | Self::Remove { name } => validate_name(name),
        }
    }

    pub fn rule_name(&self) -> &str {
        match self {
            Self::Create { spec } => &spec.name,
            Self::SetEnabled { name, .. } | Self::Remove { name } => name,
        }
    }

    /// Hex-encoded JSON, safe as a single command-line argument.
    pub fn encode(&self) -> String {
        let json = serde_json::to_string(self).unwrap_or_default();
        json.bytes().map(|b| format!("{b:02x}")).collect()
    }

    pub fn decode(hex: &str) -> Result<Self, String> {
        if !hex.len().is_multiple_of(2) || hex.len() > 16_384 {
            return Err("malformed operation".into());
        }
        let bytes = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16))
            .collect::<Result<Vec<u8>, _>>()
            .map_err(|_| "malformed operation".to_string())?;
        let op: Self =
            serde_json::from_slice(&bytes).map_err(|e| format!("malformed operation: {e}"))?;
        op.validate()?;
        Ok(op)
    }
}

/// Helper process exit codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub enum HelperOutcome {
    Done,
    /// The operation was malformed or failed validation.
    Invalid,
    /// The rule exists but is not a PortLens rule.
    NotOwned,
    AccessDenied,
    NotFound,
    /// A rule with this name already exists.
    AlreadyExists,
    Failed,
}

impl HelperOutcome {
    pub const fn code(self) -> u32 {
        match self {
            Self::Done => 0,
            Self::Invalid => 2,
            Self::NotOwned => 3,
            Self::AccessDenied => 4,
            Self::NotFound => 5,
            Self::AlreadyExists => 6,
            Self::Failed => 7,
        }
    }
    pub fn from_code(code: u32) -> Self {
        match code {
            0 => Self::Done,
            2 => Self::Invalid,
            3 => Self::NotOwned,
            4 => Self::AccessDenied,
            5 => Self::NotFound,
            6 => Self::AlreadyExists,
            _ => Self::Failed,
        }
    }
}

/// Shown in the confirmation dialog before anything is changed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub struct RulePreview {
    pub spec: RuleSpec,
    /// One sentence: what the rule does.
    pub summary: String,
    /// What blocking does and does not do.
    pub effects: Vec<String>,
    /// Reasons to think twice (system component, private address, ...).
    pub warnings: Vec<String>,
    /// Valid until (the confirmation must arrive before this time).
    #[ts(type = "number")]
    pub expires_at_ms: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub enum FirewallOperation {
    Create,
    Enable,
    Disable,
    Remove,
}

impl FirewallOperation {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Enable => "enable",
            Self::Disable => "disable",
            Self::Remove => "remove",
        }
    }
}

/// Result of a change, after reading the rule back from Windows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub struct FirewallChangeResult {
    pub operation: FirewallOperation,
    pub rule_name: String,
    /// Windows reports the rule exactly as requested (or gone, for a removal).
    pub verified: bool,
    /// The rule as read back (`None` after a removal).
    pub rule: Option<FirewallRule>,
    pub message: String,
}

/// Explains a rule before it is created.
pub fn preview(spec: RuleSpec, target: &ResolvedTarget, expires_at_ms: i64) -> RulePreview {
    let profiles = spec
        .profiles
        .iter()
        .map(|p| p.label())
        .collect::<Vec<_>>()
        .join(", ");
    let dir = spec.direction.label();
    let mut effects = Vec::new();
    let mut warnings = Vec::new();
    let summary = match target {
        ResolvedTarget::Application { path } => {
            effects.push(format!(
                "{} will not be able to send or receive {dir} network traffic on the {profiles} profile(s).",
                file_name(path)
            ));
            effects.push(
                "The rule matches this file path only: a copy elsewhere or a renamed file is not blocked."
                    .to_string(),
            );
            let lower = path.to_lowercase();
            if lower.starts_with("c:\\windows\\") {
                warnings.push(
                    "This is a Windows component. Blocking it can break Windows features such as updates, sign-in or networking."
                        .to_string(),
                );
            }
            format!("Block {dir} traffic of {path}")
        }
        ResolvedTarget::RemoteAddress { address } => {
            effects.push(format!(
                "{dir} traffic to and from {address} is blocked for every program."
            ));
            effects.push(
                "Services often use many addresses; blocking one may not stop a program from reaching the service."
                    .to_string(),
            );
            if let IpAddr::V4(v4) = address
                && (v4.is_private() || v4.is_link_local())
            {
                warnings.push(
                    "This is an address on your local network (router, printer or another PC)."
                        .to_string(),
                );
            }
            format!("Block {dir} traffic with {address}")
        }
        ResolvedTarget::LocalPort { protocol, port } => {
            effects.push(format!(
                "Other devices can no longer connect to {} port {port} on this PC.",
                protocol.label()
            ));
            effects.push(
                "A firewall rule filters traffic; it does not close the port, and the program can keep listening. Programs on this PC can still connect to it."
                    .to_string(),
            );
            format!("Block inbound {} port {port}", protocol.label())
        }
    };
    effects.push(
        "Windows asks for administrator approval; PortLens then reads the rule back to confirm it."
            .to_string(),
    );
    effects.push(
        "Allow rules for the same traffic do not override it: in Windows Firewall, block rules win."
            .to_string(),
    );
    RulePreview {
        spec,
        summary,
        effects,
        warnings,
        expires_at_ms,
    }
}

/// True when the rule read back from Windows matches what was requested.
pub fn matches_spec(rule: &FirewallRule, spec: &RuleSpec) -> bool {
    let same_opt = |a: &Option<String>, b: Option<String>| {
        a.as_deref().map(str::to_lowercase) == b.map(|s| s.to_lowercase())
    };
    rule.name == spec.name
        && rule.owned
        && rule.action == FwAction::Block
        && rule.direction == spec.direction
        && rule.enabled
        && {
            let mut a = rule.profiles.clone();
            let mut b = spec.profiles.clone();
            a.sort_by_key(|p| p.bit());
            b.sort_by_key(|p| p.bit());
            a == b
        }
        && same_opt(&rule.application, spec.application.clone())
        && same_opt(&rule.local_ports, spec.local_port.map(|p| p.to_string()))
        && match &spec.remote_address {
            // Windows may report a single address with a mask ("1.2.3.4/255.255.255.255").
            Some(a) => rule.remote_addresses.as_deref().is_some_and(|r| {
                r.eq_ignore_ascii_case(a)
                    || r.split('/')
                        .next()
                        .is_some_and(|h| h.eq_ignore_ascii_case(a))
            }),
            None => true,
        }
        && match spec.protocol {
            Some(p) => rule.protocol == p.label(),
            None => rule.protocol == "Any",
        }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub enum ActionOutcome {
    /// Windows reports the rule as requested.
    Verified,
    /// The helper reported success but the read-back differs.
    Unverified,
    Failed,
    /// The administrator prompt was declined.
    Declined,
}

impl ActionOutcome {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Unverified => "unverified",
            Self::Failed => "failed",
            Self::Declined => "declined",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "verified" => Self::Verified,
            "unverified" => Self::Unverified,
            "failed" => Self::Failed,
            "declined" => Self::Declined,
            _ => return None,
        })
    }
}

impl FirewallOperation {
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "create" => Self::Create,
            "enable" => Self::Enable,
            "disable" => Self::Disable,
            "remove" => Self::Remove,
            _ => return None,
        })
    }
}

/// One entry of the firewall change log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub struct FirewallActionRecord {
    #[ts(type = "number")]
    pub id: i64,
    pub operation: FirewallOperation,
    pub rule_name: String,
    pub outcome: ActionOutcome,
    pub message: String,
    #[ts(type = "number")]
    pub at_ms: i64,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app(path: &str) -> ResolvedTarget {
        ResolvedTarget::Application { path: path.into() }
    }

    #[test]
    fn profiles_round_trip_through_the_mask() {
        assert_eq!(FwProfile::from_mask(7), FwProfile::ALL.to_vec());
        assert_eq!(FwProfile::from_mask(0x7fff_ffff), FwProfile::ALL.to_vec());
        assert_eq!(FwProfile::mask(&[FwProfile::Public]), 4);
        assert_eq!(FwProfile::from_mask(2), vec![FwProfile::Private]);
    }

    #[test]
    fn block_specs_are_valid_and_named_with_the_prefix() {
        let s = RuleSpec::block(&app("C:\\Tools\\x.exe"), FwDirection::Outbound, &[], 1_000);
        assert!(s.name.starts_with("PortLens - Block x.exe outbound ["));
        assert_eq!(s.profiles, FwProfile::ALL.to_vec());
        s.validate().unwrap();

        let p = RuleSpec::block(
            &ResolvedTarget::LocalPort {
                protocol: PortProtocol::Tcp,
                port: 8080,
            },
            FwDirection::Inbound,
            &[FwProfile::Public, FwProfile::Public],
            1,
        );
        assert_eq!(p.profiles, vec![FwProfile::Public]);
        p.validate().unwrap();

        let a = RuleSpec::block(
            &ResolvedTarget::RemoteAddress {
                address: "203.0.113.9".parse().unwrap(),
            },
            FwDirection::Outbound,
            &[],
            1,
        );
        a.validate().unwrap();
    }

    #[test]
    fn validation_rejects_what_the_helper_must_never_do() {
        let good = RuleSpec::block(&app("C:\\Tools\\x.exe"), FwDirection::Outbound, &[], 1);
        let mut s = good.clone();
        s.name = "Some other rule".into();
        assert!(s.validate().is_err(), "foreign name");
        let mut s = good.clone();
        s.application = Some("x.exe".into());
        assert!(s.validate().is_err(), "relative path");
        let mut s = good.clone();
        s.application = Some("C:\\Tools\\*.exe".into());
        assert!(s.validate().is_err(), "wildcard");
        let mut s = good.clone();
        s.application = Some("C:\\a\\..\\b.exe".into());
        assert!(s.validate().is_err(), "traversal");
        let mut s = good.clone();
        s.remote_address = Some("1.2.3.4".into());
        assert!(s.validate().is_err(), "two targets");
        let mut s = good.clone();
        s.profiles.clear();
        assert!(s.validate().is_err(), "no profile");
        let mut s = good;
        s.application = None;
        s.remote_address = Some("127.0.0.1".into());
        assert!(s.validate().is_err(), "loopback");
        s.remote_address = Some("10.0.0.1/8".into());
        assert!(s.validate().is_err(), "range");
    }

    #[test]
    fn helper_ops_round_trip_and_are_validated_on_decode() {
        let op = HelperOp::SetEnabled {
            name: "PortLens - Block x.exe outbound [a]".into(),
            enabled: false,
        };
        let hex = op.encode();
        assert!(hex.chars().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(HelperOp::decode(&hex).unwrap(), op);

        let foreign = HelperOp::Remove {
            name: "Core Networking - DNS (UDP-Out)".into(),
        };
        assert!(HelperOp::decode(&foreign.encode()).is_err());
        assert!(HelperOp::decode("zz").is_err());
        assert!(HelperOp::decode("abc").is_err());
    }

    #[test]
    fn outcome_codes_round_trip() {
        for o in [
            HelperOutcome::Done,
            HelperOutcome::Invalid,
            HelperOutcome::NotOwned,
            HelperOutcome::AccessDenied,
            HelperOutcome::NotFound,
            HelperOutcome::AlreadyExists,
            HelperOutcome::Failed,
        ] {
            assert_eq!(HelperOutcome::from_code(o.code()), o);
        }
        assert_eq!(HelperOutcome::from_code(1), HelperOutcome::Failed);
    }

    #[test]
    fn ownership_needs_group_and_prefix() {
        assert!(is_portlens_rule("PortLens - Block x", Some("PortLens")));
        assert!(!is_portlens_rule("PortLens - Block x", Some("Other")));
        assert!(!is_portlens_rule("Block x", Some("PortLens")));
        assert!(!is_portlens_rule("PortLens - Block x", None));
    }

    #[test]
    fn preview_warns_about_windows_components_and_local_addresses() {
        let t = app("C:\\Windows\\System32\\svchost.exe");
        let s = RuleSpec::block(&t, FwDirection::Outbound, &[], 1);
        let p = preview(s, &t, 9);
        assert!(p.warnings.iter().any(|w| w.contains("Windows component")));
        let t = ResolvedTarget::RemoteAddress {
            address: "192.168.1.1".parse().unwrap(),
        };
        let p = preview(RuleSpec::block(&t, FwDirection::Outbound, &[], 1), &t, 9);
        assert!(p.warnings.iter().any(|w| w.contains("local network")));
        let t = ResolvedTarget::LocalPort {
            protocol: PortProtocol::Udp,
            port: 5353,
        };
        let p = preview(RuleSpec::block(&t, FwDirection::Inbound, &[], 1), &t, 9);
        assert!(
            p.effects
                .iter()
                .any(|e| e.contains("does not close the port"))
        );
    }

    #[test]
    fn read_back_matching() {
        let t = ResolvedTarget::RemoteAddress {
            address: "203.0.113.9".parse().unwrap(),
        };
        let spec = RuleSpec::block(&t, FwDirection::Outbound, &[], 1);
        let mut rule = FirewallRule {
            name: spec.name.clone(),
            description: None,
            application: None,
            service: None,
            protocol: "Any".into(),
            local_ports: None,
            remote_ports: None,
            local_addresses: Some("*".into()),
            remote_addresses: Some("203.0.113.9/255.255.255.255".into()),
            direction: FwDirection::Outbound,
            action: FwAction::Block,
            enabled: true,
            profiles: FwProfile::ALL.to_vec(),
            grouping: Some(PORTLENS_GROUP.into()),
            owned: true,
        };
        assert!(matches_spec(&rule, &spec));
        rule.enabled = false;
        assert!(!matches_spec(&rule, &spec));
        rule.enabled = true;
        rule.action = FwAction::Allow;
        assert!(!matches_spec(&rule, &spec));
    }
}
