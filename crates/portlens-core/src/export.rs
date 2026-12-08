//! CSV export: the table the user sees, written to their Downloads folder.
//!
//! The UI sends the visible columns and rows; the file name and folder are chosen here,
//! never taken from IPC input. Cells are quoted per RFC 4180 and neutralized against
//! spreadsheet formula injection (a cell starting with `=`, `+`, `-`, `@`, tab or carriage
//! return gets a leading apostrophe), because process names, window titles and rule names
//! come from other programs.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::error::{AppError, ErrorCode};

/// Largest export accepted, in rows (the UI tables are capped well below this).
pub const MAX_EXPORT_ROWS: usize = 100_000;
/// Largest export accepted, in columns.
pub const MAX_EXPORT_COLUMNS: usize = 64;
/// Cells longer than this are cut (with a marker) so one huge value cannot bloat the file.
pub const MAX_CELL_CHARS: usize = 8_192;

/// Which table is exported; only used to name the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub enum ExportKind {
    Processes,
    Connections,
    Ports,
    Startup,
    Devices,
    Alerts,
    FirewallRules,
    Timeline,
}

impl ExportKind {
    pub const fn slug(self) -> &'static str {
        match self {
            Self::Processes => "processes",
            Self::Connections => "connections",
            Self::Ports => "ports",
            Self::Startup => "startup-items",
            Self::Devices => "camera-microphone",
            Self::Alerts => "alerts",
            Self::FirewallRules => "firewall-rules",
            Self::Timeline => "timeline",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExportRequest {
    pub kind: ExportKind,
    pub columns: Vec<String>,
    pub rows: Vec<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub struct ExportResult {
    /// Full path of the written file, shown to the user.
    pub path: String,
    pub rows: u32,
    #[ts(type = "number")]
    pub bytes: u64,
}

impl ExportRequest {
    pub fn validate(&self) -> Result<(), AppError> {
        let bad = |m: &str| Err(AppError::new(ErrorCode::InvalidInput, m.to_string()));
        if self.columns.is_empty() || self.columns.len() > MAX_EXPORT_COLUMNS {
            return bad("An export needs between 1 and 64 columns.");
        }
        if self.rows.len() > MAX_EXPORT_ROWS {
            return bad("Too many rows to export (limit 100000).");
        }
        if self.rows.iter().any(|r| r.len() != self.columns.len()) {
            return bad("Every exported row must have one value per column.");
        }
        Ok(())
    }
}

/// One CSV field: neutralized, length-capped and quoted when needed.
pub fn csv_cell(value: &str) -> String {
    let mut v: String = if value.chars().count() > MAX_CELL_CHARS {
        let mut s: String = value.chars().take(MAX_CELL_CHARS).collect();
        s.push_str("...[cut]");
        s
    } else {
        value.to_string()
    };
    if v.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        v.insert(0, '\'');
    }
    if v.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", v.replace('"', "\"\""))
    } else {
        v
    }
}

/// The whole file: UTF-8 BOM (so spreadsheet programs detect the encoding), header row,
/// then data rows, CRLF line endings.
pub fn to_csv(req: &ExportRequest) -> String {
    let mut out = String::from("\u{feff}");
    for row in std::iter::once(&req.columns).chain(req.rows.iter()) {
        let line: Vec<String> = row.iter().map(|c| csv_cell(c)).collect();
        out.push_str(&line.join(","));
        out.push_str("\r\n");
    }
    out
}

/// `PortLens-<kind>-<YYYYMMDD-HHMMSS>Z.csv` (UTC), plus `-<n>` when `attempt > 0`.
pub fn file_name(kind: ExportKind, now_ms: i64, attempt: u32) -> String {
    let secs = now_ms.div_euclid(1000);
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    let (y, m, d) = civil_from_days(days);
    let stamp = format!(
        "{y:04}{m:02}{d:02}-{:02}{:02}{:02}Z",
        rem / 3600,
        (rem / 60) % 60,
        rem % 60
    );
    let suffix = if attempt == 0 {
        String::new()
    } else {
        format!("-{}", attempt + 1)
    };
    format!("PortLens-{}-{stamp}{suffix}.csv", kind.slug())
}

/// Days since 1970-01-01 to a proleptic Gregorian date (H. Hinnant's algorithm).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(rows: Vec<Vec<&str>>) -> ExportRequest {
        ExportRequest {
            kind: ExportKind::Processes,
            columns: vec!["Name".into(), "PID".into()],
            rows: rows
                .into_iter()
                .map(|r| r.into_iter().map(String::from).collect())
                .collect(),
        }
    }

    #[test]
    fn cells_are_quoted_and_neutralized() {
        assert_eq!(csv_cell("plain"), "plain");
        assert_eq!(csv_cell("a,b"), "\"a,b\"");
        assert_eq!(csv_cell("say \"hi\""), "\"say \"\"hi\"\"\"");
        assert_eq!(csv_cell("line\nbreak"), "\"line\nbreak\"");
        assert_eq!(csv_cell("=HYPERLINK(\"x\")"), "\"'=HYPERLINK(\"\"x\"\")\"");
        assert_eq!(csv_cell("+1"), "'+1");
        assert_eq!(csv_cell("-cmd"), "'-cmd");
        assert_eq!(csv_cell("@SUM(A1)"), "'@SUM(A1)");
        assert_eq!(csv_cell("\tx"), "'\tx");
        assert!(csv_cell(&"x".repeat(MAX_CELL_CHARS + 5)).ends_with("...[cut]"));
    }

    #[test]
    fn whole_file_has_bom_header_and_crlf() {
        let csv = to_csv(&req(vec![vec!["a.exe", "4"], vec!["b, c", "5"]]));
        assert_eq!(csv, "\u{feff}Name,PID\r\na.exe,4\r\n\"b, c\",5\r\n");
    }

    #[test]
    fn requests_are_validated() {
        assert!(req(vec![vec!["a", "1"]]).validate().is_ok());
        assert!(req(vec![vec!["a"]]).validate().is_err());
        let mut r = req(vec![]);
        r.columns.clear();
        assert!(r.validate().is_err());
    }

    #[test]
    fn file_names_use_utc_and_never_take_input() {
        // 2026-12-08 13:45:07 UTC
        let ms = 1_796_737_507_000;
        assert_eq!(
            file_name(ExportKind::FirewallRules, ms, 0),
            "PortLens-firewall-rules-20261208-134507Z.csv"
        );
        assert_eq!(
            file_name(ExportKind::Alerts, ms, 2),
            "PortLens-alerts-20261208-134507Z-3.csv"
        );
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(-1), (1969, 12, 31));
        assert_eq!(civil_from_days(11_016), (2000, 2, 29));
    }
}
