# PortLens user guide

PortLens shows what is happening on your Windows PC: which programs run, which network
connections and ports they use, what starts with Windows, which apps used the camera or
microphone, and what looks unusual. Everything stays on your computer. PortLens makes no
outbound connections and sends no telemetry.

PortLens only observes and explains. It is not an antivirus: it never blocks, closes,
deletes or quarantines anything on its own. The only change it can make is a Windows
Defender Firewall block rule that you create yourself, after a confirmation and Windows'
administrator prompt.

## Install and start

- Requirements: Windows 11 x64 (Windows 10 x64 22H2 is the compatibility target),
  Microsoft Edge WebView2 Runtime (included in Windows 11; the installer downloads it if it
  is missing).
- Run `PortLens_<version>_x64-setup.exe` (or the `.msi`). The installer asks for
  administrator rights once because PortLens is installed for all users under
  `Program Files`, so that the firewall helper cannot be replaced by other programs.
- PortLens itself runs as a standard user. It asks for administrator approval only when you
  confirm a firewall change.
- Closing the window quits PortLens. The notification-area icon offers Show, Security
  Center and Quit.

## Views

Switch views with the sidebar, `Ctrl+1` ... `Ctrl+9`, or the command palette
(`Ctrl+K` or `Ctrl+P`, or "Search" in the top bar), which also finds running processes and
listening ports.

| View              | What it shows                                                                                                   |
| ----------------- | --------------------------------------------------------------------------------------------------------------- |
| Dashboard         | CPU and memory, module health, open alerts and recent activity                                                  |
| Activity Timeline | Process starts and exits, connections, listening ports, startup and device changes, alerts and firewall changes |
| Security Center   | Alerts with their evidence and a plain-language explanation; dismiss, resolve or trust                          |
| Network Monitor   | Live TCP connections and UDP endpoints with their owning program, and an explanation per connection             |
| Port Manager      | Listening ports, the program behind each, its history, and an inbound block rule                                |
| Processes         | Running programs with publisher, signature, hash and token details                                              |
| Privacy Monitor   | Startup items (registry, startup folders, scheduled tasks, services) and camera/microphone usage                |
| Firewall Manager  | Windows Firewall profiles and rules; PortLens-created rules can be disabled, enabled or removed                 |
| Settings          | Refresh intervals, history retention, notifications, local storage                                              |

Every table can be filtered and sorted, and "Export CSV" saves the visible rows to your
Downloads folder (`PortLens-<table>-<time>.csv`).

When a value is not available (for example a protected system process that Windows does
not let a standard user open), PortLens shows `-` with the reason instead of a guess.

## Alerts

| Rule    | Raised when                                                                                             |
| ------- | ------------------------------------------------------------------------------------------------------- |
| SEC-001 | An unsigned program makes a new outbound connection                                                     |
| SEC-002 | A program started after PortLens begins listening on a port                                             |
| SEC-003 | A startup item is added or changed                                                                      |
| SEC-004 | A program opens many new connections within a minute                                                    |
| SEC-005 | A program that uses the network runs from a temporary, Downloads, Desktop, Public or Recycle Bin folder |
| SEC-006 | A program listens on a port it has not used before                                                      |

An alert is advice, not a verdict. Open it to see the evidence. "Dismiss" closes it;
"Dismiss and trust" also stops that rule for that program (undo it in the trusted list of
the Security Center). With "Notifications" on, new alerts appear in the corner of the window
and the taskbar button flashes when PortLens is in the background.

## Blocking a port

In Port Manager choose "Block inbound connections" for a port, review the exact rule PortLens will create, and
confirm. Windows then shows its administrator prompt for `portlens-fw-helper.exe`; if you
decline, nothing changes. PortLens reads the rule back from Windows and reports whether it
is in place. PortLens never changes rules it did not create.

## Data, history and privacy

- Data: `%LOCALAPPDATA%\dev.aliyev.portlens\portlens.db` (SQLite). Logs:
  `%LOCALAPPDATA%\dev.aliyev.portlens\logs`.
- History older than the retention setting (default 30 days) is deleted every hour;
  Settings shows rows per table and an "Apply now" button.
- PortLens never reads command lines, window titles, file contents or network payloads.
- The `-setup.exe` uninstaller has a "Delete the application data" option; otherwise (and
  with the `.msi`) the data folder stays in place, and deleting it removes all history.

## If the database is damaged

If the database file cannot be read, monitoring keeps working without history and
Settings shows "Database unavailable (PL-DB-001)". When the file itself is damaged,
"Start with a new database" renames it to `portlens.damaged-<time>.db` in the same folder
(nothing is deleted) and restarts PortLens with an empty database. If the database is in
use by another program or was created by a newer PortLens version, this option is not
offered; see the log file for the reason.

## Error codes

| Code        | Meaning                                                          |
| ----------- | ---------------------------------------------------------------- |
| PL-NET-001  | The Windows TCP/UDP table could not be read                      |
| PL-NET-002  | Connection metadata is incomplete                                |
| PL-PROC-001 | Windows denied access to a process (normal for protected ones)   |
| PL-PROC-002 | The process has exited                                           |
| PL-PRIV-001 | Camera/microphone usage metadata is unavailable                  |
| PL-FW-001   | Firewall state could not be read                                 |
| PL-FW-002   | A firewall change failed or was declined                         |
| PL-DB-001   | The local database is unavailable                                |
| PL-DB-002   | A database migration failed (for example, a newer database file) |
| PL-ETW-001  | ETW sessions are not available (PortLens uses snapshots instead) |
| PL-SYS-001  | Not supported in this environment                                |
| PL-SYS-002  | A Windows query failed                                           |
| PL-VAL-001  | Invalid input                                                    |
| PL-APP-001  | Unexpected error                                                 |

## Known limits

- Camera/microphone usage comes from Windows' privacy metadata: it shows which app used a
  device and when, not what was captured, and some apps are not listed by Windows.
- Short-lived connections between two refreshes (default 2 s) can be missed.
- Notifications are shown inside PortLens, not in the Windows notification center.
- The "Record process command lines" setting has no effect in this version.
