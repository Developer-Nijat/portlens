# Changelog

## 0.1.0 (unreleased)

First release. PortLens is a local-first Windows 11/10 x64 monitor: it observes and
explains, makes no outbound connections and never blocks anything on its own.

### Features

- **Dashboard**: CPU, memory, module health, open alerts and recent activity.
- **Processes**: live process list with start/exit detection, publisher, Authenticode
  signature, SHA-256 hash and token details (elevation, integrity level).
- **Network Monitor and Port Manager**: TCP/UDP connections and listening ports with the
  owning program, port history and a plain-language explanation of each connection.
- **Activity Timeline**: searchable history of process, connection, port, startup,
  device, alert and firewall events.
- **Privacy Monitor**: startup items from registry, startup folders, scheduled tasks and
  services, with change history; camera and microphone usage from Windows' privacy
  metadata. Read-only.
- **Security Center**: six explainable rules (SEC-001 to SEC-006) with risk scores and
  evidence; dismiss, resolve or trust.
- **Firewall Manager**: Windows Defender Firewall profiles and rules; PortLens-created
  inbound block rules through a separate helper after confirmation and Windows'
  administrator prompt, verified by reading the rule back.
- Command palette (`Ctrl+K`), CSV export of every table, in-app alert notifications,
  notification-area icon, configurable intervals and history retention.
- Recovery from a damaged database: the file is kept aside and PortLens restarts with a
  new database, after confirmation.
- Installers: NSIS (`-setup.exe`) and MSI, per-machine, firewall helper included.

### Known limits

- Notifications appear inside PortLens, not in the Windows notification center.
- The "Record process command lines" setting has no effect yet.
- Not yet verified on Windows 10; the installers are not code-signed.
