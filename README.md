<div align="center">

<img src="src-tauri/icons/app-icon.svg" alt="PortLens logo" width="112" height="112" />

# PortLens

**See what your Windows PC is doing, and why.**

Network connections, open ports, processes, startup items, camera and microphone usage and
explainable security alerts in one local, private view.

[![CI](https://github.com/Developer-Nijat/portlens/actions/workflows/ci.yml/badge.svg)](https://github.com/Developer-Nijat/portlens/actions/workflows/ci.yml)
![Version](https://img.shields.io/badge/version-0.1.0-38bdf8)
![Platform](https://img.shields.io/badge/platform-Windows%2010%20%7C%2011%20x64-0078d4)
![Tauri](https://img.shields.io/badge/Tauri-2-24c8db)
![Rust](https://img.shields.io/badge/Rust-1.100-dea584)
![License](https://img.shields.io/badge/license-proprietary-lightgrey)

[User guide](docs/USER_GUIDE.md) · [Architecture](docs/ARCHITECTURE.md) ·
[Security model](docs/SECURITY.md) · [Changelog](CHANGELOG.md)

</div>

<p align="center">
  <img src="docs/screenshots/dashboard.png" alt="PortLens Dashboard" width="900" />
</p>

---

## Why PortLens

Windows shows you pieces: Task Manager lists processes, `netstat` lists sockets, the
firewall console lists rules, and Settings hides camera history somewhere else. PortLens
puts them together. You can see **which program** opened a port, **when** it started,
**whether it is signed**, **what changed since yesterday**, and **why** something looks
unusual, in plain language.

> [!IMPORTANT]
> PortLens observes and explains. It is **not** an antivirus, EDR or packet sniffer. It
> uses no kernel driver, does no packet capture or TLS decryption, runs no shell commands,
> **never blocks anything on its own** and **sends no data off your machine**.

## Features

|     | View                  | What you get                                                                                         |
| --- | --------------------- | ---------------------------------------------------------------------------------------------------- |
| 📊  | **Dashboard**         | CPU and memory, health of every monitor, open alerts and recent activity                             |
| 🕒  | **Activity Timeline** | Process starts and exits, connections, listening ports, startup and device changes, firewall changes |
| 🛡️  | **Security Center**   | Six explainable rules, each alert with its evidence; dismiss, resolve or trust                       |
| 🌐  | **Network Monitor**   | Live TCP connections and UDP endpoints with their owning program and a per-connection explanation    |
| 🔌  | **Port Manager**      | Every listening port, the program behind it, its history, and a one-click inbound block rule         |
| ⚙️  | **Processes**         | Publisher, Authenticode signature, SHA-256 hash and token details                                    |
| 🔒  | **Privacy Monitor**   | Startup items (registry, startup folders, scheduled tasks, services) and camera/microphone usage     |
| 🧱  | **Firewall Manager**  | Windows Defender Firewall profiles and rules; manage the rules PortLens created                      |
| 🔧  | **Settings**          | Refresh intervals, history retention, notifications, database health and recovery                    |

Also: command palette (`Ctrl+K`), keyboard navigation (`Ctrl+1` ... `Ctrl+9`), CSV export
of any table, in-app notifications and a notification-area icon.

### Security rules

| Rule    | Raised when                                                                   |
| ------- | ----------------------------------------------------------------------------- |
| SEC-001 | An unsigned program makes a new outbound connection                           |
| SEC-002 | A program started after PortLens begins listening on a port                   |
| SEC-003 | A startup item is added or changed                                            |
| SEC-004 | A program opens many new connections within a minute                          |
| SEC-005 | A networked program runs from Temp, Downloads, Desktop, Public or Recycle Bin |
| SEC-006 | A program listens on a port it has not used before                            |

An alert is advice, not a verdict: every one shows the evidence that raised it.

## Screenshots

<table>
  <tr>
    <td width="50%"><img src="docs/screenshots/network.png" alt="Network Monitor" /><p align="center"><b>Network Monitor</b></p></td>
    <td width="50%"><img src="docs/screenshots/ports.png" alt="Port Manager" /><p align="center"><b>Port Manager</b></p></td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/screenshots/processes.png" alt="Processes" /><p align="center"><b>Processes</b></p></td>
    <td width="50%"><img src="docs/screenshots/security.png" alt="Security Center" /><p align="center"><b>Security Center</b></p></td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/screenshots/timeline.png" alt="Activity Timeline" /><p align="center"><b>Activity Timeline</b></p></td>
    <td width="50%"><img src="docs/screenshots/firewall.png" alt="Firewall Manager" /><p align="center"><b>Firewall Manager</b></p></td>
  </tr>
</table>

<sub>Real captures from Windows 11. IP addresses and the computer name are masked.</sub>

## Principles

- **Local first.** All history lives in a SQLite file under your profile. No telemetry, no
  accounts, no outbound connections.
- **Never fabricated.** A value Windows does not give a standard user is shown as `-` with
  the reason, never as `0` or a guess.
- **You decide.** The only change PortLens can make is a firewall block rule you confirm,
  through Windows' own administrator prompt. It never touches other programs' rules or
  startup items.
- **Least privilege.** The app runs as a standard user. A small separate helper is started
  elevated only for a confirmed firewall change, and PortLens reads the rule back to verify
  it.

## Install

1. Download `PortLens_<version>_x64-setup.exe` (or the `.msi`) from the
   [release workflow](https://github.com/Developer-Nijat/portlens/actions/workflows/release.yml).
2. Run it and approve the administrator prompt once. PortLens installs for all users under
   `Program Files`, so no other program can replace its firewall helper.
3. Start PortLens from the Start menu.

Requires Windows 11 x64 (Windows 10 x64 22H2 is the compatibility target) and the Microsoft
Edge WebView2 Runtime, which Windows 11 includes and the installer downloads if missing.

> [!NOTE]
> Builds are not code-signed yet, so SmartScreen and the firewall helper's administrator
> prompt show "Unknown publisher". See [docs/RELEASE.md](docs/RELEASE.md).

## Performance

Measured on the release build on Windows 11, Dashboard open, idle:

| Measure                      | Target   | Result     |
| ---------------------------- | -------- | ---------- |
| Startup to Dashboard         | < 3 s    | 1.3 s      |
| Idle CPU, including WebView2 | < 2 %    | 0.47 %     |
| Memory, PortLens process     | -        | ~20 MB     |
| Memory, with WebView2        | < 150 MB | 190-210 MB |

The WebView2 runtime that draws the window accounts for about 170 MB on its own.

## Architecture

```mermaid
flowchart LR
    UI["React UI<br/>Zustand · Recharts"] -- "typed IPC (ts-rs)" --> APP["src-tauri<br/>commands · scheduler · tray"]
    APP --> ENG["portlens-engines<br/>diffing · rules · explanations"]
    APP --> STO["portlens-storage<br/>SQLite · migrations"]
    ENG --> CORE["portlens-core<br/>DTOs · error codes · ports"]
    ENG --> PLAT["portlens-platform<br/>Win32 via windows-rs"]
    APP --> PLAT
    APP -. "UAC, user confirmed" .-> FW["portlens-fw-helper<br/>PortLens firewall rules only"]
```

| Layer        | Technology                                                  |
| ------------ | ----------------------------------------------------------- |
| Desktop      | Tauri 2.13 (WebView2)                                       |
| UI           | React 19, TypeScript 6, Zustand 5, Recharts 3, Vite 8       |
| Backend      | Rust 2024 edition (workspace of layered crates)             |
| Windows APIs | windows-rs 0.62                                             |
| Storage      | SQLite (rusqlite, bundled), WAL, versioned migrations       |
| IPC types    | Generated from Rust DTOs with ts-rs (`src/types/generated`) |

All `unsafe` Win32 code lives in `portlens-platform`, all SQL in `portlens-storage`. Details
in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Development

<details>
<summary><b>Requirements</b></summary>

- Windows 11 x64 (or Windows 10 x64 22H2)
- [Rust](https://rustup.rs) with the MSVC toolchain; the exact version (1.100.1) is pinned
  in `rust-toolchain.toml` and installed by rustup on first use
- Visual Studio 2022+ Build Tools with "Desktop development with C++"
- Node.js 22.13 or newer (npm 10+)
- Microsoft Edge WebView2 Runtime

</details>

```powershell
npm install                 # exact, pinned versions
npm run tauri dev           # desktop app with hot reload
npm run build:dev           # debug executable: target\debug\portlens.exe
npm run release             # release build + NSIS/MSI installers (with the firewall helper)
npm run verify              # full gate: Prettier, ESLint, tsc, Vitest, rustfmt, Clippy, cargo test
npm run bindings            # regenerate TypeScript DTOs from Rust
```

<details>
<summary><b>Individual checks</b></summary>

```powershell
npm run format:check        # Prettier
npm run lint                # ESLint (forbids direct Tauri API imports outside src/lib/ipc.ts)
npm run typecheck           # tsc --noEmit
npm test                    # Vitest (frontend)
npm run rust:fmt            # cargo fmt --check
npm run rust:lint           # cargo clippy -D warnings
npm run rust:test           # cargo test --workspace (includes real Windows API tests)
```

</details>

Running the UI with plain `npm run dev` in a browser shows explicit "needs the desktop app"
states: Windows data only comes from the Rust backend.

### Where data lives

| What     | Path                                                     |
| -------- | -------------------------------------------------------- |
| Database | `%LOCALAPPDATA%\dev.aliyev.portlens\portlens.db`         |
| Logs     | `%LOCALAPPDATA%\dev.aliyev.portlens\logs\portlens.*.log` |

Set `PORTLENS_LOG=debug` for verbose logs.

## Documentation

| For users                                       | For developers                                 |
| ----------------------------------------------- | ---------------------------------------------- |
| [User guide](docs/USER_GUIDE.md)                | [Architecture](docs/ARCHITECTURE.md)           |
| [Security model](docs/SECURITY.md)              | [IPC API](docs/API.md)                         |
| [Changelog](CHANGELOG.md)                       | [Database](docs/DATABASE.md)                   |
| [Windows APIs and limits](docs/WINDOWS_APIS.md) | [Testing](docs/TESTING.md)                     |
| [Roadmap](docs/ROADMAP.md)                      | [Release process and signing](docs/RELEASE.md) |
| [Product requirements](docs/PRD.md)             |                                                |

## Status

Version **0.1.0**, all ten roadmap phases built. Not yet verified on Windows 10 and not
code-signed. See [docs/ROADMAP.md](docs/ROADMAP.md).

## License

Proprietary, all rights reserved. See [LICENSE](LICENSE).

<div align="center"><sub>Built with Tauri, React and Rust. Your data stays on your PC.</sub></div>
