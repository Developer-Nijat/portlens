# PortLens

Local-first Windows desktop security intelligence: network connections, ports, processes,
privacy metadata, explainable security detections, activity history and user-approved
Windows Defender Firewall management, in one correlated view.

PortLens is **not** an antivirus, EDR or packet sniffer. It uses no kernel driver, does no
packet interception or TLS decryption, never blocks anything automatically and sends no data
off the machine.

> Status: **Phase 10 of 10**, version 0.1.0 (all modules built; installers, CI, database
> recovery and user documentation added). Not yet verified on Windows 10 and not
> code-signed. See [docs/ROADMAP.md](docs/ROADMAP.md) and [CHANGELOG.md](CHANGELOG.md).

## Stack

| Layer        | Technology                                                  |
| ------------ | ----------------------------------------------------------- |
| Desktop      | Tauri 2.13 (WebView2)                                       |
| UI           | React 19, TypeScript 6, Zustand 5, Recharts 3, Vite 8       |
| Backend      | Rust 2024 edition (workspace of layered crates)             |
| Windows APIs | windows-rs 0.62                                             |
| Storage      | SQLite (rusqlite, bundled), WAL, versioned migrations       |
| IPC types    | Generated from Rust DTOs with ts-rs (`src/types/generated`) |

## Requirements (Windows development)

- Windows 11 x64 (primary) or Windows 10 x64 22H2 (compatibility target)
- [Rust](https://rustup.rs) stable, MSVC toolchain (`x86_64-pc-windows-msvc`), 1.88 or newer
- Visual Studio 2022+ Build Tools with "Desktop development with C++" (MSVC + Windows SDK)
- Node.js 22.13 or newer (npm 10+)
- Microsoft Edge WebView2 Runtime (preinstalled on Windows 11)

## Commands

```powershell
npm install                 # exact, pinned versions (see .npmrc save-exact)
npm run tauri dev           # run the desktop app with hot reload
npm run build:dev           # debug executable: target\debug\portlens.exe
npm run release             # release build + NSIS/MSI installers (with the firewall helper)

npm run verify              # everything below, as CI would run it
npm run format:check        # Prettier
npm run lint                # ESLint (also forbids direct Tauri API imports outside src/lib/ipc.ts)
npm run typecheck           # tsc --noEmit
npm test                    # Vitest (frontend)
npm run rust:fmt            # cargo fmt --check
npm run rust:lint           # cargo clippy -D warnings
npm run rust:test           # cargo test --workspace (includes real Windows API tests)
npm run bindings            # regenerate TypeScript DTOs from Rust
```

Running the UI with plain `npm run dev` in a browser shows explicit "needs the desktop app"
states: Windows data only comes from the Rust backend.

## Where data lives

| What     | Path                                                     |
| -------- | -------------------------------------------------------- |
| Database | `%LOCALAPPDATA%\dev.aliyev.portlens\portlens.db`         |
| Logs     | `%LOCALAPPDATA%\dev.aliyev.portlens\logs\portlens.*.log` |

Set `PORTLENS_LOG=debug` for verbose logs.

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [IPC API](docs/API.md)
- [Database](docs/DATABASE.md)
- [Security model](docs/SECURITY.md)
- [Windows APIs and limitations](docs/WINDOWS_APIS.md)
- [Testing](docs/TESTING.md)
- [User guide](docs/USER_GUIDE.md)
- [Release process and signing](docs/RELEASE.md)
- [Changelog](CHANGELOG.md)
- [Roadmap and checklist](docs/ROADMAP.md)
- [Product requirements (PRD)](docs/PRD.md)

## License

Proprietary, all rights reserved. See [LICENSE](LICENSE).
