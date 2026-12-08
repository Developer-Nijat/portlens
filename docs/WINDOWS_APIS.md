# Windows APIs, requirements and limitations

## In use

| Data                        | API                                                                                                                                                                | Admin        | Notes                                                                                                                  |
| --------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ------------ | ---------------------------------------------------------------------------------------------------------------------- |
| OS version, edition         | `RegGetValueW` on `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`                                                                                              | No           | Typed reads (`RRF_RT_REG_SZ`/`DWORD`); a type mismatch is reported, not misread                                        |
| Architecture                | `GetNativeSystemInfo`                                                                                                                                              | No           | Native view, correct under WOW64                                                                                       |
| Logical processors          | `GetActiveProcessorCount(ALL_PROCESSOR_GROUPS)`                                                                                                                    | No           | Counts >64 CPUs; falls back to `SYSTEM_INFO.dwNumberOfProcessors`                                                      |
| Physical memory             | `GlobalMemoryStatusEx`                                                                                                                                             | No           |                                                                                                                        |
| CPU utilisation             | `GetSystemTimes` (two samples)                                                                                                                                     | No           | Kernel time includes idle: busy = (kernel + user - idle) / (kernel + user)                                             |
| Uptime / boot time          | `GetTickCount64`                                                                                                                                                   | No           | Boot time = now - uptime                                                                                               |
| Computer name               | `GetComputerNameExW(ComputerNameDnsHostname)`                                                                                                                      | No           | Optional: `None` if unavailable                                                                                        |
| Elevation state             | `OpenProcessToken` + `GetTokenInformation(TokenElevation, TokenElevationType)`                                                                                     | No           |                                                                                                                        |
| Process list (2)            | `CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS)`, `Process32FirstW/NextW`                                                                                            | No           | Name, PID, parent PID, thread count for every process, including denied ones                                           |
| Process handle (2)          | `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)`                                                                                                                   | Sometimes    | `ERROR_ACCESS_DENIED` -> "Access denied"; `ERROR_INVALID_PARAMETER` -> exited                                          |
| Creation time, CPU time (2) | `GetProcessTimes`                                                                                                                                                  | Sometimes    | A nonzero exit time means exited (a handle can keep an exited process queryable)                                       |
| Executable path (2)         | `QueryFullProcessImageNameW`                                                                                                                                       | Sometimes    | Buffer grows to 32768 chars on `ERROR_INSUFFICIENT_BUFFER`                                                             |
| Memory (2)                  | `GetProcessMemoryInfo(PROCESS_MEMORY_COUNTERS_EX)`                                                                                                                 | Sometimes    | Working set and private bytes                                                                                          |
| Handles, session (2)        | `GetProcessHandleCount`, `ProcessIdToSessionId`                                                                                                                    | Sometimes    |                                                                                                                        |
| User, elevation (2)         | `OpenProcessToken(TOKEN_QUERY)`, `GetTokenInformation(TokenUser, TokenElevation)`, `LookupAccountSidW`                                                             | Sometimes    | On demand only (detail panel)                                                                                          |
| TCP table (3)               | `GetExtendedTcpTable(TCP_TABLE_OWNER_PID_ALL)`, `AF_INET` + `AF_INET6`                                                                                             | No           | Growing buffer with retries; ports/addresses converted from network byte order                                         |
| UDP table (3)               | `GetExtendedUdpTable(UDP_TABLE_OWNER_PID)`, `AF_INET` + `AF_INET6`                                                                                                 | No           | Endpoints only: no peer, no state                                                                                      |
| Architecture (2)            | `IsWow64Process2`                                                                                                                                                  | Sometimes    | On demand; `IMAGE_FILE_MACHINE_UNKNOWN` means native                                                                   |
| Signature (4)               | `WinVerifyTrust(WINTRUST_ACTION_GENERIC_VERIFY_V2)`, `WTD_UI_NONE`, `WTD_REVOKE_NONE`, `WTD_CACHE_ONLY_URL_RETRIEVAL`                                              | No           | Embedded first; `TRUST_E_NOSIGNATURE` falls back to catalogs                                                           |
| Catalog (4)                 | `CryptCATAdminAcquireContext2(SHA256)`, `CryptCATAdminCalcHashFromFileHandle2`, `CryptCATAdminEnumCatalogFromHash`, `CryptCATCatalogInfoFromContext`               | No           | Most built-in Windows binaries are catalog-signed                                                                      |
| Publisher (4)               | `WTHelperProvDataFromStateData`, `WTHelperGetProvSignerFromChain`, `CertGetNameStringW(CERT_NAME_SIMPLE_DISPLAY_TYPE)`                                             | No           |                                                                                                                        |
| Startup registry (6)        | `RegOpenKeyExW(KEY_READ)`, `RegEnumValueW` on `Run`/`RunOnce` (HKCU; HKLM 64-bit view and `WOW6432Node`)                                                           | No           | Unnamed default values ignored; values over 64 KiB skipped                                                             |
| Startup enabled state (6)   | `Explorer\StartupApproved\{Run,Run32,StartupFolder}` binary values                                                                                                 | No           | First byte even = enabled, odd = disabled; absent = not recorded                                                       |
| Startup folders (6)         | `SHGetKnownFolderPath(FOLDERID_Startup, FOLDERID_CommonStartup)`, `IShellLinkW::GetPath(SLGP_RAWPATH)`                                                             | No           | Shortcut targets resolved without running anything                                                                     |
| Scheduled tasks (6)         | `ITaskService` (COM): `GetFolder`, `GetFolders`, `GetTasks(TASK_ENUM_HIDDEN)`, triggers, `IExecAction`                                                             | No           | Only tasks with a logon or boot trigger; folders the user cannot read are counted and reported                         |
| Environment expansion (6)   | `ExpandEnvironmentStringsW`                                                                                                                                        | No           | For `%VAR%` in startup commands                                                                                        |
| Camera/microphone (6)       | `HKCU\...\CapabilityAccessManager\ConsentStore\{webcam,microphone}` (+ `NonPackaged`), HKLM for the device setting                                                 | No           | `LastUsedTimeStart/Stop` (FILETIME), `Value` = Allow/Deny                                                              |
| Firewall state (8)          | `INetFwPolicy2` (COM): `CurrentProfileTypes`, `FirewallEnabled`, `DefaultInbound/OutboundAction`, `BlockAllInboundTraffic`, `Rules` enumerated with `IEnumVARIANT` | No           | Store-app rules have indirect names (`@{...}`) that `INetFwRules::Item` cannot look up; PortLens rules use plain names |
| Firewall changes (8)        | `INetFwRules::Add/Remove`, `INetFwRule::Set*`, in `portlens-fw-helper.exe` started with `ShellExecuteExW("runas")`                                                 | Yes (prompt) | `E_ACCESSDENIED` without approval; the helper exits with a result code and the app reads the rule back                 |
| Downloads folder (9)        | `SHGetKnownFolderPath(FOLDERID_Downloads)`                                                                                                                         | No           | CSV export target; the export fails with `PL-SYS-002` if Windows reports none                                          |
| Notification area (9)       | `Shell_NotifyIcon` through Tauri's `tray-icon` feature; `FlashWindowEx` through `requestUserAttention`                                                             | No           | Icon creation failure is logged and the app runs without it                                                            |
| ETW providers (5)           | `TdhEnumerateProviders`                                                                                                                                            | No           | Checks Kernel-Process, Kernel-Network and TCPIP are registered                                                         |
| ETW session probe (5)       | `StartTraceW(EVENT_TRACE_REAL_TIME_MODE)` then `ControlTraceW(EVENT_TRACE_CONTROL_STOP)`                                                                           | Yes          | No provider enabled, no event read; only answers "may this user create a session". Denied for standard users           |
| SHA-256 (4)                 | `sha2` crate over a streamed `ReadFile`                                                                                                                            | No           |                                                                                                                        |

### Known Windows quirks handled

- Windows 11 still reports `ProductName = "Windows 10 ..."` and major version 10. PortLens
  derives Windows 11 from build >= 22000 and corrects the name (`normalize_product_name`).
- `DisplayVersion` does not exist on Windows 10 before 20H2; it is shown as missing.
- `GetSystemTimes` counters can be non-monotonic around sleep/hibernate; such deltas return
  "no value" instead of a wrong percentage.

## Hard limitations (by design or by Windows)

- **Camera/microphone**: Windows has no public API that reports every camera/microphone use
  by every app in real time. PortLens shows what Windows records (ConsentStore
  timestamps), labelled "Limited visibility". Windows keeps only the last session per app,
  and apps that open the device without the capability access manager are not recorded.
  A start without a stop whose program is no longer running is shown as stale, not in use.
- **Startup changes** have no Windows timestamp: they are detected by scans every minute
  (and at start-up for changes made while PortLens was closed), so times are detection times.
- **UDP** is connectionless: endpoints have no remote peer or state.
- **Connections** are polled every `networkRefreshSecs`: short-lived connections between two
  snapshots are not seen, and open/close times are detection times.
- **Direction** is inferred (inbound when the owning process listens on the local port).
  It is not observed from the handshake, so it can be wrong for unusual socket setups.
- **TIME_WAIT** rows have no owner (PID 0) in Windows; PortLens keeps the original owner
  when it saw the connection before, otherwise shows "No owner".
- No reverse DNS or geo-IP lookups are made: addresses stay on the machine.
- **Signatures**: revocation is checked only against locally cached data (no network), so a
  recently revoked certificate can still show as valid. The cache is invalidated by file
  size or last-write time; a file altered while preserving both is re-checked only when the
  stamp changes. Files the user cannot read show "Not readable" and are retried every 10 min.
  A valid signature identifies the publisher; it is not proof that a program is safe.
- A **firewall rule** filters traffic; it does not close a port.
- **Process access**: protected processes and other users' processes deny
  `PROCESS_QUERY_LIMITED_INFORMATION` to a standard user (on a typical Windows 11 machine
  about half of all processes, mostly services). They are listed as "Access denied" with name,
  PID, parent PID and threads from Toolhelp; nothing else is guessed. Some stay protected even
  when elevated.
- **Process lifecycle** is detected by snapshot diffing (every `processRefreshSecs`). Exit times
  are detection times; a process that starts and exits between two snapshots is not seen.
  Exact real-time lifecycle needs ETW (phase 5, provider-dependent).
- **Architecture**: an x64 process emulated on ARM64 is reported by `IsWow64Process2` as
  native (unknown machine), so it shows the native architecture.
- **CPU %** per process is its share of total CPU capacity (all logical processors = 100%), the
  same scale as the system CPU figure.
- No packet capture, no payload inspection, no TLS decryption, no kernel driver.

## Supported Windows versions

- Windows 11 x64: primary target, tested (build 26300 during phase 1).
- Windows 10 x64 22H2: compatibility target (mainstream support ended 2025-10-14).
- Older than Windows 10 (build < 10240): reported as unsupported (PL-SYS-001).
- WebView2 Runtime is required; the installer bootstraps it if missing.
