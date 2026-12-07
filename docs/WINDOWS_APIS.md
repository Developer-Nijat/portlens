# Windows APIs, requirements and limitations

## In use (phase 1)

| Data                | API                                                                            | Admin | Notes                                                                           |
| ------------------- | ------------------------------------------------------------------------------ | ----- | ------------------------------------------------------------------------------- |
| OS version, edition | `RegGetValueW` on `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`          | No    | Typed reads (`RRF_RT_REG_SZ`/`DWORD`); a type mismatch is reported, not misread |
| Architecture        | `GetNativeSystemInfo`                                                          | No    | Native view, correct under WOW64                                                |
| Logical processors  | `GetActiveProcessorCount(ALL_PROCESSOR_GROUPS)`                                | No    | Counts >64 CPUs; falls back to `SYSTEM_INFO.dwNumberOfProcessors`               |
| Physical memory     | `GlobalMemoryStatusEx`                                                         | No    |                                                                                 |
| CPU utilisation     | `GetSystemTimes` (two samples)                                                 | No    | Kernel time includes idle: busy = (kernel + user - idle) / (kernel + user)      |
| Uptime / boot time  | `GetTickCount64`                                                               | No    | Boot time = now - uptime                                                        |
| Computer name       | `GetComputerNameExW(ComputerNameDnsHostname)`                                  | No    | Optional: `None` if unavailable                                                 |
| Elevation state     | `OpenProcessToken` + `GetTokenInformation(TokenElevation, TokenElevationType)` | No    |                                                                                 |

### Known Windows quirks handled

- Windows 11 still reports `ProductName = "Windows 10 ..."` and major version 10. PortLens
  derives Windows 11 from build >= 22000 and corrects the name (`normalize_product_name`).
- `DisplayVersion` does not exist on Windows 10 before 20H2; it is shown as missing.
- `GetSystemTimes` counters can be non-monotonic around sleep/hibernate; such deltas return
  "no value" instead of a wrong percentage.

## Planned (later phases)

| Phase | Data                       | API                                                                                                       | Admin               |
| ----- | -------------------------- | --------------------------------------------------------------------------------------------------------- | ------------------- |
| 2     | Process enumeration        | `CreateToolhelp32Snapshot`, `Process32FirstW/NextW`                                                       | No                  |
| 2/4   | Process metadata, CPU, RAM | `OpenProcess`, `QueryFullProcessImageNameW`, `GetProcessTimes`, `GetProcessMemoryInfo`, `IsWow64Process2` | Sometimes           |
| 3     | TCP / UDP tables           | `GetExtendedTcpTable`, `GetExtendedUdpTable` (IPv4 + IPv6)                                                | Usually no          |
| 4     | Signatures                 | `WinVerifyTrust` (+ SHA-256 hashing, cached)                                                              | No                  |
| 5     | Events                     | ETW (provider-dependent), snapshot diffing as primary                                                     | Depends on provider |
| 6     | Startup                    | Registry Run/RunOnce, Startup folders, Task Scheduler metadata                                            | Source-dependent    |
| 6     | Camera/microphone          | `CapabilityAccessManager\ConsentStore` registry metadata                                                  | Source-dependent    |
| 8     | Firewall                   | `INetFwPolicy2`, `INetFwRules`, `INetFwRule` (COM)                                                        | Yes, for changes    |

## Hard limitations (by design or by Windows)

- **Camera/microphone**: Windows has no public API that reports every camera/microphone use
  by every app in real time. PortLens will show what Windows records (ConsentStore
  timestamps), labelled best-effort, and "Limited visibility" otherwise.
- **UDP** is connectionless: endpoints have no remote peer or state.
- A **firewall rule** filters traffic; it does not close a port.
- **Process access**: protected processes and other users' processes can deny
  `PROCESS_QUERY_LIMITED_INFORMATION`; this will be shown as "Access denied", not hidden.
- No packet capture, no payload inspection, no TLS decryption, no kernel driver.

## Supported Windows versions

- Windows 11 x64: primary target, tested (build 26300 during phase 1).
- Windows 10 x64 22H2: compatibility target (mainstream support ended 2025-10-14).
- Older than Windows 10 (build < 10240): reported as unsupported (PL-SYS-001).
- WebView2 Runtime is required; the installer bootstraps it if missing.
