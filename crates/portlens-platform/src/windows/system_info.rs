//! `SystemInfoProvider` for Windows.
//!
//! | Data              | Source                                                        |
//! |-------------------|---------------------------------------------------------------|
//! | OS version/edition| `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion` (RegGetValueW) |
//! | Architecture      | `GetNativeSystemInfo` (native, not WOW64-emulated, view)      |
//! | Logical CPUs      | `GetActiveProcessorCount(ALL_PROCESSOR_GROUPS)` (>64 CPUs OK)  |
//! | Memory            | `GlobalMemoryStatusEx`                                        |
//! | CPU times         | `GetSystemTimes`                                              |
//! | Uptime            | `GetTickCount64`                                              |
//! | Computer name     | `GetComputerNameExW(ComputerNameDnsHostname)`                 |
//! | Elevation         | `OpenProcessToken` + `GetTokenInformation`                    |

use portlens_core::error::{AppError, AppResult, ErrorCode};
use portlens_core::ports::SystemInfoProvider;
use portlens_core::system::{
    CpuArchitecture, CpuTimes, HardwareInfo, MemoryStatus, OsInfo, PrivilegeInfo, is_supported_os,
    is_windows11, normalize_product_name,
};
use portlens_core::time::filetime_parts_to_u64;
use windows::Win32::Foundation::{ERROR_MORE_DATA, FILETIME, WIN32_ERROR};
use windows::Win32::System::Registry::HKEY_LOCAL_MACHINE;
use windows::Win32::System::SystemInformation::{
    ComputerNameDnsHostname, GetComputerNameExW, GetNativeSystemInfo, GetTickCount64,
    GlobalMemoryStatusEx, MEMORYSTATUSEX, PROCESSOR_ARCHITECTURE, PROCESSOR_ARCHITECTURE_AMD64,
    PROCESSOR_ARCHITECTURE_ARM64, PROCESSOR_ARCHITECTURE_INTEL, SYSTEM_INFO,
};
use windows::Win32::System::Threading::{
    ALL_PROCESSOR_GROUPS, GetActiveProcessorCount, GetSystemTimes,
};
use windows::core::PWSTR;

use super::error::{win32_error, win32_status};
use super::registry::{RegRead, read_dword, read_string};
use super::token::current_privileges;

const NT_CURRENT_VERSION: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";

#[derive(Default)]
pub struct WindowsSystemInfo;

impl WindowsSystemInfo {
    pub fn new() -> Self {
        Self
    }
}

impl SystemInfoProvider for WindowsSystemInfo {
    fn os_info(&self) -> AppResult<OsInfo> {
        let reg_str = |name| read_string(HKEY_LOCAL_MACHINE, NT_CURRENT_VERSION, name);
        let reg_dword = |name| read_dword(HKEY_LOCAL_MACHINE, NT_CURRENT_VERSION, name);

        // The build number is the one value we cannot do without.
        let build_number = match reg_str("CurrentBuildNumber") {
            RegRead::Value(s) => s.trim().parse::<u32>().map_err(|_| {
                AppError::new(
                    ErrorCode::SystemQueryFailed,
                    "Windows build number is malformed",
                )
            })?,
            RegRead::Missing => {
                return Err(AppError::new(
                    ErrorCode::UnsupportedEnvironment,
                    "Windows build number is not available",
                ));
            }
            RegRead::Failed(code) => {
                return Err(win32_status(
                    ErrorCode::SystemQueryFailed,
                    "RegGetValueW(CurrentBuildNumber)",
                    WIN32_ERROR(code),
                ));
            }
        };
        // CurrentMajorVersionNumber exists since Windows 10; older systems are unsupported anyway.
        let major_version = reg_dword("CurrentMajorVersionNumber").ok().unwrap_or(0);
        let minor_version = reg_dword("CurrentMinorVersionNumber").ok().unwrap_or(0);
        let raw_product = reg_str("ProductName")
            .ok()
            .unwrap_or_else(|| "Windows".to_string());

        Ok(OsInfo {
            product_name: normalize_product_name(&raw_product, build_number),
            edition_id: reg_str("EditionID").ok(),
            display_version: reg_str("DisplayVersion").ok(),
            major_version,
            minor_version,
            build_number,
            ubr: reg_dword("UBR").ok(),
            installation_type: reg_str("InstallationType").ok(),
            is_windows11: is_windows11(major_version, build_number),
            is_supported: is_supported_os(major_version, build_number),
        })
    }

    fn hardware_info(&self) -> AppResult<HardwareInfo> {
        let mut si = SYSTEM_INFO::default();
        // SAFETY: `si` is a valid, writable SYSTEM_INFO; the call cannot fail.
        unsafe { GetNativeSystemInfo(&mut si) };
        // SAFETY: GetNativeSystemInfo always initialises the processor-architecture view of the union.
        let arch = unsafe { si.Anonymous.Anonymous.wProcessorArchitecture };

        // SAFETY: plain query with no pointers.
        let mut logical = unsafe { GetActiveProcessorCount(ALL_PROCESSOR_GROUPS) };
        if logical == 0 {
            // Fallback: count in the current processor group only (<= 64).
            logical = si.dwNumberOfProcessors;
        }

        let mem = self.memory_status()?;
        Ok(HardwareInfo {
            architecture: map_architecture(arch),
            logical_processors: logical,
            total_physical_memory_bytes: mem.total_bytes,
        })
    }

    fn computer_name(&self) -> AppResult<Option<String>> {
        let mut size: u32 = 0;
        // SAFETY: a null buffer with size 0 asks for the required length (incl. NUL) in `size`.
        let probe = unsafe { GetComputerNameExW(ComputerNameDnsHostname, None, &mut size) };
        match probe {
            Ok(()) => return Ok(Some(String::new())),
            Err(e) if e.code() == ERROR_MORE_DATA.to_hresult() => {}
            Err(e) => {
                tracing::warn!(target: "platform", hresult = e.code().0, "computer name unavailable");
                return Ok(None);
            }
        }
        if size == 0 || size > 1024 {
            return Ok(None);
        }
        let mut buf = vec![0u16; size as usize];
        // SAFETY: `buf` holds `size` UTF-16 units; on success `size` is set to the length
        // written, excluding the terminating NUL.
        let r = unsafe {
            GetComputerNameExW(
                ComputerNameDnsHostname,
                Some(PWSTR(buf.as_mut_ptr())),
                &mut size,
            )
        };
        match r {
            Ok(()) => Ok(Some(String::from_utf16_lossy(
                &buf[..(size as usize).min(buf.len())],
            ))),
            Err(e) => {
                tracing::warn!(target: "platform", hresult = e.code().0, "computer name unavailable");
                Ok(None)
            }
        }
    }

    fn memory_status(&self) -> AppResult<MemoryStatus> {
        let mut ms = MEMORYSTATUSEX {
            dwLength: std::mem::size_of::<MEMORYSTATUSEX>() as u32,
            ..Default::default()
        };
        // SAFETY: `ms` is writable and `dwLength` is set as the API requires.
        unsafe { GlobalMemoryStatusEx(&mut ms) }
            .map_err(|e| win32_error(ErrorCode::SystemQueryFailed, "GlobalMemoryStatusEx", &e))?;
        Ok(MemoryStatus::from_total_available(
            ms.ullTotalPhys,
            ms.ullAvailPhys,
        ))
    }

    fn cpu_times(&self) -> AppResult<CpuTimes> {
        let (mut idle, mut kernel, mut user) = (
            FILETIME::default(),
            FILETIME::default(),
            FILETIME::default(),
        );
        // SAFETY: all three out pointers reference valid, writable FILETIMEs.
        unsafe { GetSystemTimes(Some(&mut idle), Some(&mut kernel), Some(&mut user)) }
            .map_err(|e| win32_error(ErrorCode::SystemQueryFailed, "GetSystemTimes", &e))?;
        let ft = |f: FILETIME| filetime_parts_to_u64(f.dwLowDateTime, f.dwHighDateTime);
        Ok(CpuTimes {
            idle: ft(idle),
            kernel: ft(kernel),
            user: ft(user),
        })
    }

    fn uptime_ms(&self) -> AppResult<u64> {
        // SAFETY: plain query with no pointers; does not wrap (64-bit).
        Ok(unsafe { GetTickCount64() })
    }

    fn privileges(&self) -> AppResult<PrivilegeInfo> {
        current_privileges()
    }
}

fn map_architecture(arch: PROCESSOR_ARCHITECTURE) -> CpuArchitecture {
    match arch {
        PROCESSOR_ARCHITECTURE_AMD64 => CpuArchitecture::X64,
        PROCESSOR_ARCHITECTURE_ARM64 => CpuArchitecture::Arm64,
        PROCESSOR_ARCHITECTURE_INTEL => CpuArchitecture::X86,
        _ => CpuArchitecture::Unknown,
    }
}
