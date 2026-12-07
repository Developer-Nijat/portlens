//! RAII wrapper for kernel handles.

use windows::Win32::Foundation::{CloseHandle, HANDLE};

/// Owns a handle and closes it on drop.
pub(crate) struct OwnedHandle(HANDLE);

impl OwnedHandle {
    /// Takes ownership of `handle`. The caller must have received it from an API that
    /// transfers ownership (e.g. `OpenProcessToken`) and must not close it elsewhere.
    pub(crate) fn new(handle: HANDLE) -> Self {
        Self(handle)
    }

    pub(crate) fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: we own this handle exclusively (see `new`) and close it exactly once.
            // A close failure cannot be recovered from here, so it is only logged.
            if let Err(e) = unsafe { CloseHandle(self.0) } {
                tracing::warn!(target: "platform", hresult = e.code().0, "CloseHandle failed");
            }
        }
    }
}
