mod audit;
mod consent;
mod files;
mod launch;
mod ledger;
mod policy_v2;
mod service;
mod token;

use anyhow::{ensure, Result};
use std::{ffi::c_void, io, ptr::null_mut};
use windows_sys::Win32::{
    Foundation::{CloseHandle, LocalFree, HANDLE, INVALID_HANDLE_VALUE},
    Security::{
        Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1},
        GetSecurityDescriptorDacl, ACL, SECURITY_ATTRIBUTES,
    },
};

pub use service::dispatch;

fn check(ok: i32) -> Result<()> {
    if ok == 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(())
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

struct Handle(HANDLE);
// The wrapper exclusively owns a kernel handle, which Windows permits threads to transfer.
unsafe impl Send for Handle {}
impl Handle {
    fn new(value: HANDLE) -> Result<Self> {
        if value.is_null() || value == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error().into());
        }
        Ok(Self(value))
    }
}
impl Drop for Handle {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

struct Local(*mut c_void);
impl Drop for Local {
    fn drop(&mut self) {
        unsafe { LocalFree(self.0) };
    }
}

struct SecurityDescriptor(Local);
impl SecurityDescriptor {
    fn new(sddl: &str) -> Result<Self> {
        let mut ptr = null_mut();
        check(unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide(sddl).as_ptr(),
                SDDL_REVISION_1,
                &mut ptr,
                null_mut(),
            )
        })?;
        Ok(Self(Local(ptr)))
    }
    fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.0 .0,
            bInheritHandle: 0,
        }
    }
    fn dacl(&self) -> Result<*mut ACL> {
        let mut acl = null_mut();
        let (mut present, mut defaulted) = (0, 0);
        check(unsafe {
            GetSecurityDescriptorDacl(self.0 .0, &mut present, &mut acl, &mut defaulted)
        })?;
        ensure!(
            present != 0 && !acl.is_null(),
            "missing security descriptor DACL"
        );
        Ok(acl)
    }
}
