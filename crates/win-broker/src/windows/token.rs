use super::{check, wide, Handle, Local, SecurityDescriptor};
use anyhow::{ensure, Context, Result};
use std::{
    ffi::c_void,
    mem::{offset_of, size_of, size_of_val},
    ptr::{null, null_mut},
    slice,
};
use win_common::{elevation_marker_sid, TokenIdentity};
use win_ipc::PipePeer;
use windows_sys::Win32::{
    Foundation::{FILETIME, HANDLE, LUID, NTSTATUS},
    Security::{Authentication::Identity::*, Authorization::ConvertStringSidToSidW, *},
    System::{
        SystemServices::{SE_GROUP_ENABLED, SE_GROUP_USE_FOR_DENY_ONLY},
        Threading::{
            GetProcessTimes, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
        },
        WindowsProgramming::GetComputerNameW,
    },
};

pub const ADMINISTRATORS: &str = "S-1-5-32-544";
pub const MARKER_ATTRIBUTES: u32 = 7;
const LOGON_ID: u32 = 0xc000_0000;
const TOKEN_RIGHTS: TOKEN_ACCESS_MASK = TOKEN_ASSIGN_PRIMARY
    | TOKEN_DUPLICATE
    | TOKEN_QUERY
    | TOKEN_ADJUST_DEFAULT
    | TOKEN_ADJUST_SESSIONID;

pub struct Sid(Local);
impl Sid {
    pub fn new(sid: &str) -> Result<Self> {
        let mut value = null_mut();
        check(unsafe { ConvertStringSidToSidW(wide(sid).as_ptr(), &mut value) })?;
        Ok(Self(Local(value)))
    }
    fn raw(&self) -> PSID {
        self.0 .0
    }
    fn attributes(&self, attributes: u32) -> SID_AND_ATTRIBUTES {
        SID_AND_ATTRIBUTES {
            Sid: self.raw(),
            Attributes: attributes,
        }
    }
}

fn info(token: HANDLE, class: TOKEN_INFORMATION_CLASS) -> Result<Vec<usize>> {
    let mut bytes = 0;
    unsafe { GetTokenInformation(token, class, null_mut(), 0, &mut bytes) };
    ensure!(bytes > 0, "token information unavailable");
    let mut data = vec![0usize; (bytes as usize).div_ceil(size_of::<usize>())];
    check(unsafe {
        GetTokenInformation(token, class, data.as_mut_ptr().cast(), bytes, &mut bytes)
    })?;
    Ok(data)
}

fn query_value<T: Copy>(token: HANDLE, class: TOKEN_INFORMATION_CLASS) -> Result<T> {
    let mut value = std::mem::MaybeUninit::<T>::uninit();
    let mut bytes = 0;
    check(unsafe {
        GetTokenInformation(
            token,
            class,
            value.as_mut_ptr().cast(),
            size_of::<T>() as u32,
            &mut bytes,
        )
    })?;
    ensure!(
        bytes as usize == size_of::<T>(),
        "unexpected token information size"
    );
    Ok(unsafe { value.assume_init() })
}

fn set<T>(token: HANDLE, class: TOKEN_INFORMATION_CLASS, data: &T) -> Result<()> {
    check(unsafe {
        SetTokenInformation(
            token,
            class,
            (data as *const T).cast(),
            size_of::<T>() as u32,
        )
    })
}

fn integrity(token: HANDLE, ceiling: u32) -> Result<()> {
    let previous = info(token, TokenIntegrityLevel)?;
    let label = unsafe { &*previous.as_ptr().cast::<TOKEN_MANDATORY_LABEL>() };
    let count = unsafe { *GetSidSubAuthorityCount(label.Label.Sid) };
    ensure!(count > 0, "invalid integrity SID");
    let rid = unsafe { *GetSidSubAuthority(label.Label.Sid, (count - 1).into()) };
    set_integrity(token, ceiling.min(rid))
}

fn set_integrity(token: HANDLE, rid: u32) -> Result<()> {
    let sid = Sid::new(&format!("S-1-16-{rid}"))?;
    let label = TOKEN_MANDATORY_LABEL {
        Label: sid.attributes(0x20),
    };
    check(unsafe {
        SetTokenInformation(
            token,
            TokenIntegrityLevel,
            (&raw const label).cast(),
            size_of_val(&label) as u32 + GetLengthSid(sid.raw()),
        )
    })
}

fn verify_identity(token: HANDLE, identity: &TokenIdentity, exact_logon: bool) -> Result<()> {
    let buffer = info(token, TokenUser)?;
    let user = unsafe { &*buffer.as_ptr().cast::<TOKEN_USER>() };
    let expected = Sid::new(identity.user.as_str())?;
    ensure!(
        unsafe { EqualSid(user.User.Sid, expected.raw()) } != 0,
        "token user mismatch"
    );
    let session: u32 = query_value(token, TokenSessionId)?;
    ensure!(session == identity.session_id, "token session mismatch");
    let statistics: TOKEN_STATISTICS = query_value(token, TokenStatistics)?;
    let logon = statistics.AuthenticationId;
    ensure!(
        (logon.HighPart == identity.logon_luid.high && logon.LowPart == identity.logon_luid.low)
            == exact_logon,
        "token logon session mismatch"
    );
    Ok(())
}

pub fn drop_rights(peer: &PipePeer, low: bool) -> Result<Handle> {
    // winbase deliberately keeps the impersonation handle private. Reopen the
    // process verified by winbase and bind it to the same PID lifetime and logon.
    let process =
        Handle::new(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, peer.pid()) })?;
    let [mut creation, mut exit, mut kernel, mut user] = [FILETIME::default(); 4];
    check(unsafe { GetProcessTimes(process.0, &mut creation, &mut exit, &mut kernel, &mut user) })?;
    let creation = (u64::from(creation.dwHighDateTime) << 32) | u64::from(creation.dwLowDateTime);
    ensure!(
        creation == peer.creation_time(),
        "caller process lifetime changed"
    );
    let mut original = null_mut();
    check(unsafe { OpenProcessToken(process.0, TOKEN_DUPLICATE | TOKEN_QUERY, &mut original) })?;
    let original = Handle::new(original)?;
    verify_identity(original.0, &peer.identity, true)?;
    let admin = Sid::new(ADMINISTRATORS)?;
    let marker = elevation_marker_sid()
        .ok()
        .map(|value| Sid::new(value.as_str()))
        .transpose()?;
    let mut disabled = vec![admin.attributes(0)];
    if let Some(marker) = &marker {
        disabled.push(marker.attributes(0));
    }
    let token = restricted(original.0, DISABLE_MAX_PRIVILEGE, &disabled, &[])?;
    let token = duplicate(token.0, TokenPrimary)?;
    integrity(token.0, if low { 4096 } else { 8192 })?;
    ensure!(
        !enabled_member(token.0, &admin)?,
        "restricted token still enables Administrators"
    );
    Ok(token)
}

pub fn elevate(identity: &TokenIdentity) -> Result<(Handle, String)> {
    let marker_name = elevation_marker_sid()?.to_string();
    let marker = Sid::new(&marker_name)?;
    let admin = Sid::new(ADMINISTRATORS)?;
    let logon = Sid::new(
        identity
            .logon_sid()
            .context("caller has no logon SID")?
            .as_str(),
    )?;
    #[repr(C)]
    struct Groups {
        count: u32,
        groups: [SID_AND_ATTRIBUTES; 3],
    }
    let groups = Groups {
        count: 3,
        groups: [
            admin.attributes(MARKER_ATTRIBUTES),
            marker.attributes(MARKER_ATTRIBUTES),
            logon.attributes(MARKER_ATTRIBUTES | LOGON_ID),
        ],
    };
    let lsa = LsaLogon::register()?;
    let (package, auth) = s4u_request(identity)?;
    let token = lsa.logon(package, &auth, (&raw const groups).cast())?;
    let token = duplicate(token.0, TokenPrimary)?;
    let retained = privilege("SeChangeNotifyPrivilege")?;
    let privileges = info(token.0, TokenPrivileges)?;
    let count = unsafe { *privileges.as_ptr().cast::<u32>() } as usize;
    let privileges = unsafe {
        let first = privileges
            .as_ptr()
            .cast::<u8>()
            .add(offset_of!(TOKEN_PRIVILEGES, Privileges));
        slice::from_raw_parts(first.cast::<LUID_AND_ATTRIBUTES>(), count)
    };
    let removed = privileges
        .iter()
        .filter(|p| !same_luid(p.Luid, retained))
        .copied()
        .collect::<Vec<_>>();
    let token = restricted(token.0, 0, &[], &removed)?;
    set(token.0, TokenSessionId, &identity.session_id)?;
    set_integrity(token.0, 12_288)?;
    let acl = SecurityDescriptor::new(&format!(
        "D:P(D;;WD;;;OW)(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;{marker_name})"
    ))?;
    let default_dacl = TOKEN_DEFAULT_DACL {
        DefaultDacl: acl.dacl()?,
    };
    set(token.0, TokenDefaultDacl, &default_dacl)?;
    verify_identity(token.0, identity, false)?;
    ensure!(
        enabled_member(token.0, &admin)?
            && enabled_member(token.0, &marker)?
            && enabled_member(token.0, &logon)?,
        "S4U token lacks required enabled groups"
    );
    let ui_access: u32 = query_value(token.0, TokenUIAccess)?;
    ensure!(ui_access == 0, "S4U returned a UIAccess token");
    Ok((token, marker_name))
}

fn same_luid(a: LUID, b: LUID) -> bool {
    a.HighPart == b.HighPart && a.LowPart == b.LowPart
}

fn privilege(name: &str) -> Result<LUID> {
    let mut luid = LUID::default();
    check(unsafe { LookupPrivilegeValueW(null(), wide(name).as_ptr(), &mut luid) })?;
    Ok(luid)
}

fn enabled_member(token: HANDLE, sid: &Sid) -> Result<bool> {
    let groups = info(token, TokenGroups)?;
    let count = unsafe { *groups.as_ptr().cast::<u32>() } as usize;
    let groups = unsafe {
        let first = groups
            .as_ptr()
            .cast::<u8>()
            .add(offset_of!(TOKEN_GROUPS, Groups));
        slice::from_raw_parts(first.cast::<SID_AND_ATTRIBUTES>(), count)
    };
    Ok(groups.iter().any(|group| {
        group.Attributes & SE_GROUP_ENABLED as u32 != 0
            && group.Attributes & SE_GROUP_USE_FOR_DENY_ONLY as u32 == 0
            && unsafe { EqualSid(group.Sid, sid.raw()) } != 0
    }))
}

fn restricted(
    token: HANDLE,
    flags: CREATE_RESTRICTED_TOKEN_FLAGS,
    disabled: &[SID_AND_ATTRIBUTES],
    removed: &[LUID_AND_ATTRIBUTES],
) -> Result<Handle> {
    let mut result = null_mut();
    check(unsafe {
        CreateRestrictedToken(
            token,
            flags,
            disabled.len() as u32,
            disabled.as_ptr(),
            removed.len() as u32,
            removed.as_ptr(),
            0,
            null(),
            &mut result,
        )
    })?;
    Handle::new(result)
}

fn duplicate(token: HANDLE, kind: TOKEN_TYPE) -> Result<Handle> {
    let mut result = null_mut();
    check(unsafe {
        DuplicateTokenEx(
            token,
            TOKEN_RIGHTS,
            null(),
            SecurityImpersonation,
            kind,
            &mut result,
        )
    })?;
    Handle::new(result)
}

struct LsaLogon(HANDLE);
struct LsaAllocation(*mut c_void);

impl Drop for LsaAllocation {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { LsaFreeReturnBuffer(self.0) };
        }
    }
}
impl Drop for LsaLogon {
    fn drop(&mut self) {
        unsafe { LsaDeregisterLogonProcess(self.0) };
    }
}

impl LsaLogon {
    fn register() -> Result<Self> {
        let mut process = null_mut();
        let mut mode = 0;
        nt(unsafe { LsaRegisterLogonProcess(&lsa_string(b"NalBroker"), &mut process, &mut mode) })
            .context("cannot register broker with LSA")?;
        Ok(Self(process))
    }
    fn logon(&self, package: &[u8], auth: &S4uBlob, groups: *const TOKEN_GROUPS) -> Result<Handle> {
        let mut id = 0;
        nt(unsafe { LsaLookupAuthenticationPackage(self.0, &lsa_string(package), &mut id) })?;
        let mut source = TOKEN_SOURCE {
            SourceName: b"NALBrkr\0".map(|byte| byte as i8),
            ..Default::default()
        };
        check(unsafe { AllocateLocallyUniqueId(&mut source.SourceIdentifier) })?;
        let mut profile = LsaAllocation(null_mut());
        let mut size = 0;
        let mut luid = LUID::default();
        let mut token = null_mut();
        let mut quotas = QUOTA_LIMITS::default();
        let mut substatus = 0;
        let status = unsafe {
            LsaLogonUser(
                self.0,
                &lsa_string(b"NalBroker"),
                SECURITY_LOGON_TYPE::Network,
                id,
                auth.bytes.as_ptr().cast(),
                auth.length as u32,
                groups,
                &source,
                &mut profile.0,
                &mut size,
                &mut luid,
                &mut token,
                &mut quotas,
                &mut substatus,
            )
        };
        nt(status)
            .with_context(|| format!("S4U logon failed (substatus 0x{:08x})", substatus as u32))?;
        Handle::new(token)
    }
}

fn nt(status: NTSTATUS) -> Result<()> {
    ensure!(status >= 0, "Windows NTSTATUS 0x{:08x}", status as u32);
    Ok(())
}

fn lsa_string(bytes: &[u8]) -> LSA_STRING {
    LSA_STRING {
        Length: bytes.len() as u16,
        MaximumLength: bytes.len() as u16,
        Buffer: bytes.as_ptr() as _,
    }
}

fn read_unicode(value: LSA_UNICODE_STRING) -> Result<Vec<u16>> {
    ensure!(
        value.Length % 2 == 0 && value.Length <= value.MaximumLength,
        "invalid LSA string length"
    );
    if value.Length == 0 {
        return Ok(Vec::new());
    }
    ensure!(!value.Buffer.is_null(), "empty LSA string buffer");
    Ok(unsafe { slice::from_raw_parts(value.Buffer, usize::from(value.Length / 2)) }.to_vec())
}

struct S4uBlob {
    bytes: Vec<usize>,
    length: usize,
}

fn s4u_request(identity: &TokenIdentity) -> Result<(&'static [u8], S4uBlob)> {
    let luid = LUID {
        LowPart: identity.logon_luid.low,
        HighPart: identity.logon_luid.high,
    };
    let mut sessions = null_mut();
    nt(unsafe { LsaGetLogonSessionData(&luid, &mut sessions) })?;
    let _allocation = LsaAllocation(sessions.cast());
    let data = unsafe { sessions.as_ref() }.context("caller logon data missing")?;
    ensure!(
        data.Size as usize
            >= offset_of!(SECURITY_LOGON_SESSION_DATA, Upn) + size_of::<LSA_UNICODE_STRING>(),
        "caller logon data too short"
    );
    let mut computer = [0u16; 256];
    let mut size = computer.len() as u32;
    check(unsafe { GetComputerNameW(computer.as_mut_ptr(), &mut size) })?;
    let domain = read_unicode(data.LogonDomain)?;
    let local = String::from_utf16(&domain)?
        .eq_ignore_ascii_case(&String::from_utf16(&computer[..size as usize])?);
    let name = if local {
        read_unicode(data.UserName)?
    } else {
        read_unicode(data.Upn)?
    };
    ensure!(
        !name.is_empty() && !domain.is_empty(),
        "caller has no supported S4U account name"
    );
    let header_size = if local {
        size_of::<MSV1_0_S4U_LOGON>()
    } else {
        size_of::<KERB_S4U_LOGON>()
    };
    // Both LSA strings point inside the single aligned auth package buffer.
    let length = header_size + size_of_val(name.as_slice()) + size_of_val(domain.as_slice());
    let mut bytes = vec![0usize; length.div_ceil(size_of::<usize>())];
    let base = bytes.as_mut_ptr().cast::<u8>();
    let put = |offset: usize, value: &[u16]| {
        let buffer = unsafe { base.add(offset).cast::<u16>() };
        unsafe { std::ptr::copy_nonoverlapping(value.as_ptr(), buffer, value.len()) };
        let len = size_of_val(value) as u16;
        LSA_UNICODE_STRING {
            Length: len,
            MaximumLength: len,
            Buffer: buffer,
        }
    };
    let account = put(header_size, &name);
    let realm = put(header_size + size_of_val(name.as_slice()), &domain);
    let package = if local {
        unsafe {
            base.cast::<MSV1_0_S4U_LOGON>().write(MSV1_0_S4U_LOGON {
                MessageType: MsV1_0S4ULogon,
                Flags: 0,
                UserPrincipalName: account,
                DomainName: realm,
            })
        };
        b"MICROSOFT_AUTHENTICATION_PACKAGE_V1_0".as_slice()
    } else {
        unsafe {
            base.cast::<KERB_S4U_LOGON>().write(KERB_S4U_LOGON {
                MessageType: KerbS4ULogon,
                Flags: 0,
                ClientUpn: account,
                ClientRealm: LSA_UNICODE_STRING::default(),
            })
        };
        b"Kerberos".as_slice()
    };
    Ok((package, S4uBlob { bytes, length }))
}

pub fn verify_execute_access(token: &Handle, image: &super::files::Image) -> Result<()> {
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FileIdInfo, GetFileInformationByHandleEx, FILE_EXECUTE, FILE_ID_INFO,
        FILE_READ_ATTRIBUTES, FILE_SHARE_READ, OPEN_EXISTING,
    };

    struct Revert;
    impl Drop for Revert {
        fn drop(&mut self) {
            if unsafe { RevertToSelf() } == 0 {
                std::process::abort();
            }
        }
    }

    let path = wide(image.path.to_str().context("invalid image path")?);
    let file = {
        check(unsafe { ImpersonateLoggedOnUser(token.0) })?;
        let _revert = Revert;
        Handle::new(unsafe {
            CreateFileW(
                path.as_ptr(),
                FILE_EXECUTE | FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ,
                null(),
                OPEN_EXISTING,
                0,
                null_mut(),
            )
        })
        .context("restricted token cannot open executable for execution")?
    };
    let mut info = FILE_ID_INFO::default();
    check(unsafe {
        GetFileInformationByHandleEx(
            file.0,
            FileIdInfo,
            (&raw mut info).cast(),
            size_of_val(&info) as u32,
        )
    })?;
    ensure!(
        info.VolumeSerialNumber == image.id.volume_serial_number
            && info.FileId.Identifier == image.id.file_id,
        "restricted token resolved a different executable"
    );
    Ok(())
}

pub fn require_high_integrity(process: HANDLE) -> Result<()> {
    ensure!(
        process_integrity(process)? == 0x3000,
        "expected High integrity for consent"
    );
    Ok(())
}

pub fn require_interactive_integrity(peer: &PipePeer) -> Result<()> {
    let process = super::consent::peer_process(peer)?;
    ensure!(
        (0x2000..0x4000).contains(&process_integrity(process.0)?),
        "expected Medium or High integrity"
    );
    Ok(())
}

fn process_integrity(process: HANDLE) -> Result<u32> {
    let mut value = null_mut();
    check(unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut value) })?;
    let token = Handle::new(value)?;
    let buffer = info(token.0, TokenIntegrityLevel)?;
    let label = unsafe { &*buffer.as_ptr().cast::<TOKEN_MANDATORY_LABEL>() };
    let count = unsafe { *GetSidSubAuthorityCount(label.Label.Sid) };
    ensure!(count > 0, "invalid integrity SID");
    Ok(unsafe { *GetSidSubAuthority(label.Label.Sid, (count - 1).into()) })
}

pub fn as_interactive_peer<T>(peer: &PipePeer, f: impl FnOnce() -> Result<T>) -> Result<T> {
    let process = super::consent::peer_process(peer)?;
    let mut value = null_mut();
    check(unsafe { OpenProcessToken(process.0, TOKEN_QUERY | TOKEN_DUPLICATE, &mut value) })?;
    let primary = Handle::new(value)?;
    verify_identity(primary.0, &peer.identity, true)?;
    check(unsafe { ImpersonateLoggedOnUser(primary.0) })?;
    struct Revert;
    impl Drop for Revert {
        fn drop(&mut self) {
            if unsafe { RevertToSelf() } == 0 {
                std::process::abort();
            }
        }
    }
    let _revert = Revert;
    f()
}
