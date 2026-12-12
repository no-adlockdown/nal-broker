use super::{
    check,
    files::{Image, Inspected, PrivateDir},
    token, wide, Handle, SecurityDescriptor,
};
use crate::{quote_arg, render_args, Decision, Executor, Request, SuspendedProcess, Template};
use anyhow::{ensure, Context, Result};
use std::{
    ffi::{c_void, OsString},
    os::windows::ffi::OsStringExt,
    path::{Path, PathBuf},
    ptr::{null, null_mut},
    time::Duration,
};
use win_common::{ExtendedFileId, LockedFile};
use win_ipc::PipePeer;
use windows_sys::Win32::{
    Foundation::{ERROR_INSUFFICIENT_BUFFER, WAIT_OBJECT_0},
    System::{
        Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock},
        JobObjects::*,
        SystemInformation::{GetSystemDirectoryW, GetWindowsDirectoryW},
        Threading::*,
    },
};

const IMAGE_LOAD_MITIGATIONS: u64 = (1 << 32) | (1 << 52) | (1 << 56) | (1 << 60);
const CHILD_PROCESS_RESTRICTED: u32 = 1;

pub struct WindowsExecutor<'a> {
    pub peer: &'a PipePeer,
    pub image: &'a Image,
    pub original: &'a Image,
    pub work: &'a Path,
    pub command: Option<&'a str>,
}

impl Executor for WindowsExecutor<'_> {
    type Child = Child;

    fn start_suspended(&self, request: &Request, decision: &Decision<'_>) -> Result<Child> {
        start(
            self.peer,
            self.image,
            self.original,
            self.work,
            request,
            decision,
            self.command,
        )
    }
}

// Moving the keeper into a background wait is separate from the borrowed executor.
pub struct Child {
    process: Handle,
    thread: Handle,
    job: Option<Handle>,
    temp: Option<PrivateDir>,
    pid: u32,
    resumed: bool,
}

impl SuspendedProcess for Child {
    fn pid(&self) -> u32 {
        self.pid
    }

    fn image_id(&self) -> Result<ExtendedFileId> {
        let mut path = vec![0u16; 32_768];
        let mut size = path.len() as u32;
        check(unsafe {
            QueryFullProcessImageNameW(self.process.0, 0, path.as_mut_ptr(), &mut size)
        })?;
        let image = LockedFile::open(PathBuf::from(OsString::from_wide(&path[..size as usize])))?;
        Ok(image.extended_file_id()?)
    }

    fn resume(&mut self) -> Result<u32> {
        let previous = unsafe { ResumeThread(self.thread.0) };
        ensure!(
            previous == 1,
            "could not resume verified process (suspend count {previous})"
        );
        self.resumed = true;
        Ok(self.pid)
    }

    fn terminate(&mut self) {
        unsafe { TerminateProcess(self.process.0, 1) };
    }
}

impl Drop for Child {
    fn drop(&mut self) {
        if !self.resumed {
            self.terminate();
        }
    }
}

pub fn execute_windows<G>(
    peer: &PipePeer,
    inspected: Inspected,
    work: &Path,
    request: &Request,
    decision: &Decision<'_>,
    before_resume: impl FnOnce(u32) -> Result<G>,
    permit: tokio::sync::OwnedSemaphorePermit,
) -> Result<u32> {
    execute_with(
        peer,
        inspected,
        work,
        request,
        decision,
        before_resume,
        permit,
        None,
        false,
    )
}

pub struct MsiLaunch {
    image: Image,
    command: String,
}

pub fn msi_launch(staged: &Image, request: &Request) -> Result<MsiLaunch> {
    let path = staged
        .path
        .to_str()
        .context("invalid staged package path")?;
    let path = path.strip_prefix(r"\\?\").unwrap_or(path);
    let (_, argv) =
        common_policy::execution_arguments(common_proto::FileKind::Msi, path, &request.args)
            .map_err(|error| anyhow::anyhow!(error))?;
    super::files::require_self_contained_msi(path)?;
    let system = system_path(GetSystemDirectoryW)?;
    let path = format!(r"{system}\msiexec.exe");
    let image = Image::from_lock(LockedFile::open(&path)?)?;
    let command =
        common_policy::build_command_line(&path, &argv).map_err(|error| anyhow::anyhow!(error))?;
    Ok(MsiLaunch { image, command })
}

pub fn execute_windows_m2(
    peer: &PipePeer,
    inspected: Inspected,
    work: &Path,
    request: &Request,
    decision: &Decision<'_>,
    msi: Option<MsiLaunch>,
    permit: tokio::sync::OwnedSemaphorePermit,
) -> Result<u32> {
    execute_with(
        peer,
        inspected,
        work,
        request,
        decision,
        |_| Ok(()),
        permit,
        msi,
        true,
    )
}

#[allow(clippy::too_many_arguments)]
fn execute_with<G>(
    peer: &PipePeer,
    inspected: Inspected,
    work: &Path,
    request: &Request,
    decision: &Decision<'_>,
    before_resume: impl FnOnce(u32) -> Result<G>,
    permit: tokio::sync::OwnedSemaphorePermit,
    msi: Option<MsiLaunch>,
    v2: bool,
) -> Result<u32> {
    // Start the waiter before resuming. A thread creation failure leaves the
    // image suspended and hands its termination to Child's destructor.
    let (send, receive) = std::sync::mpsc::sync_channel::<(RunningChild, Inspected)>(0);
    let duration = decision.max_duration.map(Duration::from_secs);
    std::thread::Builder::new()
        .name("nal-child".into())
        .spawn(move || {
            if let Ok((child, _files)) = receive.recv() {
                child.wait(duration);
            }
            drop(permit);
        })?;
    let image = if decision.stage {
        &inspected.staged.as_ref().context("image must be staged")?.0
    } else {
        &inspected.original
    };
    let exe_command = if v2 && msi.is_none() {
        let path = image.path.to_str().context("invalid execution path")?;
        let path = path.strip_prefix(r"\\?\").unwrap_or(path);
        Some(
            common_policy::build_command_line(path, &request.args)
                .map_err(|error| anyhow::anyhow!(error))?,
        )
    } else {
        None
    };
    let image = msi.as_ref().map_or(image, |launch| &launch.image);
    let executor = WindowsExecutor {
        peer,
        image,
        original: &inspected.original,
        work,
        command: msi
            .as_ref()
            .map(|launch| launch.command.as_str())
            .or(exe_command.as_deref()),
    };
    let (pid, child) = crate::execute(&executor, request, decision, image.id, before_resume)?;
    let running = RunningChild { child };
    send.send((running, inspected))
        .map_err(|_| anyhow::anyhow!("process monitor stopped"))?;
    Ok(pid)
}

struct RunningChild {
    child: Child,
}

impl RunningChild {
    fn wait(mut self, duration: Option<Duration>) {
        let timeout = duration.map_or(INFINITE, |time| {
            time.as_millis().min(u128::from(u32::MAX - 1)) as u32
        });
        if unsafe { WaitForSingleObject(self.child.process.0, timeout) } != WAIT_OBJECT_0 {
            self.child.terminate();
            unsafe { WaitForSingleObject(self.child.process.0, 5_000) };
        }
        // Close the kill-on-close job before deleting the private temporary directory.
        drop(self.child.job.take());
        drop(self.child.temp.take());
    }
}

fn start(
    peer: &PipePeer,
    image: &Image,
    original: &Image,
    work: &Path,
    request: &Request,
    decision: &Decision<'_>,
    command: Option<&str>,
) -> Result<Child> {
    let template = decision.template.context("missing execution template")?;
    let (token, descriptor, temp, job, no_child) = match template {
        Template::Elevated { no_child } => {
            let (token, marker) = token::elevate(&peer.identity)?;
            let descriptor = SecurityDescriptor::new(&format!(
                "D:P(D;;WD;;;OW)(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;{marker})"
            ))?;
            let temp = PrivateDir::create(work)?;
            temp.grant("BA", "FA")?;
            (
                token,
                Some(descriptor),
                Some(temp),
                Some(elevation_job()?),
                no_child,
            )
        }
        Template::Restricted { low } => {
            let token = token::drop_rights(peer, low)?;
            token::verify_execute_access(&token, original)?;
            if image.id != original.id {
                token::verify_execute_access(&token, image)?;
            }
            let job = (command.is_some() && decision.max_duration.is_some())
                .then(elevation_job)
                .transpose()?;
            (token, None, None, job, false)
        }
    };
    let system = system_path(GetSystemDirectoryW)?;
    let app = image.path.to_str().context("image path is not Unicode")?;
    let legacy;
    let command = if let Some(command) = command {
        command
    } else {
        legacy = if request.args.is_empty() {
            quote_arg(app)
        } else {
            format!("{} {}", quote_arg(app), render_args(&request.args))
        };
        &legacy
    };
    let mut command = wide(command);
    let app = wide(app);
    let desktop = &mut wide("WinSta0\\Default");
    let descriptor = descriptor.as_ref().map(SecurityDescriptor::attributes);
    let mut startup = STARTUPINFOEXW::default();
    startup.StartupInfo.cb = size_of::<STARTUPINFOW>() as u32;
    startup.StartupInfo.lpDesktop = desktop.as_mut_ptr();
    let mut flags = CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT;
    let mut attributes = None;
    let mitigation = IMAGE_LOAD_MITIGATIONS;
    let child_policy = CHILD_PROCESS_RESTRICTED;
    if let Some(job) = &job {
        let list = Attributes::new(if no_child { 3 } else { 2 })?;
        list.set(PROC_THREAD_ATTRIBUTE_JOB_LIST, &job.0)?;
        list.set(PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY, &mitigation)?;
        if no_child {
            // SCM has no console to inherit. A new console would spawn conhost.exe,
            // which this template forbids before the target reaches its entry point.
            flags |= DETACHED_PROCESS;
            list.set(PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY, &child_policy)?;
        }
        startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
        startup.lpAttributeList = list.pointer();
        flags |= EXTENDED_STARTUPINFO_PRESENT;
        attributes = Some(list);
    }
    let environment = if let Some(temp) = &temp {
        Environment::Clean(elevated_environment(&system, &temp.0)?)
    } else {
        Environment::user(&token)?
    };
    let directory = wide(&system);
    let attributes_ptr = descriptor.as_ref().map_or(null(), |item| item);
    let mut process = PROCESS_INFORMATION::default();
    check(unsafe {
        CreateProcessAsUserW(
            token.0,
            app.as_ptr(),
            command.as_mut_ptr(),
            attributes_ptr,
            attributes_ptr,
            0,
            flags,
            environment.pointer(),
            directory.as_ptr(),
            &startup.StartupInfo,
            &mut process,
        )
    })
    .context("CreateProcessAsUserW failed")?;
    drop(attributes);
    Ok(Child {
        process: Handle::new(process.hProcess)?,
        thread: Handle::new(process.hThread)?,
        pid: process.dwProcessId,
        job,
        temp,
        resumed: false,
    })
}

fn elevation_job() -> Result<Handle> {
    let job = Handle::new(unsafe { CreateJobObjectW(null(), null()) })?;
    let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    check(unsafe {
        SetInformationJobObject(
            job.0,
            JobObjectExtendedLimitInformation,
            (&raw const limits).cast(),
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    })?;
    Ok(job)
}

fn system_path(api: unsafe extern "system" fn(*mut u16, u32) -> u32) -> Result<String> {
    let mut buf = [0u16; 1024];
    let len = unsafe { api(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    ensure!(
        (1..buf.len()).contains(&len),
        "invalid Windows system directory"
    );
    Ok(String::from_utf16(&buf[..len])?)
}

pub fn windows_path() -> Result<String> {
    system_path(GetWindowsDirectoryW)
}

pub fn os_drive() -> Result<String> {
    let path = system_path(GetWindowsDirectoryW)?;
    let drive = path.get(..2).context("Windows directory has no drive")?;
    ensure!(
        drive.as_bytes()[0].is_ascii_alphabetic() && drive.ends_with(':'),
        "invalid Windows volume"
    );
    Ok(drive.to_owned())
}

fn elevated_environment(system: &str, temp: &Path) -> Result<Vec<u16>> {
    let windows = system_path(GetWindowsDirectoryW)?;
    let mut vars = [
        ("PATH", system.to_owned()),
        ("SystemDrive", os_drive()?),
        ("SystemRoot", windows.clone()),
        (
            "TEMP",
            temp.to_str().context("invalid TEMP directory")?.to_owned(),
        ),
        (
            "TMP",
            temp.to_str().context("invalid TMP directory")?.to_owned(),
        ),
        ("WINDIR", windows),
    ];
    vars.sort_unstable_by_key(|(key, _)| key.to_ascii_uppercase());
    let mut block: Vec<u16> = vars
        .into_iter()
        .flat_map(|(key, value)| wide(&format!("{key}={value}")))
        .collect();
    block.push(0);
    Ok(block)
}

enum Environment {
    Clean(Vec<u16>),
    User(*mut c_void),
}
impl Environment {
    fn user(token: &Handle) -> Result<Self> {
        let mut pointer = null_mut();
        check(unsafe { CreateEnvironmentBlock(&mut pointer, token.0, 0) })?;
        Ok(Self::User(pointer))
    }
    fn pointer(&self) -> *const c_void {
        match self {
            Self::Clean(block) => block.as_ptr().cast(),
            Self::User(block) => *block,
        }
    }
}
impl Drop for Environment {
    fn drop(&mut self) {
        if let Self::User(block) = self {
            unsafe { DestroyEnvironmentBlock(*block) };
        }
    }
}

struct Attributes(Vec<usize>);
impl Attributes {
    fn new(count: u32) -> Result<Self> {
        let mut size = 0;
        let probe = unsafe { InitializeProcThreadAttributeList(null_mut(), count, 0, &mut size) };
        ensure!(
            probe == 0
                && std::io::Error::last_os_error().raw_os_error()
                    == Some(ERROR_INSUFFICIENT_BUFFER as i32)
                && size > 0,
            "process attribute list size probe failed"
        );
        let mut storage = vec![0usize; size.div_ceil(size_of::<usize>())];
        check(unsafe {
            InitializeProcThreadAttributeList(storage.as_mut_ptr().cast(), count, 0, &mut size)
        })?;
        Ok(Self(storage))
    }
    fn pointer(&self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.0.as_ptr().cast_mut().cast()
    }
    fn set<T>(&self, key: u32, value: &T) -> Result<()> {
        check(unsafe {
            UpdateProcThreadAttribute(
                self.pointer(),
                0,
                key as usize,
                (value as *const T).cast(),
                size_of::<T>(),
                null_mut(),
                null(),
            )
        })
    }
}
impl Drop for Attributes {
    fn drop(&mut self) {
        unsafe { DeleteProcThreadAttributeList(self.pointer()) };
    }
}
