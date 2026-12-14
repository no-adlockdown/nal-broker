use super::consent::{Action, Consent};
use anyhow::{anyhow, bail, ensure, Context, Result};
use std::{
    ffi::OsStr,
    path::PathBuf,
    ptr::{null, null_mut},
    time::{Duration, Instant},
};
use win_broker::{
    client,
    wire::{
        self,
        v2::{
            ApprovalKind, ApprovalSubmission, FileEvidence, RequestOperation, UserApprovalSummary,
            UserTrayState,
        },
    },
};
use windows_sys::{
    core::w,
    Win32::{
        Foundation::{GlobalFree, HWND, LPARAM, LRESULT, POINT, WPARAM},
        Graphics::Gdi::{GetStockObject, DEFAULT_GUI_FONT},
        System::{
            DataExchange::{CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData},
            LibraryLoader::GetModuleHandleW,
            Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE},
            Ole::CF_UNICODETEXT,
        },
        UI::{
            HiDpi::GetDpiForSystem,
            Input::KeyboardAndMouse::{
                EnableWindow, GetFocus, GetKeyState, SetFocus, VK_ESCAPE, VK_RETURN, VK_SHIFT,
                VK_SPACE, VK_TAB,
            },
            Shell::*,
            WindowsAndMessaging::*,
        },
    },
};

const NORMAL_TIMEOUT: Duration = Duration::from_secs(45);
const CALLBACK: u32 = WM_APP + 1;
const NIN_KEYSELECT: u32 = NIN_SELECT + 1;
const SUBMIT: u16 = 100;
const COPY: u16 = 101;
const CANCEL: u16 = 102;
const LIST: u16 = 103;
const CONSENT_TIMER: usize = 1;
const CONSENT_GUIDE: &str = "Enter 또는 Esc는 취소합니다. 승인하려면 승인 버튼을 클릭하거나 Tab으로 이동한 뒤 Space를 누르세요.";

pub fn run() -> Result<()> {
    unsafe {
        SetProcessDPIAware();
        SetCurrentProcessExplicitAppUserModelID(w!("NAL.UserUI"));
    }
    let args = std::env::args_os()
        .skip(1)
        .map(|arg| {
            arg.into_string()
                .map_err(|_| anyhow!("arguments must be Unicode"))
        })
        .collect::<Result<Vec<_>>>()?;
    match args.as_slice() {
        [] => tray(),
        [cmd] if cmd == "--my-approvals" => approvals(),
        [cmd, path] if matches!(cmd.as_str(), "--gui-inspect" | "--inspect") => {
            let path = client::absolute(OsStr::new(path))?;
            let evidence = call(RequestOperation::Inspect, path)?
                .evidence
                .context("브로커가 파일 정보를 반환하지 않았습니다")?;
            let detail = evidence_text(&evidence);
            form(Form::new("파일 정보", detail, FormKind::File(evidence)))
        }
        [cmd, path] if cmd == "--gui-request-acl" => {
            let path = wire::folder_argument(path)?.to_owned();
            let evidence = call(RequestOperation::Inspect, path)?
                .evidence
                .context("폴더 정보 없음")?;
            ensure!(evidence.is_directory, "폴더를 선택하세요");
            let detail = format!(
                "{}\r\n관리 루트  {}\r\n객체 ID  {}",
                evidence.final_path,
                evidence.matched_managed_root_id.as_deref().unwrap_or("-"),
                hex::encode(&evidence.file_id_128)
            );
            form(Form::new(
                "폴더 권한 결재 요청",
                detail,
                FormKind::Folder(evidence),
            ))
        }
        [cmd, path] if matches!(cmd.as_str(), "--gui-elevate" | "--gui-drop") => {
            let operation = if cmd == "--gui-elevate" {
                RequestOperation::Elevate
            } else {
                RequestOperation::Drop
            };
            let path = client::absolute(OsStr::new(path))?;
            if !confirm(&super::immediate_prompt(&path, cmd == "--gui-elevate")) {
                return Ok(());
            }
            let reply = call(operation, path)?;
            message(
                &format!(
                    "시작을 확인했습니다. PID {} · 종료 결과는 프로그램에서 확인하세요.",
                    reply.pid.context("실행 PID 없음")?
                ),
                false,
            );
            Ok(())
        }
        [cmd, nonce, digest, file] if cmd == "--consent-dialog" => {
            use std::io::Read;
            let mut prompt = Vec::new();
            std::fs::File::open(file)?
                .take(192 * 1024 + 1)
                .read_to_end(&mut prompt)?;
            ensure!(prompt.len() <= 192 * 1024, "상승 요청이 너무 큽니다");
            let prompt: wire::ConsentPrompt = serde_json::from_slice(&prompt)?;
            let details = format!(
                "경로\r\n{:?}\r\n\r\nSHA-256\r\n{}\r\n\r\n서명자\r\n{}\r\n\r\n인자\r\n{}",
                prompt.path,
                prompt.sha256,
                shown(&prompt.signer),
                argument_text(&prompt.args)
            );
            form(Form::new(
                "권한 상승 확인",
                details,
                FormKind::Consent {
                    nonce: hex::decode(nonce)?,
                    digest: digest.clone(),
                    justification: prompt.justification,
                },
            ))
        }
        _ => bail!("지원하지 않는 NAL 실행 옵션입니다"),
    }
}

fn confirm(text: &str) -> bool {
    unsafe {
        MessageBoxW(
            null_mut(),
            wide(text).as_ptr(),
            w!("NAL · 대상과 권한 확인"),
            MB_YESNO | MB_DEFBUTTON2 | MB_ICONWARNING,
        ) == IDYES
    }
}

fn call(op: RequestOperation, path: String) -> Result<wire::v2::BrokerResponse> {
    client::call(&client::request(op, path), NORMAL_TIMEOUT)
}

pub fn message(text: &str, error: bool) {
    unsafe {
        MessageBoxW(
            null_mut(),
            wide(text).as_ptr(),
            w!("NAL"),
            MB_OK
                | if error {
                    MB_ICONERROR
                } else {
                    MB_ICONINFORMATION
                },
        )
    };
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().filter(|ch| *ch != 0).chain([0]).collect()
}

fn shown(text: &str) -> &str {
    if text.is_empty() {
        "정보 없음"
    } else {
        text
    }
}

fn argument_text(args: &[String]) -> String {
    if args.is_empty() {
        "인자 없음".into()
    } else {
        args.iter()
            .map(|arg| format!("{arg:?}"))
            .collect::<Vec<_>>()
            .join("\r\n")
    }
}

fn evidence_text(e: &FileEvidence) -> String {
    let mut text = format!(
        "대상  {}\r\n제조사  {}\r\n\r\nSHA-256\r\n{}\r\n\r\nCI SHA-256\r\n{}\r\n\r\n서명 상태  {} ({}, 0x{:08X})\r\n서명자  {}\r\n게시자  {}\r\n인증서 SHA-256  {}\r\n제품  {}\r\n버전  {}\r\nMOTW  {}",
        e.final_path,shown(&e.company_name), hex::encode(&e.file_sha256), shown(&hex::encode(&e.authenticode_sha256)),
        if e.signature_trusted { "유효" } else { "신뢰 확인 불가" }, shown(&e.signature_source),
        e.wintrust_status as u32, shown(&e.signer_cn), shown(&e.publisher_dn),
        shown(&hex::encode(&e.leaf_cert_sha256)), shown(&e.product_name),
        shown(&e.file_version), e.motw_zone.map_or_else(|| "정보 없음".into(), |v| v.to_string())
    );
    if e.msi_has_custom_actions {
        text.push_str("\r\n\r\nMSI Custom Action이 포함되어 있습니다. 서명되지 않은 바이너리 또는 스크립트는 WDAC UMCI에서 차단될 수 있습니다.\r\n");
        text.push_str(&e.msi_custom_action_summary.join("\r\n"));
    }
    text
}

enum FormKind {
    File(FileEvidence),
    Folder(FileEvidence),
    Consent {
        nonce: Vec<u8>,
        digest: String,
        justification: bool,
    },
    Approvals(Vec<UserApprovalSummary>),
}

struct Form {
    title: &'static str,
    detail: String,
    kind: FormKind,
    output: HWND,
    reason: HWND,
    args: HWND,
    ttl: HWND,
    choice: HWND,
    preset: HWND,
    coverage: HWND,
    list: HWND,
    submit: HWND,
    dismiss: HWND,
    hint: HWND,
    consent: Option<Consent>,
    busy: super::Submission,
    scale: i32,
}

impl Form {
    fn new(title: &'static str, detail: String, kind: FormKind) -> Self {
        Self {
            title,
            detail,
            consent: matches!(kind, FormKind::Consent { .. }).then(|| Consent::new(Instant::now())),
            kind,
            output: null_mut(),
            reason: null_mut(),
            args: null_mut(),
            ttl: null_mut(),
            choice: null_mut(),
            preset: null_mut(),
            coverage: null_mut(),
            list: null_mut(),
            submit: null_mut(),
            dismiss: null_mut(),
            hint: null_mut(),
            busy: Default::default(),
            scale: dpi(),
        }
    }

    fn add(
        &self,
        window: HWND,
        class: *const u16,
        text: &str,
        style: u32,
        rect: [i32; 4],
        id: u16,
    ) -> HWND {
        let [x, y, width, height] = rect.map(|v| v * self.scale / 96);
        let child = unsafe {
            CreateWindowExW(
                0,
                class,
                wide(text).as_ptr(),
                WS_CHILD | WS_VISIBLE | style,
                x,
                y,
                width,
                height,
                window,
                id as usize as _,
                GetModuleHandleW(null()),
                null(),
            )
        };
        unsafe {
            SendMessageW(
                child,
                WM_SETFONT,
                GetStockObject(DEFAULT_GUI_FONT) as usize,
                1,
            )
        };
        child
    }

    fn build(&mut self, window: HWND) {
        let mut top = 12;
        if let FormKind::Approvals(items) = &self.kind {
            self.list = self.add(
                window,
                w!("LISTBOX"),
                "",
                WS_BORDER | WS_TABSTOP | WS_VSCROLL | LBS_NOTIFY as u32,
                [12, 12, 660, 114],
                LIST,
            );
            for item in items {
                let name = format!("{}  {}", state_name(&item.state), item.target_path);
                unsafe { SendMessageW(self.list, LB_ADDSTRING, 0, wide(&name).as_ptr() as LPARAM) };
            }
            top = 136;
        }
        let height = match self.kind {
            FormKind::Folder(_) => 65,
            FormKind::Approvals(_) => 252,
            _ => 236,
        };
        self.output = self.add(
            window,
            w!("EDIT"),
            &self.detail,
            WS_TABSTOP
                | WS_BORDER
                | WS_VSCROLL
                | ES_MULTILINE as u32
                | ES_READONLY as u32
                | ES_AUTOVSCROLL as u32,
            [12, top, 660, height],
            0,
        );
        top += height + 12;
        match self.kind {
            FormKind::File(ref e) => {
                let is_msi = e.is_msi;
                let runnable =
                    is_msi || (e.is_pe && e.final_path.to_ascii_lowercase().ends_with(".exe"));
                self.label(window, "결재 종류", top);
                self.preset = self.combo(
                    window,
                    top,
                    if is_msi {
                        &["권한 상승 · MSI 설치", "실행 허용"]
                    } else if runnable {
                        &["권한 상승", "실행 허용", "권한 하강"]
                    } else {
                        &["실행 허용"]
                    },
                );
                top += 35;
                self.label(window, "인자 (Windows 형식)", top);
                self.args = self.input(window, "", top, 520);
                top += 35;
                self.reason_ttl(window, top, "0");
                top += 70;
                self.add(
                    window,
                    w!("BUTTON"),
                    "정보 복사",
                    WS_TABSTOP,
                    [12, top, 135, 30],
                    COPY,
                );
                self.action_buttons(window, top, "결재 요청 제출");
            }
            FormKind::Folder(_) => {
                self.label(window, "적용 범위", top);
                self.choice = self.add(
                    window,
                    w!("BUTTON"),
                    "이 폴더만",
                    WS_TABSTOP | WS_GROUP | BS_AUTORADIOBUTTON as u32,
                    [154, top, 130, 26],
                    0,
                );
                self.add(
                    window,
                    w!("BUTTON"),
                    "하위 폴더와 파일 포함",
                    BS_AUTORADIOBUTTON as u32,
                    [286, top, 220, 26],
                    0,
                );
                unsafe { SendMessageW(self.choice, BM_SETCHECK, 1, 0) };
                top += 35;
                self.label(window, "권한", top);
                self.preset = self.combo(window, top, &["읽기", "수정"]);
                top += 35;
                self.coverage = self.add(
                    window,
                    w!("BUTTON"),
                    "회수할 수 없는 하위 항목 제외 허용",
                    WS_TABSTOP | BS_AUTOCHECKBOX as u32,
                    [152, top, 390, 26],
                    0,
                );
                top += 35;
                self.reason_ttl(window, top, "28800");
                top += 70;
                self.action_buttons(window, top, "결재 요청 제출");
            }
            FormKind::Consent { justification, .. } => {
                if justification {
                    self.label(window, "상승 사유", top);
                    self.reason = self.input(window, "", top, 520);
                    top += 35;
                }
                self.hint = self.add(
                    window,
                    w!("STATIC"),
                    CONSENT_GUIDE,
                    0,
                    [12, top, 660, 44],
                    0,
                );
                self.action_buttons(window, top + 48, "승인");
            }
            FormKind::Approvals(_) => {
                self.action_buttons(window, top, "승인된 항목 실행");
                self.select_approval();
            }
        }
    }

    fn action_buttons(&mut self, window: HWND, top: i32, label: &str) {
        let (submit_style, cancel_style) = if self.consent.is_some() {
            (BS_PUSHBUTTON, BS_DEFPUSHBUTTON)
        } else {
            (BS_DEFPUSHBUTTON, BS_PUSHBUTTON)
        };
        self.submit = self.add(
            window,
            w!("BUTTON"),
            label,
            WS_TABSTOP | submit_style as u32,
            [405, top, 160, 30],
            SUBMIT,
        );
        self.dismiss = self.add(
            window,
            w!("BUTTON"),
            "닫기 / 취소",
            WS_TABSTOP | cancel_style as u32,
            [573, top, 99, 30],
            CANCEL,
        );
    }

    fn label(&self, window: HWND, label: &str, top: i32) {
        self.add(window, w!("STATIC"), label, 0, [12, top + 4, 140, 25], 0);
    }

    fn input(&self, window: HWND, text: &str, top: i32, width: i32) -> HWND {
        self.add(
            window,
            w!("EDIT"),
            text,
            WS_TABSTOP | WS_BORDER | ES_AUTOHSCROLL as u32,
            [152, top, width, 26],
            0,
        )
    }

    fn combo(&self, window: HWND, top: i32, items: &[&str]) -> HWND {
        let combo = self.add(
            window,
            w!("COMBOBOX"),
            "",
            WS_TABSTOP | WS_VSCROLL | CBS_DROPDOWNLIST as u32,
            [152, top, 300, 150],
            0,
        );
        for item in items {
            unsafe { SendMessageW(combo, CB_ADDSTRING, 0, wide(item).as_ptr() as LPARAM) };
        }
        unsafe { SendMessageW(combo, CB_SETCURSEL, 0, 0) };
        combo
    }

    fn reason_ttl(&mut self, window: HWND, top: i32, default: &str) {
        self.label(window, "사유", top);
        self.reason = self.input(window, "", top, 520);
        self.label(window, "요청 기간 (초)", top + 35);
        self.ttl = self.input(window, default, top + 35, 130);
    }

    fn approval(&self) -> Option<&UserApprovalSummary> {
        let FormKind::Approvals(items) = &self.kind else {
            return None;
        };
        let index = unsafe { SendMessageW(self.list, LB_GETCURSEL, 0, 0) };
        usize::try_from(index)
            .ok()
            .and_then(|index| items.get(index))
    }

    fn select_approval(&self) {
        let item = self.approval();
        let details = item.map_or_else(|| self.detail.clone(), |a| format!(
            "지원번호  {}\r\n{}\r\n{} · {}\r\n{}\r\n템플릿  {}\r\n만료까지  {}\r\n남은 실행 횟수  {}\r\n\r\n승인 인자\r\n{}",
            a.request_id,a.target_path, state_name(&a.state), next_step(&a.state),a.decision_note, a.template_id.as_deref().unwrap_or("-"),
            a.expires_at.map_or_else(|| "-".into(), |time| format!("약 {}초 (PC 시계 기준)",time.saturating_sub(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs() as i64).max(0))), a.remaining_uses, argument_text(&a.approved_args)
        ));
        unsafe {
            SetWindowTextW(self.output, wide(&details).as_ptr());
            EnableWindow(self.submit, item.is_some_and(runnable_grant) as i32);
        }
    }

    fn submit(&self) -> Result<bool> {
        match &self.kind {
            FormKind::Consent { .. } => bail!("동의 창에서 직접 선택하세요."),
            FormKind::Folder(evidence) => {
                let rights = unsafe { SendMessageW(self.preset, CB_GETCURSEL, 0, 0) };
                let recursive = unsafe { SendMessageW(self.choice, BM_GETCHECK, 0, 0) } != 1;
                let mut request = client::request(
                    RequestOperation::SubmitApproval,
                    evidence.final_path.clone(),
                );
                request.approval = Some(ApprovalSubmission {
                    kind: ApprovalKind::ApprovalAclGrant as i32,
                    reason: self.text(self.reason),
                    template_or_preset: if rights == 0 { "read" } else { "modify" }.into(),
                    requested_duration_seconds: self.ttl()?,
                    acl_recursive: recursive,
                    expected_identity_digest: Some(wire::identity_digest(evidence).to_vec()),
                    coverage: if unsafe { SendMessageW(self.coverage, BM_GETCHECK, 0, 0) } == 1 {
                        "managed_only".into()
                    } else {
                        "strict".into()
                    },
                    ..Default::default()
                });
                return self.submit_request(
                    &request,
                    &format!(
                        "{} · {} · {}",
                        if rights == 0 { "읽기" } else { "수정" },
                        if recursive {
                            "하위 포함"
                        } else {
                            "폴더만"
                        },
                        if request.approval.as_ref().unwrap().coverage == "strict" {
                            "전체 확인"
                        } else {
                            "일부 항목 제외 허용"
                        }
                    ),
                );
            }
            FormKind::File(evidence) => {
                let mut request = client::request(
                    RequestOperation::SubmitApproval,
                    evidence.final_path.clone(),
                );
                let index = unsafe { SendMessageW(self.preset, CB_GETCURSEL, 0, 0) };
                let is_exe =
                    evidence.is_pe && evidence.final_path.to_ascii_lowercase().ends_with(".exe");
                let (kind, template) = match (is_exe, evidence.is_msi, index) {
                    (_, true, 0) => (ApprovalKind::ApprovalElevate, "elev.installer"),
                    (true, false, 0) => (ApprovalKind::ApprovalElevate, "elev.app.nochild"),
                    (true, false, 2) => (ApprovalKind::ApprovalDropRights, "drop.low"),
                    _ => (ApprovalKind::ApprovalAllowExec, ""),
                };
                let input = self.text(self.args);
                if !input.is_empty() {
                    let full = format!("\"C:\\NAL\\argument-parser.exe\" {input}");
                    request.args = win_common::split_command_line(OsStr::new(&full))?
                        .into_iter()
                        .skip(1)
                        .map(|arg| {
                            arg.into_string()
                                .map_err(|_| anyhow!("잘못된 유니코드 인자"))
                        })
                        .collect::<Result<Vec<_>>>()?;
                }
                let ttl = self.ttl()?;
                request.approval = Some(ApprovalSubmission {
                    kind: kind as i32,
                    reason: self.text(self.reason),
                    template_or_preset: template.into(),
                    requested_duration_seconds: ttl,
                    expected_identity_digest: Some(wire::identity_digest(evidence).to_vec()),
                    expected_argv_digest: Some(
                        common_policy::compute_argv_digest(&request.args).to_vec(),
                    ),
                    ..Default::default()
                });
                return self.submit_request(
                    &request,
                    &format!(
                        "{} · 제조사 {}\r\n인자 {}",
                        self.text(self.preset),
                        shown(&evidence.company_name),
                        argument_text(&request.args)
                    ),
                );
            }
            FormKind::Approvals(_) => {
                let grant = self
                    .approval()
                    .filter(|grant| runnable_grant(grant))
                    .context("실행 가능한 승인을 선택하세요")?;
                if !confirm(&format!(
                    "승인된 실행 횟수를 사용합니다. 계속할까요?\r\n{}\r\n인자 {}\r\n지원번호 {}",
                    grant.target_path,
                    argument_text(&grant.approved_args),
                    grant.request_id
                )) {
                    return Ok(false);
                }
                let mut request =
                    client::request(RequestOperation::RunGrant, grant.target_path.clone());
                request.args.clone_from(&grant.approved_args);
                request.grant_id.clone_from(&grant.grant_id);
                let pid = submit_exchange(&request)?.pid.context("실행 PID 없음")?;
                message(&format!("시작 확인 · PID {pid}\r\n지원번호 {} · 종료 결과는 프로그램에서 확인하세요.",grant.request_id), false);
            }
        }
        Ok(true)
    }

    fn respond(&self, window: HWND, approve: bool) {
        let (
            Some(consent),
            FormKind::Consent {
                nonce,
                digest,
                justification,
            },
        ) = (&self.consent, &self.kind)
        else {
            return;
        };
        let reason = if approve {
            self.text(self.reason)
        } else {
            String::new()
        };
        match consent.choose(Instant::now(), approve, *justification, &reason) {
            Action::EditReason => unsafe {
                SetWindowTextW(self.hint, wide("상승 사유를 1~500자로 입력하세요. Enter는 취소합니다. 승인 버튼을 클릭하거나 선택 후 Space를 누르세요.").as_ptr());
                SetFocus(self.reason);
                return;
            },
            Action::Send(approved) => {
                unsafe {
                    EnableWindow(self.submit, 0);
                    SetFocus(self.dismiss);
                }
                if send_consent(nonce, digest, approved, reason).is_err() && approved {
                    unsafe {
                        SetWindowTextW(self.hint, wide("처리 결과를 확인하지 못했습니다. 창을 닫고 실행 상태를 먼저 확인하세요.").as_ptr());
                    }
                    return;
                }
            }
            Action::Close => {}
        }
        unsafe {
            DestroyWindow(window);
        }
    }

    fn ttl(&self) -> Result<u64> {
        self.text(self.ttl)
            .trim()
            .parse()
            .context("기간을 초 단위 숫자로 입력하세요")
    }

    fn text(&self, control: HWND) -> String {
        if control.is_null() {
            return String::new();
        }
        let len = unsafe { GetWindowTextLengthW(control) }.clamp(0, 32_768) as usize;
        let mut text = vec![0; len + 1];
        let got = unsafe { GetWindowTextW(control, text.as_mut_ptr(), text.len() as i32) };
        String::from_utf16_lossy(&text[..got as usize])
    }

    fn submit_request(&self, request: &wire::v2::BrokerRequest, scope: &str) -> Result<bool> {
        let a = request.approval.as_ref().context("신청 정보가 없습니다.")?;
        ensure!(
            !a.reason.trim().is_empty(),
            "필요한 업무와 사유를 입력하세요."
        );
        let duration = if a.requested_duration_seconds == 0 {
            "정책 기본값".into()
        } else {
            format!("{}초", a.requested_duration_seconds)
        };
        if !confirm(&format!(
            "다음 내용으로 결재를 요청할까요?\r\n{}\r\n{scope}\r\n기간 {duration}\r\n사유 {}",
            request.path, a.reason
        )) {
            return Ok(false);
        }

        let reply = submit_exchange(request)?;
        message(
        &format!(
            "이 PC에 접수했습니다. 서버 전송과 승인은 트레이의 내 결재 요청에서 확인하세요.\r\n지원번호 {}",
            reply.approval_ticket_id.context("접수 번호 없음")?
        ),
        false,
    );
        Ok(true)
    }
}
fn submit_exchange(request: &wire::v2::BrokerRequest) -> Result<wire::v2::BrokerResponse> {
    let reply = client::exchange(request, NORMAL_TIMEOUT).context(
        "처리 결과를 확인하지 못했습니다. 다시 시도하기 전에 내 결재 요청을 확인하세요.",
    )?;
    ensure!(
        reply.action != wire::ResponseAction::Deny as i32,
        "브로커가 거부했습니다. {}",
        reply.reason
    );
    Ok(reply)
}
#[cfg(test)]
mod consent_tests;
#[cfg(test)]
use consent_tests::send_consent;

#[cfg(not(test))]
fn send_consent(nonce: &[u8], digest: &str, approved: bool, justification: String) -> Result<()> {
    let mut request = client::request(RequestOperation::ConsentReply, digest.into());
    request.consent = Some(wire::v2::ConsentSubmission {
        nonce: nonce.to_vec(),
        approved,
        justification,
    });
    client::call(&request, Duration::from_secs(3))?;
    Ok(())
}

fn next_step(state: &str) -> &'static str {
    match state {
        "queued_offline" => "연결되면 자동 전송됩니다. 중복 신청하지 마세요.",
        "pending" => "담당자가 검토 중입니다. 잠시 후 내 결재 요청을 다시 여세요.",
        "approved_grant" => "대상과 인자를 확인하고 아래 실행 버튼을 누르세요.",
        "published" => "이 PC에서 적용을 확인할 때까지 기다리세요.",
        "rejected" => "아래 사유를 확인하고 필요한 범위로 다시 신청하세요.",
        "expired" => "필요한 경우 새로 신청하세요.",
        "consumed" => "남은 횟수가 없습니다. 아래 결과를 확인하세요.",
        "applied" => "적용이 확인되었습니다.",
        _ => "지원번호를 관리자에게 알려 상태를 확인하세요.",
    }
}
fn state_name(state: &str) -> &str {
    match state {
        "queued_offline" => "전송 대기",
        "pending" => "결재 대기",
        "approved_grant" => "승인됨",
        "published" => "정책 배포됨",
        "applied" => "실효 적용 확인",
        "rejected" => "반려됨",
        "expired" => "만료됨",
        "consumed" => "사용 완료",
        _ => state,
    }
}

fn runnable_grant(a: &UserApprovalSummary) -> bool {
    a.state == "approved_grant" && a.remaining_uses > 0 && a.grant_id.is_some()
}

fn approvals() -> Result<()> {
    let state = call(RequestOperation::QueryUserState, String::new())?
        .tray_state
        .context("결재 상태 없음")?;
    let detail = if !state.server_online {
        "서버 연결 끊김 · 아래는 마지막 저장 상태입니다. 연결 후 다시 여세요."
    } else if state.my_approvals.is_empty() {
        "접수된 결재 요청이 없습니다."
    } else {
        "조회할 요청을 선택하세요."
    };
    form(Form::new(
        if state.server_online {
            "내 결재 요청 현황"
        } else {
            "내 결재 요청 · 오프라인 (저장된 상태)"
        },
        detail.into(),
        FormKind::Approvals(state.my_approvals),
    ))
}

fn dpi() -> i32 {
    unsafe { GetDpiForSystem() }.max(96).min(768) as i32
}

extern "system" fn form_proc(window: HWND, message_id: u32, w: WPARAM, l: LPARAM) -> LRESULT {
    if message_id == WM_NCCREATE {
        let create = unsafe { &*(l as *const CREATESTRUCTW) };
        unsafe { SetWindowLongPtrW(window, GWLP_USERDATA, create.lpCreateParams as isize) };
        return unsafe { DefWindowProcW(window, message_id, w, l) };
    }
    let state = unsafe { GetWindowLongPtrW(window, GWLP_USERDATA) } as *mut Form;
    if message_id == WM_CREATE {
        if let Some(form) = unsafe { state.as_mut() } {
            form.build(window);
            return 0;
        }
    }
    if message_id == WM_GETMINMAXINFO && !state.is_null() {
        let sizing = unsafe { &mut *(l as *mut MINMAXINFO) };
        let form = unsafe { &*state };
        let mut bounds = windows_sys::Win32::Foundation::RECT {
            left: 0,
            top: 0,
            right: 684 * form.scale / 96,
            bottom: form.height() * form.scale / 96,
        };
        unsafe {
            AdjustWindowRectEx(&mut bounds, FORM_STYLE, 0, WS_EX_CONTROLPARENT);
        }
        sizing.ptMinTrackSize = POINT {
            x: bounds.right - bounds.left,
            y: bounds.bottom - bounds.top,
        };
        sizing.ptMaxTrackSize.y = sizing.ptMinTrackSize.y;
        return 0;
    }
    if message_id == WM_SIZE && w != SIZE_MINIMIZED as usize && !state.is_null() {
        let form = unsafe { &*state };
        for control in [form.output, form.list, form.reason, form.args] {
            if control.is_null() {
                continue;
            }
            unsafe {
                let mut rect = windows_sys::Win32::Foundation::RECT::default();

                if GetWindowRect(control, &mut rect) != 0 {
                    let inset = if control == form.args || control == form.reason {
                        164
                    } else {
                        24
                    };
                    SetWindowPos(
                        control,
                        null_mut(),
                        0,
                        0,
                        ((l as i32) & 65535) - inset * form.scale / 96,
                        rect.bottom - rect.top,
                        SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE,
                    );
                }
            }
        }
        return 0;
    }
    let command = w as u16;
    if matches!(
        message_id,
        DM_GETDEFID | DM_SETDEFID | WM_TIMER | WM_COMMAND | WM_CLOSE
    ) {
        if let Some(form) = unsafe { state.as_ref() }.filter(|f| f.consent.is_some()) {
            match message_id {
                DM_GETDEFID => return ((DC_HASDEFID << 16) | u32::from(CANCEL)) as LRESULT,
                DM_SETDEFID => return 0,
                WM_TIMER if w == CONSENT_TIMER => {
                    if form
                        .consent
                        .as_ref()
                        .is_some_and(|c| Instant::now() >= c.deadline)
                    {
                        unsafe {
                            DestroyWindow(window);
                        }
                    }
                    return 0;
                }
                WM_CLOSE | WM_COMMAND => {
                    if message_id == WM_CLOSE || matches!(command, CANCEL | 1 | 2) {
                        form.respond(window, false);
                    } else if command == SUBMIT
                        && (w >> 16) == BN_CLICKED as usize
                        && l != 0
                        && l as HWND == form.submit
                        && unsafe { GetFocus() } == form.submit
                    {
                        form.respond(window, true);
                    }
                    return 0;
                }
                _ => {}
            }
        }
    }
    if message_id == WM_COMMAND && !matches!(command, SUBMIT | 1 | CANCEL | 2 | COPY | LIST) {
        return 0;
    }
    if matches!(message_id, WM_COMMAND | WM_CLOSE | WM_DESTROY) {
        let Some(form) = (unsafe { state.as_ref() }) else {
            return unsafe { DefWindowProcW(window, message_id, w, l) };
        };
        if form.busy.0.get() && message_id != WM_DESTROY {
            return 0;
        }
        match message_id {
            WM_COMMAND => {
                match w as u16 {
                    SUBMIT | 1 => {
                        let result = form.busy.run(|| {
                            unsafe {
                                EnableWindow(form.submit, 0);
                            }
                            form.submit()
                        });
                        match result {
                            Some(Ok(true)) => unsafe {
                                DestroyWindow(window);
                            },
                            Some(other) => {
                                if let Err(error) = other {
                                    message(&format!("{error:#}"), true);
                                }
                                if form.list.is_null() {
                                    unsafe {
                                        EnableWindow(form.submit, 1);
                                    }
                                } else {
                                    form.select_approval();
                                }
                                unsafe {
                                    SetFocus(form.submit);
                                }
                            }
                            None => {}
                        }
                    }
                    CANCEL | 2 => {
                        unsafe { DestroyWindow(window) };
                    }
                    COPY => {
                        if let Err(error) = copy_to_clipboard(window, &form.detail) {
                            message(&format!("{error:#}"), true);
                        }
                    }
                    LIST if (w >> 16) == LBN_SELCHANGE as usize => form.select_approval(),
                    _ => {}
                }
                return 0;
            }
            WM_CLOSE => {
                unsafe { DestroyWindow(window) };
                return 0;
            }
            WM_DESTROY => {
                unsafe { PostQuitMessage(0) };
                return 0;
            }
            _ => {}
        }
    }
    unsafe { DefWindowProcW(window, message_id, w, l) }
}

const FORM_STYLE: u32 = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_THICKFRAME;
impl Form {
    fn height(&self) -> i32 {
        match self.kind {
            FormKind::File(_) => 445,
            FormKind::Folder(_) => 315,
            FormKind::Consent { .. } => 395,
            FormKind::Approvals(_) => 485,
        }
    }
}
fn form(mut form: Form) -> Result<()> {
    let window = show_form(&mut form)?;
    message_loop(window);
    Ok(())
}

fn show_form(form: &mut Form) -> Result<HWND> {
    let height = form.height();
    let mut bounds = windows_sys::Win32::Foundation::RECT {
        left: 0,
        top: 0,
        right: 684 * form.scale / 96,
        bottom: height * form.scale / 96,
    };
    let style = FORM_STYLE;
    unsafe { AdjustWindowRectEx(&mut bounds, style, 0, WS_EX_CONTROLPARENT) };
    let window = create_window(
        w!("NalForm"),
        form.title,
        Some(form_proc),
        style,
        WS_EX_CONTROLPARENT,
        (bounds.right - bounds.left, bounds.bottom - bounds.top),
        (form as *mut Form).cast(),
    )?;
    unsafe {
        if form.consent.is_some()
            && (form.dismiss.is_null()
                || form.submit.is_null()
                || form.output.is_null()
                || form.hint.is_null()
                || (matches!(
                    form.kind,
                    FormKind::Consent {
                        justification: true,
                        ..
                    }
                ) && form.reason.is_null())
                || SetTimer(window, CONSENT_TIMER, 1000, None) == 0)
        {
            DestroyWindow(window);
            bail!("동의 창을 준비하지 못했습니다.");
        }
        ShowWindow(window, SW_SHOW);
        SetForegroundWindow(window);
        SetFocus(if form.consent.is_some() {
            form.dismiss
        } else if form.list.is_null() {
            form.output
        } else {
            form.list
        });
        if form.consent.is_some() && GetFocus() != form.dismiss {
            DestroyWindow(window);
            bail!("취소 버튼을 선택할 수 없어 동의 창을 닫았습니다.");
        }
    }
    Ok(window)
}

fn copy_to_clipboard(window: HWND, text: &str) -> Result<()> {
    ensure!(
        unsafe { OpenClipboard(window) } != 0,
        "클립보드를 열 수 없습니다"
    );
    struct Clipboard;
    impl Drop for Clipboard {
        fn drop(&mut self) {
            unsafe { CloseClipboard() };
        }
    }
    let _guard = Clipboard;
    let text = wide(text);
    let memory = unsafe { GlobalAlloc(GMEM_MOVEABLE, text.len() * size_of::<u16>()) };
    ensure!(!memory.is_null(), "클립보드 메모리를 할당할 수 없습니다");
    let data = unsafe { GlobalLock(memory) }.cast::<u16>();
    if data.is_null() {
        unsafe { GlobalFree(memory) };
        bail!("클립보드 메모리를 잠글 수 없습니다");
    }
    unsafe {
        data.copy_from_nonoverlapping(text.as_ptr(), text.len());
        GlobalUnlock(memory);
        if EmptyClipboard() == 0 || SetClipboardData(CF_UNICODETEXT as u32, memory).is_null() {
            GlobalFree(memory);
            bail!("클립보드를 갱신할 수 없습니다");
        }
    }
    Ok(())
}

fn create_window(
    class: *const u16,
    title: &str,
    proc: WNDPROC,
    style: u32,
    extended: u32,
    (width, height): (i32, i32),
    state: *mut std::ffi::c_void,
) -> Result<HWND> {
    let instance = unsafe { GetModuleHandleW(null()) };
    let spec = WNDCLASSW {
        lpfnWndProc: proc,
        hInstance: instance,
        lpszClassName: class,
        hIcon: unsafe { LoadIconW(null_mut(), IDI_APPLICATION) },
        hCursor: unsafe { LoadCursorW(null_mut(), IDC_ARROW) },
        hbrBackground: (windows_sys::Win32::Graphics::Gdi::COLOR_BTNFACE + 1) as _,
        ..Default::default()
    };
    ensure!(
        unsafe { RegisterClassW(&spec) } != 0,
        "창 클래스를 등록할 수 없습니다"
    );
    let window = unsafe {
        CreateWindowExW(
            extended,
            class,
            wide(title).as_ptr(),
            style,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            width,
            height,
            null_mut(),
            null_mut(),
            instance,
            state,
        )
    };
    ensure!(!window.is_null(), "창을 열 수 없습니다");
    Ok(window)
}

fn message_loop(dialog: HWND) {
    let mut msg = MSG::default();
    while unsafe { GetMessageW(&mut msg, null_mut(), 0, 0) } > 0 {
        dispatch(dialog, &msg);
    }
}

fn dispatch(dialog: HWND, msg: &MSG) {
    unsafe {
        if !dialog.is_null() {
            let state = GetWindowLongPtrW(dialog, GWLP_USERDATA) as *const Form;
            if let Some(form) = state.as_ref().filter(|f| f.consent.is_some()) {
                // IsDialogMessage can promote the focused push button to default
                // and activate it on Enter. Keep consent navigation independent.
                if msg.hwnd == dialog || IsChild(dialog, msg.hwnd) != 0 {
                    match (msg.message, msg.wParam as u16) {
                        (WM_KEYDOWN | WM_CHAR, VK_RETURN | VK_ESCAPE) => {
                            SendMessageW(dialog, WM_CLOSE, 0, 0);
                            return;
                        }
                        (WM_KEYDOWN, VK_TAB) => {
                            let back = GetKeyState(VK_SHIFT.into()) < 0;
                            let next = GetNextDlgTabItem(dialog, GetFocus(), back.into());
                            SetFocus(if next.is_null() { form.dismiss } else { next });
                            return;
                        }
                        (WM_KEYDOWN, VK_SPACE)
                            if msg.hwnd == form.submit
                                && (GetFocus() != form.submit || msg.lParam & (1 << 30) != 0) =>
                        {
                            return
                        }
                        _ => {}
                    }
                }
            } else if IsDialogMessageW(dialog, msg) != 0 {
                return;
            }
        }
        TranslateMessage(msg);
        DispatchMessageW(msg);
    }
}

#[derive(Default)]
struct Tray {
    explorer_message: u32,
    status: Option<UserTrayState>,
}

fn tray() -> Result<()> {
    use windows_sys::Win32::{
        Foundation::{CloseHandle, GetLastError, ERROR_ALREADY_EXISTS},
        System::Threading::CreateMutexW,
    };
    let singleton = unsafe { CreateMutexW(null(), 0, w!("Local\\NAL.Tray.v2")) };
    ensure!(!singleton.is_null(), "트레이 세션을 초기화할 수 없습니다");
    if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
        unsafe { CloseHandle(singleton) };
        return Ok(());
    }
    let mut tray = Tray {
        explorer_message: unsafe { RegisterWindowMessageW(w!("TaskbarCreated")) },
        status: None,
    };
    let window = create_window(
        w!("NalTray"),
        "NAL",
        Some(tray_proc),
        WS_POPUP,
        WS_EX_TOOLWINDOW,
        (0, 0),
        (&mut tray as *mut Tray).cast(),
    )?;
    icon(window, NIM_ADD, None);
    refresh(window, &mut tray);
    unsafe { SetTimer(window, 1, 20_000, None) };
    message_loop(null_mut());
    unsafe { CloseHandle(singleton) };
    Ok(())
}

extern "system" fn tray_proc(window: HWND, message: u32, w: WPARAM, l: LPARAM) -> LRESULT {
    if message == WM_NCCREATE {
        let create = unsafe { &*(l as *const CREATESTRUCTW) };
        unsafe { SetWindowLongPtrW(window, GWLP_USERDATA, create.lpCreateParams as isize) };
        return 1;
    }
    let state = unsafe { GetWindowLongPtrW(window, GWLP_USERDATA) } as *mut Tray;
    if message == WM_TIMER {
        if let Some(tray) = unsafe { state.as_mut() } {
            refresh(window, tray);
            return 0;
        }
    }
    if matches!(message, CALLBACK | WM_DESTROY) || (message >= 0xc000 && !state.is_null()) {
        let Some(tray) = (unsafe { state.as_ref() }) else {
            return unsafe { DefWindowProcW(window, message, w, l) };
        };
        match message {
            message if message == tray.explorer_message => {
                icon(window, NIM_ADD, tray.status.as_ref());
                return 0;
            }
            CALLBACK => {
                match l as u16 as u32 {
                    WM_RBUTTONUP | WM_CONTEXTMENU => {
                        let status = tray.status.clone();
                        popup(window, status.as_ref());
                    }
                    WM_LBUTTONDBLCLK | NIN_SELECT | NIN_KEYSELECT => open_approvals(),
                    _ => {}
                }
                return 0;
            }
            WM_DESTROY => {
                icon(window, NIM_DELETE, None);
                unsafe { PostQuitMessage(0) };
                return 0;
            }
            _ => {}
        }
    }
    unsafe { DefWindowProcW(window, message, w, l) }
}

fn data(window: HWND) -> NOTIFYICONDATAW {
    NOTIFYICONDATAW {
        cbSize: size_of::<NOTIFYICONDATAW>() as u32,
        hWnd: window,
        uID: 1,
        ..Default::default()
    }
}

fn put_label(buf: &mut [u16], text: &str) {
    let capacity = buf.len().saturating_sub(1);
    for (dst, src) in buf.iter_mut().take(capacity).zip(text.encode_utf16()) {
        *dst = src;
    }
}

fn status_text(state: Option<&UserTrayState>) -> String {
    let Some(state) = state else {
        return "NAL · 브로커 연결 끊김".into();
    };
    format!(
        "NAL · 서버 {} · 정책 {} · {}",
        if state.server_online {
            "연결됨"
        } else {
            "오프라인"
        },
        state.applied_bundle_version,
        if state.enforce_mode {
            "강제"
        } else {
            "감사"
        }
    )
}

fn icon(window: HWND, op: u32, state: Option<&UserTrayState>) {
    let mut data = data(window);
    data.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP | NIF_SHOWTIP;
    data.uCallbackMessage = CALLBACK;
    data.hIcon = unsafe { LoadIconW(null_mut(), IDI_INFORMATION) };
    put_label(&mut data.szTip, &status_text(state));
    unsafe {
        Shell_NotifyIconW(op, &data);
        if op == NIM_ADD {
            data.Anonymous.uVersion = NOTIFYICON_VERSION_4;
            Shell_NotifyIconW(NIM_SETVERSION, &data);
        }
    }
}

fn notify(window: HWND, title: &str, body: &str) {
    let mut data = data(window);
    data.uFlags = NIF_INFO;
    data.dwInfoFlags = NIIF_INFO | NIIF_RESPECT_QUIET_TIME;
    put_label(&mut data.szInfoTitle, title);
    put_label(&mut data.szInfo, body);
    unsafe { Shell_NotifyIconW(NIM_MODIFY, &data) };
}

fn refresh(window: HWND, tray: &mut Tray) {
    let request = client::request(RequestOperation::QueryUserState, String::new());
    let next = client::call(&request, Duration::from_secs(1))
        .ok()
        .and_then(|reply| reply.tray_state);
    if let (Some(previous), Some(current)) = (&tray.status, &next) {
        for a in &current.my_approvals {
            if matches!(
                a.state.as_str(),
                "approved_grant" | "rejected" | "published" | "applied"
            ) && !previous
                .my_approvals
                .iter()
                .any(|old| old.request_id == a.request_id && old.state == a.state)
            {
                notify(
                    window,
                    state_name(&a.state),
                    &if a.decision_note.is_empty() {
                        a.target_path.clone()
                    } else {
                        a.decision_note.clone()
                    },
                );
            }
        }
        for block in &current.recent_blocks {
            if !previous.recent_blocks.contains(block) {
                notify(window, "실행이 차단되었습니다", &block.path);
            }
        }
    }
    tray.status = next;
    icon(window, NIM_MODIFY, tray.status.as_ref());
}

fn popup(window: HWND, state: Option<&UserTrayState>) {
    unsafe {
        let menu = CreatePopupMenu();
        if menu.is_null() {
            return;
        }
        AppendMenuW(
            menu,
            MF_STRING | MF_DISABLED,
            0,
            wide(&status_text(state)).as_ptr(),
        );
        AppendMenuW(menu, MF_SEPARATOR, 0, null());
        AppendMenuW(menu, MF_STRING, 1, w!("내 결재 요청 현황"));
        let mut point = POINT::default();
        GetCursorPos(&mut point);
        SetForegroundWindow(window);
        let selected = TrackPopupMenu(
            menu,
            TPM_RETURNCMD | TPM_RIGHTBUTTON,
            point.x,
            point.y,
            0,
            window,
            null(),
        );
        DestroyMenu(menu);
        PostMessageW(window, WM_NULL, 0, 0);
        if selected == 1 {
            open_approvals();
        }
    }
}

fn open_approvals() {
    let task = || -> Result<()> {
        let image: PathBuf = std::env::current_exe()?;
        std::process::Command::new(image)
            .arg("--my-approvals")
            .spawn()?;
        Ok(())
    };
    if let Err(err) = task() {
        message(&format!("{err:#}"), true);
    }
}
