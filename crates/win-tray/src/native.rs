mod inbox;
mod style;
use super::consent::{Action, Consent};
use anyhow::{anyhow, bail, ensure, Context, Result};
use std::{
    ffi::OsStr,
    path::PathBuf,
    ptr::{null, null_mut},
    time::{Duration, Instant},
};
use style::{BRAND, GUIDE, HEADING, INTRO, SECONDARY, STAGE};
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
use windows_sys::Win32::{
    Foundation::RECT,
    Graphics::Gdi::{InvalidateRect, COLOR_WINDOW},
    System::SystemServices::{SS_CENTER, SS_CENTERIMAGE, SS_NOPREFIX},
    UI::Controls::{EM_SETMARGINS, EM_SETRECTNP, EM_SETTABSTOPS},
};
use windows_sys::{
    core::w,
    Win32::{
        Foundation::{GlobalFree, HWND, LPARAM, LRESULT, POINT, WPARAM},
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
const COPY_ID: u16 = 104;
const WIDTH: i32 = 684;
const EDGE: i32 = 24;
const FULL: i32 = WIDTH - 2 * EDGE;
const FIELD: i32 = 168;
const ROW: i32 = 40;
const FOOTER: i32 = 62;
const ACTION_HEIGHT: i32 = 42;
const CONSENT_TIMER: usize = 1;
const CONSENT_GUIDE: &str = "Enter 또는 Esc를 누르면 취소됩니다.\r\n승인하려면 ‘실행 승인’을 클릭하거나 Tab으로 이동해 Space를 누르세요.";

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
            let detail = folder_text(&evidence);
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
            let details = consent_text(&prompt.path, &prompt.signer, &prompt.args, &prompt.sha256);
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

fn consent_text(path: &str, signer: &str, args: &[String], hash: &str) -> String {
    // Preserve Explorer separators. Keep control characters escaped so that
    // a path cannot add a second line or another label to the prompt.
    let mut display = String::with_capacity(path.len());
    for c in path.chars() {
        if matches!(c, '\\' | '\'') {
            display.push(c);
        } else {
            display.extend(c.escape_debug());
        }
    }
    format!(
        "대상 경로\t{display}\r\n\r\n서명자\t{}\r\n\r\n실행 인자\t{}\r\n\r\nSHA-256\r\n{hash}",
        shown(signer),
        argument_text(args)
    )
}

fn folder_text(e: &FileEvidence) -> String {
    format!(
        "대상 폴더\t{}\r\n관리 루트\t{}\r\n객체 ID\t{}",
        e.final_path,
        e.matched_managed_root_id.as_deref().unwrap_or("정보 없음"),
        shown(&hex::encode(&e.file_id_128))
    )
}

fn evidence_text(e: &FileEvidence) -> String {
    let mut text = format!(
        concat!(
            "대상 경로\t{}\r\n서명자\t{}\r\n제조사\t{}\r\n제품\t{}\r\n버전\t{}\r\n",
            "\r\nSHA-256\r\n{}\r\n\r\n",
            "서명 상태\t{} ({}, 0x{:08X})\r\n\r\nCI SHA-256\r\n{}\r\n\r\n",
            "게시자\t{}\r\n인증서 SHA-256\r\n{}\r\nMOTW\t{}"
        ),
        e.final_path,
        shown(&e.signer_cn),
        shown(&e.company_name),
        shown(&e.product_name),
        shown(&e.file_version),
        shown(&hex::encode(&e.file_sha256)),
        if e.signature_trusted {
            "유효"
        } else {
            "신뢰 확인 불가"
        },
        shown(&e.signature_source),
        e.wintrust_status as u32,
        shown(&hex::encode(&e.authenticode_sha256)),
        shown(&e.publisher_dn),
        shown(&hex::encode(&e.leaf_cert_sha256)),
        e.motw_zone
            .map_or_else(|| "정보 없음".into(), |v| v.to_string())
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
    stage: HWND,
    remaining: HWND,
    copy_id: HWND,
    divider: HWND,
    status: HWND,
    fonts: style::Fonts,
    contrast: std::cell::Cell<bool>,
    compact: i32,
    inbox_rows: i32,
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
            inbox_rows: match &kind {
                FormKind::Approvals(items) => items.len().min(3) as i32,
                _ => 0,
            },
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
            stage: null_mut(),
            remaining: null_mut(),
            copy_id: null_mut(),
            divider: null_mut(),
            status: null_mut(),
            fonts: style::Fonts::default(),
            contrast: std::cell::Cell::new(true),
            compact: 0,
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
        unsafe { SendMessageW(child, WM_SETFONT, self.fonts.for_control(id), 1) };
        if matches!(id, BRAND | STAGE | style::SIGNED | style::CAUTION) && !child.is_null() {
            style::round_label(child, width, height, self.scale);
        }
        child
    }

    fn empty_inbox(&self) -> bool {
        matches!(&self.kind, FormKind::Approvals(items) if items.is_empty())
    }

    fn build(&mut self, window: HWND) {
        self.fonts = style::Fonts::new(self.scale);
        self.contrast.set(style::high_contrast());
        let (heading, intro) = match &self.kind {
            FormKind::File(e) => (
                "파일 권한 요청",
                if e.msi_has_custom_actions {
                    "추가 작업이 포함된 설치 파일입니다. 아래에서 서명과 작업 내용을 확인하세요."
                } else if e.signature_trusted {
                    "대상 경로와 서명자를 확인한 후 필요한 권한을 선택하세요."
                } else {
                    "이 파일의 서명을 확인할 수 없습니다. 신청 전에 파일 출처를 확인하세요."
                },
            ),
            FormKind::Folder(_) => (
                "폴더 권한 요청",
                "업무에 필요한 권한과 적용 범위를 선택하세요. 기본 범위는 선택한 폴더입니다.",
            ),
            FormKind::Consent { .. } => (
                "관리자 권한으로 실행할까요?",
                "직접 요청한 파일인지 확인하세요. 경로와 서명자, 실행 인자가 다르면 취소하세요.",
            ),
            FormKind::Approvals(_) => ("내 결재 요청", self.detail.as_str()),
        };
        self.add(
            window,
            w!("STATIC"),
            "NAL",
            SS_CENTER | SS_CENTERIMAGE,
            [EDGE, 22, 56, 32],
            BRAND,
        );
        self.add(
            window,
            w!("STATIC"),
            heading,
            SS_CENTERIMAGE | SS_NOPREFIX,
            [96, 17, WIDTH - 264, 42],
            HEADING,
        );
        let status = match &self.kind {
            FormKind::File(e) => Some(if e.signature_trusted {
                ("서명 유효".to_string(), style::SIGNED)
            } else {
                ("서명 확인 불가".to_string(), style::CAUTION)
            }),
            FormKind::Approvals(items) => Some((format!("요청 {}건", items.len()), STAGE)),
            _ => None,
        };
        if let Some((text, id)) = status {
            self.status = self.add(
                window,
                w!("STATIC"),
                &text,
                SS_CENTER | SS_CENTERIMAGE | SS_NOPREFIX,
                [WIDTH - EDGE - 126, 22, 126, 32],
                id,
            );
        }
        self.add(
            window,
            w!("STATIC"),
            intro,
            SS_NOPREFIX,
            [EDGE, 66, FULL, 32],
            INTRO,
        );
        let mut top = 100;
        if self.empty_inbox() {
            // Do not display a blank selection, empty detail pane or execution controls.
            self.output = self.add(
                window,
                w!("EDIT"),
                concat!(
                    "파일 탐색기에서 대상 항목을 마우스 오른쪽 버튼으로 클릭하세요.\r\n\r\n",
                    "파일\tNAL - 파일 정보 확인 및 승인 요청\r\n",
                    "폴더\tNAL - 폴더 권한 요청"
                ),
                (ES_MULTILINE | ES_READONLY) as u32,
                [EDGE, top, FULL, 120],
                style::EVIDENCE,
            );
            set_columns(self.output, EM_SETTABSTOPS);
            self.inset_details();
            self.dismiss = self.add(
                window,
                w!("BUTTON"),
                "닫기",
                WS_TABSTOP | BS_DEFPUSHBUTTON as u32,
                [
                    WIDTH - EDGE - 112,
                    self.height() - FOOTER,
                    112,
                    ACTION_HEIGHT,
                ],
                CANCEL,
            );
            return;
        }
        let height = match &self.kind {
            FormKind::Folder(_) => 96,
            FormKind::File(_) => 184,
            FormKind::Consent { .. } => 206,
            FormKind::Approvals(items) => {
                let rows_height = self.inbox_rows * inbox::ROW_HEIGHT;
                self.list = self.add(
                    window,
                    w!("LISTBOX"),
                    "",
                    WS_TABSTOP
                        | WS_VSCROLL
                        | (LBS_NOTIFY | LBS_OWNERDRAWFIXED | LBS_HASSTRINGS | LBS_NOINTEGRALHEIGHT)
                            as u32,
                    [EDGE, top, FULL, rows_height],
                    LIST,
                );
                if self.list.is_null() || !inbox::populate(self.list, self.scale, items) {
                    // A missing row would make the next index refer to a different request.
                    return;
                }
                top += rows_height + 14;
                self.stage = self.add(
                    window,
                    w!("STATIC"),
                    "",
                    SS_CENTER | SS_CENTERIMAGE | SS_NOPREFIX,
                    [EDGE, top, 124, 30],
                    STAGE,
                );
                self.remaining = self.add(
                    window,
                    w!("STATIC"),
                    "",
                    SS_CENTERIMAGE | SS_NOPREFIX,
                    [158, top, WIDTH - 178, 30],
                    SECONDARY,
                );
                top += 38;
                self.hint = self.add(
                    window,
                    w!("STATIC"),
                    "",
                    SS_NOPREFIX,
                    [EDGE, top, FULL, 28],
                    INTRO,
                );
                top += 32;
                158
            }
        } - self.compact;
        self.output = self.add(
            window,
            w!("EDIT"),
            &self.detail,
            WS_TABSTOP | WS_VSCROLL | (ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL) as u32,
            [EDGE, top, FULL, height],
            style::EVIDENCE,
        );
        set_columns(self.output, EM_SETTABSTOPS);
        self.inset_details();
        top += height + 20;
        match self.kind {
            FormKind::File(ref e) => {
                let runnable = e.is_pe && e.final_path.to_ascii_lowercase().ends_with(".exe");
                self.label(window, "요청 권한", top);
                self.preset = self.combo(
                    window,
                    top,
                    if e.is_msi {
                        &["권한 상승 · MSI 설치", "실행 허용"]
                    } else if runnable {
                        &["권한 상승", "실행 허용", "권한 하강"]
                    } else {
                        &["실행 허용"]
                    },
                );
                self.label(window, "실행 인자 (선택)", top + ROW);
                self.args = self.input(window, "", top + ROW, WIDTH - FIELD - EDGE);
                self.reason_ttl(window, top + 2 * ROW, "0");
                self.add(
                    window,
                    w!("BUTTON"),
                    "전체 정보 복사",
                    WS_TABSTOP,
                    [EDGE, self.height() - FOOTER, 132, ACTION_HEIGHT],
                    COPY,
                );
                self.action_buttons(window, "결재 요청 제출");
            }
            FormKind::Folder(_) => {
                self.label(window, "적용 범위", top);
                self.choice = self.add(
                    window,
                    w!("BUTTON"),
                    "이 폴더만",
                    WS_TABSTOP | WS_GROUP | BS_AUTORADIOBUTTON as u32,
                    [FIELD, top, 126, 30],
                    0,
                );
                self.add(
                    window,
                    w!("BUTTON"),
                    "하위 폴더와 파일 포함",
                    BS_AUTORADIOBUTTON as u32,
                    [308, top, 254, 30],
                    0,
                );
                unsafe {
                    SendMessageW(self.choice, BM_SETCHECK, 1, 0);
                }
                self.label(window, "권한", top + ROW);
                self.preset = self.combo(window, top + ROW, &["읽기", "수정"]);
                self.coverage = self.add(
                    window,
                    w!("BUTTON"),
                    "회수할 수 없는 하위 항목 제외 허용",
                    WS_TABSTOP | BS_AUTOCHECKBOX as u32,
                    [FIELD, top + 2 * ROW, 430, 30],
                    0,
                );
                self.reason_ttl(window, top + 3 * ROW, "28800");
                self.action_buttons(window, "결재 요청 제출");
            }
            FormKind::Consent { justification, .. } => {
                if justification {
                    self.label(window, "실행 사유 (필수)", top);
                    self.reason = self.input(window, "", top, WIDTH - FIELD - EDGE);
                    top += ROW;
                }
                self.hint = self.add(
                    window,
                    w!("STATIC"),
                    CONSENT_GUIDE,
                    SS_NOPREFIX,
                    [EDGE, top, FULL, 48],
                    GUIDE,
                );
                self.action_buttons(window, "실행 승인");
            }
            FormKind::Approvals(_) => {
                self.copy_id = self.add(
                    window,
                    w!("BUTTON"),
                    "지원번호 복사",
                    WS_TABSTOP,
                    [EDGE, self.height() - FOOTER, 144, ACTION_HEIGHT],
                    COPY_ID,
                );
                self.action_buttons(window, "승인된 항목 실행");
                self.select_approval();
            }
        }
    }

    fn action_buttons(&mut self, window: HWND, label: &str) {
        let (submit_style, cancel_style) = if self.consent.is_some() {
            (BS_PUSHBUTTON, BS_DEFPUSHBUTTON)
        } else {
            (BS_DEFPUSHBUTTON, BS_PUSHBUTTON)
        };
        let top = self.height() - FOOTER;
        self.divider = self.add(
            window,
            w!("STATIC"),
            "",
            0,
            [EDGE, top - 15, FULL, 1],
            style::DIVIDER,
        );
        self.submit = self.add(
            window,
            w!("BUTTON"),
            label,
            WS_TABSTOP | submit_style as u32,
            [WIDTH - EDGE - 290, top, 168, ACTION_HEIGHT],
            SUBMIT,
        );
        self.dismiss = self.add(
            window,
            w!("BUTTON"),
            if self.consent.is_some() {
                "취소"
            } else {
                "닫기"
            },
            WS_TABSTOP | cancel_style as u32,
            [WIDTH - EDGE - 112, top, 112, ACTION_HEIGHT],
            CANCEL,
        );
    }

    fn label(&self, window: HWND, text: &str, top: i32) {
        self.add(
            window,
            w!("STATIC"),
            text,
            SS_CENTERIMAGE,
            [EDGE, top, FIELD - EDGE - 6, 30],
            0,
        );
    }

    fn inset_details(&self) {
        let mut rect = RECT::default();
        unsafe {
            if GetClientRect(self.output, &mut rect) != 0 {
                let pad = (14 * self.scale / 96).min(rect.bottom / 8);
                rect.left += pad;
                rect.right -= pad;
                rect.top += pad;
                rect.bottom -= pad;
                SendMessageW(
                    self.output,
                    EM_SETRECTNP,
                    0,
                    (&rect as *const RECT) as LPARAM,
                );
            }
        }
    }

    fn pad(&self, child: HWND) {
        let margin = 8 * self.scale / 96;
        unsafe {
            SendMessageW(
                child,
                EM_SETMARGINS,
                (EC_LEFTMARGIN | EC_RIGHTMARGIN) as usize,
                (margin | (margin << 16)) as isize,
            );
        }
    }

    fn input(&self, window: HWND, text: &str, top: i32, width: i32) -> HWND {
        let edit = self.add(
            window,
            w!("EDIT"),
            text,
            WS_TABSTOP | WS_BORDER | ES_AUTOHSCROLL as u32,
            [FIELD, top, width, 30],
            0,
        );
        self.pad(edit);
        edit
    }

    fn combo(&self, window: HWND, top: i32, items: &[&str]) -> HWND {
        let combo = self.add(
            window,
            w!("COMBOBOX"),
            "",
            WS_TABSTOP | WS_VSCROLL | CBS_DROPDOWNLIST as u32,
            [FIELD, top, WIDTH - FIELD - EDGE, 170],
            0,
        );
        for item in items {
            unsafe {
                SendMessageW(combo, CB_ADDSTRING, 0, wide(item).as_ptr() as LPARAM);
            }
        }
        unsafe {
            SendMessageW(combo, CB_SETCURSEL, 0, 0);
        }
        combo
    }

    fn reason_ttl(&mut self, window: HWND, top: i32, default: &str) {
        self.label(window, "요청 사유 (필수)", top);
        self.reason = self.input(window, "", top, WIDTH - FIELD - EDGE);
        self.label(window, "유효 기간 (초)", top + ROW);
        self.ttl = self.input(window, default, top + ROW, 110);
        self.add(
            window,
            w!("STATIC"),
            if default == "0" {
                "0을 입력하면 정책 기본값을 사용합니다."
            } else {
                "기본값 28,800초는 8시간입니다."
            },
            SS_CENTERIMAGE,
            [FIELD + 124, top + ROW, 354, 30],
            SECONDARY,
        );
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
        let (stage, remaining, guide, details) = if let Some(a) = item {
            let remaining = match (a.state.as_str(), a.expires_at) {
                ("approved_grant", Some(time)) => {
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs() as i64;
                    format!(
                        "남은 실행 횟수 {}회    ·    선택 시 만료까지 약 {}초 (PC 기준)",
                        a.remaining_uses,
                        time.saturating_sub(now).max(0)
                    )
                }
                ("approved_grant", None) => format!(
                    "남은 실행 횟수 {}회    ·    만료 시각 미확인",
                    a.remaining_uses
                ),
                _ => match ApprovalKind::try_from(a.kind) {
                    Ok(ApprovalKind::ApprovalElevate) => "권한 상승 요청".into(),
                    Ok(ApprovalKind::ApprovalDropRights) => "권한 하강 요청".into(),
                    Ok(ApprovalKind::ApprovalAllowExec) => "실행 허용 요청".into(),
                    Ok(ApprovalKind::ApprovalAclGrant) => "폴더 권한 요청".into(),
                    _ => String::new(),
                },
            };
            let guide = if a.state == "approved_grant" && !runnable_grant(a) {
                "실행할 수 있는 권한이 없습니다. 지원번호로 상태를 확인하세요."
            } else {
                next_step(&a.state)
            };
            let mut details = format!("지원번호\t{}\r\n대상 경로\t{}", a.request_id, a.target_path);
            if !inbox::waiting(a) && !a.decision_note.trim().is_empty() {
                details.push_str(&format!("\r\n\r\n처리 내용\t{}", a.decision_note.trim()));
            }
            if a.state == "approved_grant" || !a.approved_args.is_empty() {
                details.push_str(&format!(
                    "\r\n승인 인자\t{}",
                    argument_text(&a.approved_args)
                ));
            }
            if let Some(template) = a.template_id.as_deref().filter(|t| !t.is_empty()) {
                details.push_str(&format!("\r\n템플릿\t{template}"));
            }
            (state_name(&a.state), remaining, guide, details)
        } else {
            (
                "선택 전",
                String::new(),
                "위 목록에서 파일이나 폴더를 선택하세요.",
                "지원번호로 관리자에게 처리 상태를 문의할 수 있습니다.\r\n실행이 승인된 경우 대상과 남은 횟수를 먼저 확인하세요.".into(),
            )
        };
        unsafe {
            SetWindowTextW(self.stage, wide(stage).as_ptr());
            SetWindowTextW(self.remaining, wide(&remaining).as_ptr());
            SetWindowTextW(self.hint, wide(guide).as_ptr());
            SetWindowTextW(self.output, wide(&details).as_ptr());
            SetWindowTextW(self.copy_id, wide("지원번호 복사").as_ptr());
            EnableWindow(self.copy_id, item.is_some() as i32);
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
        "approved_grant" => "대상과 인자를 확인한 뒤 필요한 경우에만 실행하세요.",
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

fn inbox_intro(online: bool, empty: bool) -> &'static str {
    match (online, empty) {
        (false, true) => "서버 연결 끊김 · 이 PC에 저장된 요청이 없습니다. 연결 후 다시 여세요.",
        (false, false) => "서버 연결 끊김 · 아래는 마지막 저장 상태입니다. 연결 후 다시 여세요.",
        (true, true) => "접수된 결재 요청이 없습니다.",
        (true, false) => "요청을 선택해 처리 결과와 다음 단계를 확인하세요.",
    }
}

fn inbox_title(online: bool) -> &'static str {
    if online {
        "내 결재 요청 현황"
    } else {
        "내 결재 요청 · 오프라인 (저장된 상태)"
    }
}

fn approvals() -> Result<()> {
    let state = call(RequestOperation::QueryUserState, String::new())?
        .tray_state
        .context("결재 상태 없음")?;
    let detail = inbox_intro(state.server_online, state.my_approvals.is_empty());
    form(Form::new(
        inbox_title(state.server_online),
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
            right: WIDTH * form.scale / 96,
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
    if !state.is_null() {
        match message_id {
            WM_MEASUREITEM if w == LIST as usize && l != 0 => {
                return unsafe { inbox::measure(l, dpi()) };
            }
            WM_DRAWITEM if w == LIST as usize && l != 0 => {
                return unsafe { inbox::draw(&*state, window, l) };
            }
            WM_NOTIFY => {
                return unsafe { style::button_paint(&*state, window, w, l) };
            }
            WM_CTLCOLORSTATIC => {
                return style::colors(w as _, l as HWND, unsafe { (*state).contrast.get() });
            }
            WM_SETTINGCHANGE | WM_SYSCOLORCHANGE => unsafe {
                (*state).contrast.set(style::high_contrast());
                InvalidateRect(window, null(), 1);
                if !(*state).list.is_null() {
                    InvalidateRect((*state).list, null(), 1);
                }
            },
            WM_SIZE if w != SIZE_MINIMIZED as usize => {
                unsafe { &*state }.resize(l as i32 & 65535);
                return 0;
            }
            _ => {}
        }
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
    if message_id == WM_COMMAND
        && !matches!(command, SUBMIT | 1 | CANCEL | 2 | COPY | COPY_ID | LIST)
    {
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
                    SUBMIT | 1 if form.empty_inbox() => {
                        if command == 1 {
                            unsafe { DestroyWindow(window) };
                        }
                    }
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
                    COPY | COPY_ID => {
                        let text = if command == COPY_ID {
                            let Some(a) = form.approval() else {
                                return 0;
                            };
                            &a.request_id
                        } else {
                            &form.detail
                        };
                        if let Err(error) = copy_to_clipboard(window, text) {
                            message(&format!("{error:#}"), true);
                        } else if command == COPY_ID {
                            unsafe {
                                SetWindowTextW(form.copy_id, wide("복사 완료").as_ptr());
                            }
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
        (match self.kind {
            FormKind::File(_) => 552,
            FormKind::Folder(_) => 498,
            FormKind::Consent { justification, .. } => 466 + if justification { ROW } else { 0 },
            FormKind::Approvals(_) if self.empty_inbox() => 302,
            FormKind::Approvals(_) => 444 + self.inbox_rows * inbox::ROW_HEIGHT,
        }) - self.compact
    }

    // On short desktops keep the footer, fields and default cancel button visible.
    fn fit(&mut self) {
        let mut area = RECT::default();
        let mut frame = RECT::default();
        unsafe {
            if SystemParametersInfoW(SPI_GETWORKAREA, 0, (&mut area as *mut RECT).cast(), 0) == 0
                || AdjustWindowRectEx(&mut frame, FORM_STYLE, 0, WS_EX_CONTROLPARENT) == 0
            {
                return;
            }
        }
        let available = (area.bottom - area.top - (frame.bottom - frame.top)) * 96 / self.scale;
        // Keep whole rows and leave room to read the selected request on small desktops.
        while self.inbox_rows > 1 && self.height() + 8 > available {
            self.inbox_rows -= 1;
        }
        let limit = match self.kind {
            FormKind::File(_) => 131,
            FormKind::Folder(_) => 52,
            FormKind::Approvals(_) if self.empty_inbox() => 0,
            FormKind::Consent { .. } => 148,
            FormKind::Approvals(_) => 105,
        };
        let base = match &self.kind {
            FormKind::Approvals(items) if !items.is_empty() && items.iter().all(inbox::waiting) => {
                68
            }
            _ => 0,
        };
        self.compact = (self.height() + 8 - available).clamp(base, limit);
    }

    fn resize(&self, width: i32) {
        let unit = |value: i32| value * self.scale / 96;
        for control in [
            self.output,
            self.divider,
            self.status,
            self.list,
            self.remaining,
            self.reason,
            self.args,
            self.preset,
            self.submit,
            self.dismiss,
        ] {
            if control.is_null() {
                continue;
            }
            unsafe {
                let mut rect = RECT::default();
                if GetWindowRect(control, &mut rect) == 0 {
                    continue;
                }
                if control == self.status {
                    SetWindowPos(
                        control,
                        null_mut(),
                        width - unit(EDGE + 126),
                        unit(22),
                        0,
                        0,
                        SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE,
                    );
                    continue;
                }
                let anchor = if control == self.submit {
                    Some(290)
                } else if control == self.dismiss {
                    Some(112)
                } else {
                    None
                };
                if let Some(right) = anchor {
                    SetWindowPos(
                        control,
                        null_mut(),
                        width - unit(EDGE + right),
                        unit(self.height() - FOOTER),
                        0,
                        0,
                        SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE,
                    );
                } else {
                    let x =
                        if control == self.reason || control == self.args || control == self.preset
                        {
                            FIELD
                        } else if control == self.remaining {
                            158
                        } else {
                            EDGE
                        };
                    SetWindowPos(
                        control,
                        null_mut(),
                        0,
                        0,
                        width - unit(EDGE) - unit(x),
                        if control == self.preset {
                            unit(170)
                        } else {
                            rect.bottom - rect.top
                        },
                        SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE,
                    );
                    if control == self.output {
                        self.inset_details();
                    }
                }
            }
        }
    }
}
// The native details edit control accepts tab stops in dialog units.
fn set_columns(control: HWND, message: u32) {
    let stop = 66_i32;
    unsafe {
        SendMessageW(control, message, 1, (&stop as *const i32) as LPARAM);
    }
}

fn form(mut form: Form) -> Result<()> {
    let window = show_form(&mut form)?;
    message_loop(window);
    Ok(())
}

fn show_form(form: &mut Form) -> Result<HWND> {
    form.fit();
    let height = form.height();
    let mut bounds = windows_sys::Win32::Foundation::RECT {
        left: 0,
        top: 0,
        right: WIDTH * form.scale / 96,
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
        if form.inbox_rows > 0
            && (form.list.is_null()
                || form.output.is_null()
                || form.submit.is_null()
                || form.dismiss.is_null()
                || form.copy_id.is_null())
        {
            DestroyWindow(window);
            bail!("결재 요청 목록을 표시하지 못했습니다. 창을 다시 열어 주세요.");
        }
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
        SetFocus(if form.consent.is_some() || form.empty_inbox() {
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
        hIcon: unsafe { LoadIconW(null_mut(), IDI_SHIELD) },
        hCursor: unsafe { LoadCursorW(null_mut(), IDC_ARROW) },
        hbrBackground: (COLOR_WINDOW + 1) as _,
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

#[derive(Clone, Copy, PartialEq, Eq)]
struct TrayLabel {
    server_online: bool,
    applied_bundle_version: u64,
    enforce_mode: bool,
}
#[derive(Default)]
struct Tray {
    explorer_message: u32,
    status: Option<TrayLabel>,
    icon_ready: std::cell::Cell<bool>,
    approvals: std::collections::HashSet<(String, String)>,
    blocks: Vec<wire::v2::UserBlockNotice>,
}

impl Tray {
    // Keep only notification keys, not paths, arguments, notes or grant IDs
    // from the approval history. First contact and reconnection are baselines.
    fn update(&mut self, next: Option<UserTrayState>, mut emit: impl FnMut(&str, &str)) -> bool {
        let old = self.status;
        self.status = next.map(|s| {
            let mut keys = std::collections::HashSet::new();
            for a in s.my_approvals {
                if !matches!(
                    a.state.as_str(),
                    "approved_grant" | "rejected" | "published" | "applied"
                ) {
                    continue;
                }
                let key = (a.request_id, a.state);
                if old.is_some() && !self.approvals.contains(&key) {
                    emit(
                        state_name(&key.1),
                        if a.decision_note.is_empty() {
                            &a.target_path
                        } else {
                            &a.decision_note
                        },
                    );
                }
                keys.insert(key);
            }
            self.approvals = keys;
            if old.is_some() {
                for b in &s.recent_blocks {
                    if !self.blocks.contains(b) {
                        emit("실행이 차단되었습니다", &b.path);
                    }
                }
            }
            self.blocks = s.recent_blocks;
            TrayLabel {
                server_online: s.server_online,
                applied_bundle_version: s.applied_bundle_version,
                enforce_mode: s.enforce_mode,
            }
        });
        if self.status.is_none() && old.is_some() {
            self.approvals = Default::default();
            self.blocks = Vec::new();
        }
        old != self.status
    }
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
        ..Default::default()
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
    tray.icon_ready.set(icon(window, NIM_ADD, None));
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
                tray.icon_ready
                    .set(icon(window, NIM_ADD, tray.status.as_ref()));
                return 0;
            }
            CALLBACK => {
                match l as u16 as u32 {
                    WM_RBUTTONUP | WM_CONTEXTMENU => {
                        let status = tray.status;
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

fn status_text(state: Option<&TrayLabel>) -> String {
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

fn icon(window: HWND, op: u32, state: Option<&TrayLabel>) -> bool {
    let mut data = data(window);
    data.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP | NIF_SHOWTIP;
    data.uCallbackMessage = CALLBACK;
    data.hIcon = unsafe {
        LoadIconW(
            null_mut(),
            if state.is_some_and(|s| s.server_online) {
                IDI_SHIELD
            } else {
                IDI_WARNING
            },
        )
    };
    put_label(&mut data.szTip, &status_text(state));
    unsafe {
        if Shell_NotifyIconW(op, &data) == 0 {
            return false;
        }
        if op == NIM_ADD {
            data.Anonymous.uVersion = NOTIFYICON_VERSION_4;
            Shell_NotifyIconW(NIM_SETVERSION, &data);
        }
        true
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
    let changed = tray.update(next, |title, body| notify(window, title, body));
    if !tray.icon_ready.get() {
        tray.icon_ready
            .set(icon(window, NIM_ADD, tray.status.as_ref()));
    } else if changed {
        tray.icon_ready
            .set(icon(window, NIM_MODIFY, tray.status.as_ref()));
    }
}

fn popup(window: HWND, state: Option<&TrayLabel>) {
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
