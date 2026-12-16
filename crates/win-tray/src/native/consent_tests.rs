//! Interactive desktop only. This test binary replaces the consent transport
//! at compile time and targets only the controls it creates on its own thread.
use super::*;
use crate::consent::WINDOW;
use std::cell::Cell;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    GetKeyboardState, IsWindowEnabled, SetKeyboardState, VK_F4,
};

// Both desktop tests register the same process-wide window class.
static DESKTOP: std::sync::Mutex<()> = std::sync::Mutex::new(());

thread_local! {
    static FAIL: Cell<bool> = const { Cell::new(false) };
    static ATTEMPTS: Cell<usize> = const { Cell::new(0) };
    static YES: Cell<usize> = const { Cell::new(0) };
    static NO: Cell<usize> = const { Cell::new(0) };
}

pub(super) fn send_consent(_: &[u8], _: &str, approved: bool, _: String) -> Result<()> {
    ATTEMPTS.set(ATTEMPTS.get() + 1);
    ensure!(!FAIL.get(), "simulated transport failure");
    let counter = if approved { &YES } else { &NO };
    counter.set(counter.get() + 1);
    Ok(())
}

fn key(window: HWND, key: u16, repeat: bool) {
    unsafe {
        let hwnd = GetFocus();
        assert_ne!(IsChild(window, hwnd), 0);
        let alt = key == VK_F4;
        let down = if alt { WM_SYSKEYDOWN } else { WM_KEYDOWN };
        let flags = 1 | ((repeat as isize) << 30) | ((alt as isize) << 29);
        let msg = MSG {
            hwnd,
            message: down,
            wParam: key as usize,
            lParam: flags,
            ..Default::default()
        };
        dispatch(window, &msg);
        if IsWindow(hwnd) != 0 {
            dispatch(
                window,
                &MSG {
                    message: if alt { WM_SYSKEYUP } else { WM_KEYUP },
                    lParam: flags | (3 << 30),
                    ..msg
                },
            );
        }
        pump(window);
    }
}

fn pump(window: HWND) {
    unsafe {
        let mut msg = MSG::default();
        while PeekMessageW(&mut msg, null_mut(), 0, 0, PM_REMOVE) != 0 {
            if msg.message != WM_QUIT && IsWindow(window) != 0 {
                dispatch(window, &msg);
            }
        }
    }
}

fn assert_cancel_default(window: HWND, form: &Form) {
    unsafe {
        assert_eq!(
            SendMessageW(window, DM_GETDEFID, 0, 0) as u32,
            (DC_HASDEFID << 16) | CANCEL as u32
        );
        assert_eq!(
            GetWindowLongW(form.dismiss, GWL_STYLE) & BS_TYPEMASK,
            BS_DEFPUSHBUTTON
        );
        assert_eq!(
            GetWindowLongW(form.submit, GWL_STYLE) & BS_TYPEMASK,
            BS_PUSHBUTTON
        );
    }
}

fn back_tab(window: HWND) {
    unsafe {
        let mut keys = [0; 256];
        assert_ne!(GetKeyboardState(keys.as_mut_ptr()), 0);
        let mut shift = keys;
        shift[VK_SHIFT as usize] = 0x80;
        assert_ne!(SetKeyboardState(shift.as_ptr()), 0);
        key(window, VK_TAB, false);
        assert_ne!(SetKeyboardState(keys.as_ptr()), 0);
    }
}

#[test]
#[ignore = "requires an isolated interactive Windows desktop"]
fn consent_window() -> Result<()> {
    let _desktop = DESKTOP.lock().unwrap();
    unsafe {
        SetProcessDPIAware();
    }
    for (case, expected) in [
        ("enter", (1, 0, 1)),
        ("scaled-enter", (1, 0, 1)),
        ("repeat-enter", (1, 0, 1)),
        ("esc", (1, 0, 1)),
        ("alt-f4", (1, 0, 1)),
        ("close", (1, 0, 1)),
        ("cancel", (1, 0, 1)),
        ("default-command", (1, 0, 1)),
        ("tab-enter", (1, 0, 1)),
        ("repeat-space", (1, 0, 1)),
        ("space", (1, 1, 0)),
        ("click", (1, 1, 0)),
        ("invalid-enter", (1, 0, 1)),
        ("corrected", (1, 1, 0)),
        ("timeout", (0, 0, 0)),
        ("expired-click", (0, 0, 0)),
        ("transport-error", (1, 0, 0)),
        ("cancel-error", (1, 0, 0)),
    ] {
        ATTEMPTS.set(0);
        YES.set(0);
        NO.set(0);
        FAIL.set(case.ends_with("-error"));
        let mut f = Form::new(
            "권한 상승 확인 · 시험",
            consent_text(
                r"C:\Apps\Inventory.exe",
                "Example Tools",
                &[],
                &"12".repeat(32),
            ),
            FormKind::Consent {
                nonce: vec![0; 32],
                digest: "demo".into(),
                justification: matches!(case, "invalid-enter" | "corrected"),
            },
        );
        // Exercise larger geometry without modifying the desktop's DPI setting.
        if case == "scaled-enter" {
            f.scale = 144;
        }
        let w = show_form(&mut f)?;
        pump(w);
        assert_cancel_default(w, &f);
        assert_eq!(f.text(f.dismiss), "취소");
        assert_eq!(f.text(f.submit), "실행 승인");
        assert!(f.text(f.output).contains(&"12".repeat(32)));
        assert!(f.text(f.output).contains(r"C:\Apps\Inventory.exe"));
        unsafe {
            assert_eq!(GetFocus(), f.dismiss, "{case} initial focus");
            match case {
                "enter" => {
                    capture(w, "initial")?;
                    key(w, VK_RETURN, false);
                }
                "scaled-enter" => {
                    capture(w, "scaled")?;
                    back_tab(w);
                    assert_eq!(GetFocus(), f.submit);
                    key(w, VK_RETURN, false);
                }
                "repeat-enter" => key(w, VK_RETURN, true),
                "esc" => key(w, VK_ESCAPE, false),
                "alt-f4" => key(w, VK_F4, false),
                "close" => {
                    SendMessageW(w, WM_CLOSE, 0, 0);
                }
                "cancel" | "cancel-error" => {
                    SendMessageW(f.dismiss, BM_CLICK, 0, 0);
                }
                "default-command" => {
                    SendMessageW(w, WM_COMMAND, SUBMIT as usize, 0);
                    assert_eq!(ATTEMPTS.get(), 0);
                    SendMessageW(w, WM_COMMAND, 1, 0);
                }
                "tab-enter" => {
                    key(w, VK_TAB, false);
                    assert_eq!(GetFocus(), f.output);
                    key(w, VK_TAB, false);
                    assert_eq!(GetFocus(), f.submit);
                    assert_cancel_default(w, &f);
                    key(w, VK_RETURN, false);
                }
                "space" | "repeat-space" => {
                    back_tab(w);
                    assert_eq!(GetFocus(), f.submit);
                    assert_cancel_default(w, &f);
                    key(w, VK_SPACE, case == "repeat-space");
                    if case == "repeat-space" {
                        assert_eq!(ATTEMPTS.get(), 0);
                        key(w, VK_ESCAPE, false);
                    }
                }
                "invalid-enter" | "corrected" => {
                    SendMessageW(f.submit, BM_CLICK, 0, 0);
                    assert_eq!(ATTEMPTS.get(), 0);
                    assert_eq!(GetFocus(), f.reason);
                    assert_cancel_default(w, &f);
                    if case == "corrected" {
                        SetWindowTextW(f.reason, wide("재고 확인").as_ptr());
                        key(w, VK_TAB, false);
                        key(w, VK_SPACE, false);
                    } else {
                        capture(w, "validation")?;
                        key(w, VK_RETURN, false);
                    }
                }
                "click" => {
                    // Queue a second activation before processing the first.
                    PostMessageW(f.submit, BM_CLICK, 0, 0);
                    PostMessageW(f.submit, BM_CLICK, 0, 0);
                    pump(w);
                }
                "transport-error" => {
                    SendMessageW(f.submit, BM_CLICK, 0, 0);
                    assert_eq!(GetFocus(), f.dismiss);
                    assert_eq!(IsWindowEnabled(f.submit), 0);
                    assert_cancel_default(w, &f);
                    capture(w, "uncertain")?;
                    SendMessageW(f.submit, BM_CLICK, 0, 0);
                    key(w, VK_RETURN, false);
                }
                "expired-click" => {
                    f.consent.as_mut().unwrap().deadline = Instant::now();
                    SendMessageW(f.submit, BM_CLICK, 0, 0);
                }
                "timeout" => {
                    let end = Instant::now() + WINDOW + Duration::from_secs(3);
                    while IsWindow(w) != 0 && Instant::now() < end {
                        pump(w);
                        std::thread::sleep(Duration::from_millis(20));
                    }
                }
                _ => unreachable!(),
            }
            pump(w);
            let observed = (ATTEMPTS.get(), YES.get(), NO.get());
            println!(
                "case={case} dpi={} attempts={} approved={} denied={}",
                f.scale, observed.0, observed.1, observed.2
            );
            assert_eq!(observed, expected, "{case}");
            assert_eq!(IsWindow(w), 0, "{case} did not close");
            assert_ne!(UnregisterClassW(w!("NalForm"), GetModuleHandleW(null())), 0);
        }
    }
    // Other forms keep their existing default button and Escape path.
    for kind in [
        FormKind::File(FileEvidence::default()),
        FormKind::Folder(FileEvidence::default()),
        FormKind::Approvals(vec![UserApprovalSummary::default()]),
    ] {
        ATTEMPTS.set(0);
        let mut f = Form::new("시험", String::new(), kind);
        let w = show_form(&mut f)?;
        pump(w);
        unsafe {
            assert_eq!(
                GetWindowLongW(f.submit, GWL_STYLE) & BS_TYPEMASK,
                BS_DEFPUSHBUTTON
            );
            assert_eq!(
                GetWindowLongW(f.dismiss, GWL_STYLE) & BS_TYPEMASK,
                BS_PUSHBUTTON
            );
            key(w, VK_ESCAPE, false);
            assert_eq!(IsWindow(w), 0);
            assert_ne!(UnregisterClassW(w!("NalForm"), GetModuleHandleW(null())), 0);
        }
        assert_eq!(ATTEMPTS.get(), 0);
    }
    Ok(())
}

// Optional private captures contain only the synthetic test window.
fn capture(window: HWND, name: &str) -> Result<()> {
    use windows_sys::Win32::{Foundation::RECT, Graphics::Gdi::*, Storage::Xps::PrintWindow};
    let Some(dir) = std::env::var_os("NAL_TEST_CAPTURE") else {
        return Ok(());
    };
    unsafe {
        let mut r = RECT::default();
        ensure!(GetWindowRect(window, &mut r) != 0);
        let (width, height) = (r.right - r.left, r.bottom - r.top);
        ensure!((1..=6000).contains(&width) && (1..=4000).contains(&height));
        let size = (width * height * 4) as u32;
        let info = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: 40,
                biWidth: width,
                biHeight: height,
                biPlanes: 1,
                biBitCount: 32,
                ..Default::default()
            },
            ..Default::default()
        };
        let dc = CreateCompatibleDC(null_mut());
        ensure!(!dc.is_null());
        let mut bits = null_mut();
        let bmp = CreateDIBSection(dc, &info, DIB_RGB_COLORS, &mut bits, null_mut(), 0);
        if bmp.is_null() {
            DeleteDC(dc);
            bail!("capture bitmap");
        }
        let old = SelectObject(dc, bmp);
        let ok = PrintWindow(window, dc, 0) != 0;
        GdiFlush();
        let mut data = Vec::from(*b"BM");
        for field in [
            54 + size,
            0,
            54,
            40,
            width as u32,
            height as u32,
            0x00200001,
            0,
            size,
            0,
            0,
            0,
            0,
        ] {
            data.extend_from_slice(&field.to_le_bytes());
        }
        if ok {
            data.extend_from_slice(std::slice::from_raw_parts(bits.cast::<u8>(), size as usize));
        }
        SelectObject(dc, old);
        DeleteObject(bmp);
        DeleteDC(dc);
        ensure!(ok);
        std::fs::write(PathBuf::from(dir).join(format!("{name}.bmp")), data)?;
    }
    Ok(())
}

#[test]
fn consent_path_matches_explorer_and_stays_on_one_line() {
    let path = r"\\server\팀 문서\Today's Report.exe";
    let text = consent_text(path, "Example", &[], "abcd");
    assert_eq!(text.lines().next().unwrap(), format!("대상 경로\t{path}"));
    let escaped = consent_text("x\r\n\tfile.exe", "Example", &[], "abcd");
    assert!(escaped
        .lines()
        .next()
        .unwrap()
        .ends_with(r"x\r\n\tfile.exe"));
}

#[test]
fn tray_refresh_only_updates_changed_labels_and_notices() {
    let mut tray = Tray::default();
    let mut s = UserTrayState {
        server_online: true,
        applied_bundle_version: 4,
        ..Default::default()
    };
    let mut notes = Vec::new();
    let mut emit = |name: &str, text: &str| notes.push((name.to_owned(), text.to_owned()));
    for n in 0..100 {
        s.my_approvals.push(UserApprovalSummary {
            request_id: n.to_string(),
            state: "pending".into(),
            target_path: format!("File {n}"),
            ..Default::default()
        });
    }
    assert!(tray.update(Some(s.clone()), &mut emit));
    assert!(tray.approvals.is_empty());
    // The heartbeat timestamp and user-specific fields aren't part of the tooltip.
    for n in 1..=100 {
        s.last_sync_unix = n;
        assert!(!tray.update(Some(s.clone()), &mut emit));
    }
    s.my_approvals[0].state = "approved_grant".into();
    s.my_approvals[1].state = "rejected".into();
    s.my_approvals[1].decision_note = "사유 확인".into();
    s.recent_blocks.push(wire::v2::UserBlockNotice {
        path: "File 2".into(),
        ..Default::default()
    });
    assert!(!tray.update(Some(s.clone()), &mut emit));
    assert_eq!(tray.approvals.len(), 2);
    s.my_approvals.reverse();
    assert!(!tray.update(Some(s.clone()), &mut emit));
    s.applied_bundle_version += 1;
    assert!(tray.update(Some(s.clone()), &mut emit));
    s.server_online = false;
    assert!(tray.update(Some(s.clone()), &mut emit));
    s.enforce_mode = true;
    assert!(tray.update(Some(s.clone()), &mut emit));
    assert!(tray.update(None, &mut emit));
    assert!(tray.approvals.is_empty() && tray.blocks.is_empty());
    assert!(!tray.update(None, &mut emit));
    assert!(tray.update(Some(s), &mut emit));
    assert_eq!(
        notes,
        vec![
            ("승인됨".into(), "File 0".into()),
            ("반려됨".into(), "사유 확인".into()),
            ("실행이 차단되었습니다".into(), "File 2".into()),
        ]
    );
}

// No visible disabled execution path when there are no requests. Offline
// remains distinguishable from an empty response from the server.
#[test]
#[ignore = "requires an isolated interactive Windows desktop"]
fn empty_inbox() -> Result<()> {
    let _desktop = DESKTOP.lock().unwrap();
    unsafe {
        SetProcessDPIAware();
    }
    for (name, online, keycode) in [
        ("empty", true, VK_RETURN),
        ("empty-offline", false, VK_ESCAPE),
    ] {
        let intro = inbox_intro(online, true);
        assert_eq!(intro.contains("서버 연결 끊김"), !online);
        ATTEMPTS.set(0);
        let mut f = Form::new(
            inbox_title(online),
            intro.into(),
            FormKind::Approvals(vec![]),
        );
        let w = show_form(&mut f)?;
        pump(w);
        assert!(f.list.is_null() && f.submit.is_null() && f.copy_id.is_null());
        assert_eq!(f.text(f.status), "요청 0건");
        assert!(f.text(f.output).contains("파일 정보 확인 및 승인 요청"));
        assert!(f.text(f.output).contains("폴더 권한 요청"));
        unsafe {
            assert_eq!(f.text(GetDlgItem(w, INTRO as i32)), intro);
            assert_eq!(GetFocus(), f.dismiss);
            assert_eq!(
                GetWindowLongW(f.dismiss, GWL_STYLE) & BS_TYPEMASK,
                BS_DEFPUSHBUTTON
            );
            capture(w, name)?;
            key(w, keycode, false);
            assert_eq!(IsWindow(w), 0);
            assert_ne!(UnregisterClassW(w!("NalForm"), GetModuleHandleW(null())), 0);
        }
        assert_eq!(ATTEMPTS.get(), 0);
    }
    Ok(())
}

// The forms use fixture data and are closed with Esc.
// No broker operation or clipboard write is needed to check selection and layout.
#[test]
#[ignore = "requires an isolated interactive Windows desktop"]
fn request_windows() -> Result<()> {
    let _desktop = DESKTOP.lock().unwrap();
    unsafe {
        SetProcessDPIAware();
    }
    let file = FileEvidence {
        final_path: r"C:\Apps\Inventory.exe".into(),
        company_name: "Example Tools".into(),
        product_name: "Inventory".into(),
        file_version: "1.0".into(),
        is_pe: true,
        file_sha256: vec![0x12; 32],
        authenticode_sha256: vec![0x56; 32],
        signature_trusted: true,
        signature_source: "Embedded".into(),
        signer_cn: "Example Tools".into(),
        ..Default::default()
    };
    let unverified = FileEvidence {
        final_path: format!("C:\\{}Inventory.exe", "문서 및 보고서\\".repeat(15)),
        file_sha256: vec![0xab; 32],
        ..Default::default()
    };
    let grant = UserApprovalSummary {
        request_id: "DEMO-042".into(),
        target_path: file.final_path.clone(),
        state: "approved_grant".into(),
        decision_note: "재고 조회에 한해 승인했습니다.".into(),
        remaining_uses: 1,
        grant_id: Some("demo".into()),
        template_id: Some("elev.app.nochild".into()),
        ..Default::default()
    };
    let pending = UserApprovalSummary {
        request_id: "DEMO-041".into(),
        kind: ApprovalKind::ApprovalAllowExec as i32,
        target_path: r"C:\Apps\Report.exe".into(),
        state: "pending".into(),
        ..Default::default()
    };
    let items = vec![grant, pending];
    let folder = FileEvidence {
        is_directory: true,
        final_path: r"C:\Reports".into(),
        matched_managed_root_id: Some("Reports".into()),
        file_id_128: vec![0x34; 16],
        ..Default::default()
    };
    for (name, mut f) in [
        (
            "file",
            Form::new("파일 정보", evidence_text(&file), FormKind::File(file)),
        ),
        (
            "folder",
            Form::new(
                "폴더 권한 결재 요청",
                folder_text(&folder),
                FormKind::Folder(folder),
            ),
        ),
        (
            "approvals",
            Form::new(
                "내 결재 요청 현황",
                inbox_intro(true, false).into(),
                FormKind::Approvals(items.clone()),
            ),
        ),
        (
            "scaled-approvals",
            Form::new(
                "내 결재 요청 현황",
                inbox_intro(true, false).into(),
                FormKind::Approvals(items),
            ),
        ),
        (
            "unverified",
            Form::new(
                "파일 정보",
                evidence_text(&unverified),
                FormKind::File(unverified),
            ),
        ),
    ] {
        if name == "scaled-approvals" {
            f.scale = 144;
        }
        let window = show_form(&mut f)?;
        pump(window);
        unsafe {
            if let FormKind::File(e) = &f.kind {
                let text = f.text(f.output);
                assert!(text.contains(&e.final_path));
                assert!(text.contains(&hex::encode(&e.file_sha256)));
                assert_eq!(
                    f.text(f.status),
                    if e.signature_trusted {
                        "서명 유효"
                    } else {
                        "서명 확인 불가"
                    }
                );
                assert_eq!(f.text(f.ttl), "0");
            }
            if !f.list.is_null() {
                assert_eq!(IsWindowEnabled(f.submit), 0);
                assert_eq!(IsWindowEnabled(f.copy_id), 0);
                for (i, runnable) in [(1, false), (0, true)] {
                    SendMessageW(f.list, LB_SETCURSEL, i, 0);
                    f.select_approval();
                    assert_eq!(IsWindowEnabled(f.submit) != 0, runnable);
                    assert_ne!(IsWindowEnabled(f.copy_id), 0);
                    assert_eq!(
                        f.text(f.remaining),
                        if runnable {
                            "남은 실행 횟수 1회    ·    만료 시각 미확인"
                        } else {
                            "실행 허용 요청"
                        }
                    );
                    assert!(f.text(f.output).contains(if runnable {
                        "DEMO-042"
                    } else {
                        "DEMO-041"
                    }));
                    assert_eq!(
                        f.text(f.stage),
                        if runnable {
                            "승인됨"
                        } else {
                            "결재 대기"
                        }
                    );
                }
            }
            if !f.reason.is_null() {
                SetWindowTextW(f.reason, wide("월간 재고 보고서 작성").as_ptr());
            }
            if !f.choice.is_null() {
                assert_eq!(SendMessageW(f.choice, BM_GETCHECK, 0, 0), 1);
            }
            pump(window);
            capture(window, name)?;
            let rect = |hwnd| {
                let mut r = RECT::default();
                assert_ne!(GetWindowRect(hwnd, &mut r), 0);
                r
            };
            let before = rect(f.dismiss);
            let r = rect(window);
            let output = rect(f.output);
            let divider = rect(f.divider);
            assert!(output.bottom < divider.top && divider.bottom < before.top);
            let status = (!f.status.is_null()).then(|| rect(f.status));
            let preset = (!f.preset.is_null()).then(|| rect(f.preset));
            assert_ne!(
                SetWindowPos(
                    window,
                    null_mut(),
                    0,
                    0,
                    r.right - r.left + 72,
                    r.bottom - r.top,
                    SWP_NOZORDER | SWP_NOMOVE | SWP_NOACTIVATE
                ),
                0
            );
            assert_eq!(rect(f.dismiss).right, before.right + 72);
            assert_eq!(rect(f.output).right, output.right + 72);
            assert_eq!(rect(f.divider).right, divider.right + 72);
            if let Some(r) = status {
                assert_eq!(rect(f.status).right, r.right + 72);
            }
            if let Some(r) = preset {
                assert_eq!(rect(f.preset).right, r.right + 72);
            }
            assert!(rect(f.submit).right < rect(f.dismiss).left);
            assert!(rect(f.output).bottom < rect(f.submit).top);
            key(window, VK_ESCAPE, false);
            assert_eq!(IsWindow(window), 0);
            assert_ne!(UnregisterClassW(w!("NalForm"), GetModuleHandleW(null())), 0);
        }
    }
    Ok(())
}

// The real native list owns navigation. No broker call, clipboard write or
// elevation occurs. Use identical names to catch an index/path mix-up.
#[test]
#[ignore = "requires an isolated interactive Windows desktop"]
fn inbox_navigation() -> Result<()> {
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{VK_DOWN, VK_END, VK_HOME};
    let _desktop = DESKTOP.lock().unwrap();
    unsafe {
        SetProcessDPIAware();
    }
    let example = |id: &str, state: &str, path: &str| UserApprovalSummary {
        request_id: id.into(),
        decision_note: "\r\n실행 정보 없음".into(),
        kind: if path.ends_with('\\') {
            ApprovalKind::ApprovalAclGrant as i32
        } else {
            ApprovalKind::ApprovalAllowExec as i32
        },
        target_path: path.into(),
        state: state.into(),
        ..Default::default()
    };
    let mut approved = example("DEMO-042", "approved_grant", r"C:\Apps\Inventory.exe");
    approved.remaining_uses = 1;
    approved.grant_id = Some("example".into());
    let mut rejected = example("DEMO-040", "rejected", r"C:\Reports\Archive\");
    rejected.decision_note = "필요한 폴더와 작업 목적을 적어 주세요.".into();
    let long = format!(r"C:\{}매출 & 정산.xlsx", "월별 자료\\".repeat(25));
    let items = vec![
        approved,
        example("DEMO-041", "pending", r"C:\Tools\Inventory.exe"),
        rejected,
        example("DEMO-039", "consumed", &long),
    ];
    for (online, rows) in [
        (true, items),
        (
            false,
            vec![example(
                "DEMO-043",
                "queued_offline",
                r"C:\Reports\Export.exe",
            )],
        ),
    ] {
        let mut f = Form::new(
            inbox_title(online),
            inbox_intro(online, false).into(),
            FormKind::Approvals(rows.clone()),
        );
        let w = show_form(&mut f)?;
        pump(w);
        unsafe {
            assert_eq!(GetFocus(), f.list);
            assert_eq!(SendMessageW(f.list, LB_GETCOUNT, 0, 0), rows.len() as isize);
            assert!(f.approval().is_none());
            assert_eq!(IsWindowEnabled(f.submit), 0);
            for (i, a) in rows.iter().enumerate() {
                let n = SendMessageW(f.list, LB_GETTEXTLEN, i, 0);
                assert!(n > 0);
                let mut label = vec![0u16; n as usize + 1];
                let len = SendMessageW(f.list, LB_GETTEXT, i, label.as_mut_ptr() as LPARAM);
                assert_eq!(len, n);
                let text = String::from_utf16_lossy(&label[..n as usize]);
                assert!(text.contains(&a.request_id) && text.contains(&a.target_path));
                assert!(text.contains(state_name(&a.state)));
            }
            let select = |keycode, index: usize| {
                key(w, keycode, false);
                let expected = &rows[index];
                assert_eq!(f.approval().unwrap().request_id, expected.request_id);
                assert!(f.text(f.output).contains(&expected.target_path));
                assert_eq!(f.text(f.stage), state_name(&expected.state));
                assert_eq!(IsWindowEnabled(f.submit) != 0, online && index == 0);
                assert_ne!(IsWindowEnabled(f.copy_id), 0);
            };
            select(VK_HOME, 0);
            if online {
                select(VK_DOWN, 1);
                capture(w, "pending")?;
                select(VK_DOWN, 2);
                assert!(f.text(f.output).contains("작업 목적"));
                capture(w, "rejected")?;
                select(VK_END, 3);
                assert!(SendMessageW(f.list, LB_GETTOPINDEX, 0, 0) > 0);
                capture(w, "long-path")?;
                select(VK_HOME, 0);
                f.contrast.set(true);
                InvalidateRect(f.list, null(), 1);
                pump(w);
                capture(w, "contrast-branch")?;
                key(w, VK_TAB, false);
                assert_eq!(GetFocus(), f.output);
            } else {
                assert_eq!(f.inbox_rows, 1);
                assert!(f.text(f.hint).contains("자동 전송"));
                assert!(!f.text(f.output).contains("승인 인자"));
                assert!(!f.text(f.output).contains("실행 정보 없음"));
                assert!(f.text(f.remaining).contains("실행 허용"));
                capture(w, "queued")?;
            }
            key(w, VK_ESCAPE, false);
            assert_eq!(IsWindow(w), 0);
            assert_ne!(UnregisterClassW(w!("NalForm"), GetModuleHandleW(null())), 0);
        }
    }
    Ok(())
}
