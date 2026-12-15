//! Interactive desktop only. This test binary replaces the consent transport
//! at compile time and targets only the controls it creates on its own thread.
use super::*;
use crate::consent::WINDOW;
use std::cell::Cell;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    GetKeyboardState, IsWindowEnabled, SetKeyboardState, VK_F4,
};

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
            "경로\r\nDemo.exe\r\n\r\n서명자\r\n예제 제조사\r\n\r\n인자\r\n인자 없음".into(),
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
        FormKind::Approvals(vec![]),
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
