//! The LISTBOX keeps selection, scrolling, keyboard navigation and accessible
//! strings. Only visible rows are painted, with the dialog's existing fonts.
use super::*;
use style::{rgb, ACCENT, BODY, INK, LINE, SOFT, SUCCESS, WARNING, WHITE};
use windows_sys::Win32::{
    Graphics::Gdi::*,
    UI::Controls::{DRAWITEMSTRUCT, MEASUREITEMSTRUCT, ODS_FOCUS, ODS_SELECTED, ODT_LISTBOX},
};

pub(super) const ROW_HEIGHT: i32 = 58;

fn filename(path: &str) -> &str {
    path.trim_end_matches(['/', '\\'])
        .rsplit(['/', '\\'])
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or(path)
}

// The broker appends an empty launch history even before a decision.
// Omit only that placeholder. A real decision or a launch result must remain visible.
pub(super) fn waiting(item: &UserApprovalSummary) -> bool {
    matches!(item.state.as_str(), "queued_offline" | "pending")
        && matches!(item.decision_note.trim(), "" | "실행 정보 없음")
        && item.template_id.is_none()
        && item.approved_args.is_empty()
}

pub(super) fn populate(list: HWND, scale: i32, items: &[UserApprovalSummary]) -> bool {
    unsafe {
        if SendMessageW(
            list,
            LB_SETITEMHEIGHT,
            0,
            (ROW_HEIGHT * scale / 96) as LPARAM,
        ) == LB_ERR as isize
        {
            return false;
        }
        for (index, item) in items.iter().enumerate() {
            let label = wide(&format!(
                "{}, {}, {}, 지원번호 {}",
                filename(&item.target_path),
                state_name(&item.state),
                item.target_path,
                item.request_id
            ));
            if SendMessageW(list, LB_ADDSTRING, 0, label.as_ptr() as LPARAM) != index as isize {
                return false;
            }
        }
    }
    true
}

// Windows requests the fixed height during CreateWindowExW, before the HWND is returned.
// Safety: the caller handles a non-null WM_MEASUREITEM for the request list.
pub(super) unsafe fn measure(param: LPARAM, scale: i32) -> LRESULT {
    let info = unsafe { &mut *(param as *mut MEASUREITEMSTRUCT) };
    if info.CtlType != ODT_LISTBOX || info.CtlID != LIST as u32 {
        return 0;
    }
    info.itemHeight = (ROW_HEIGHT * scale / 96) as u32;
    1
}

// Safety: the caller handles a non-null WM_DRAWITEM on the dialog thread.
// The notification and its DC are borrowed for this dispatch only.
pub(super) unsafe fn draw(form: &Form, window: HWND, param: LPARAM) -> LRESULT {
    let row = unsafe { &*(param as *const DRAWITEMSTRUCT) };
    if row.CtlType != ODT_LISTBOX
        || row.CtlID != LIST as u32
        || row.hwndItem.is_null()
        || row.hwndItem != unsafe { GetDlgItem(window, LIST as i32) }
        || row.hDC.is_null()
    {
        return 0;
    }
    let FormKind::Approvals(items) = &form.kind else {
        return 0;
    };
    let Some(item) = items.get(row.itemID as usize) else {
        return 0;
    };
    let unit = |n: i32| n * form.scale / 96;
    let contrast = form.contrast.get();
    let selected = row.itemState & ODS_SELECTED != 0;
    let focused = row.itemState & ODS_FOCUS != 0;
    let dc = row.hDC;
    let r = row.rcItem;
    unsafe {
        let saved = SaveDC(dc);
        if saved == 0 {
            return 0;
        }
        let (fg, bg) = match (contrast, selected) {
            (true, true) => (
                GetSysColor(COLOR_HIGHLIGHTTEXT),
                GetSysColor(COLOR_HIGHLIGHT),
            ),
            (true, false) => (GetSysColor(COLOR_WINDOWTEXT), GetSysColor(COLOR_WINDOW)),
            (false, true) => (INK, rgb(255, 250, 214)),
            (false, false) => (INK, WHITE),
        };
        let (label, badge) = if contrast {
            (fg, bg)
        } else {
            match item.state.as_str() {
                "approved_grant" | "applied" => SUCCESS,
                "rejected" | "expired" => WARNING,
                _ => (BODY, if selected { WHITE } else { SOFT }),
            }
        };
        let fill = |rect: RECT, color| {
            SetDCBrushColor(dc, color);
            FillRect(dc, &rect, GetStockObject(DC_BRUSH));
        };
        let rounded = |bounds: RECT, color, edge| {
            SelectObject(dc, GetStockObject(DC_BRUSH));
            SelectObject(dc, GetStockObject(DC_PEN));
            SetDCBrushColor(dc, color);
            SetDCPenColor(dc, edge);
            RoundRect(
                dc,
                bounds.left,
                bounds.top,
                bounds.right,
                bounds.bottom,
                unit(14),
                unit(14),
            );
        };
        fill(r, if contrast { bg } else { WHITE });
        if !contrast {
            if selected || focused {
                let mut bounds = r;
                InflateRect(&mut bounds, 0, -unit(1));
                rounded(bounds, bg, if focused { BODY } else { bg });
            } else {
                fill(
                    RECT {
                        top: r.bottom - unit(1),
                        ..r
                    },
                    LINE,
                );
            }
        }
        if selected {
            fill(
                RECT {
                    left: r.left + unit(6),
                    right: r.left + unit(10),
                    top: r.top + unit(10),
                    bottom: r.bottom - unit(10),
                },
                if contrast { fg } else { ACCENT },
            );
        }
        SetBkMode(dc, TRANSPARENT as i32);
        let mut status = RECT {
            left: r.right - unit(124),
            right: r.right - unit(14),
            top: r.top + unit(14),
            bottom: r.bottom - unit(14),
        };
        if !contrast {
            rounded(status, badge, badge);
        }
        let flags = DT_SINGLELINE | DT_NOPREFIX | DT_VCENTER;
        SelectObject(dc, form.fonts.for_control(STAGE) as _);
        SetTextColor(dc, label);
        DrawTextW(
            dc,
            wide(state_name(&item.state)).as_ptr(),
            -1,
            &mut status,
            flags | DT_CENTER | DT_END_ELLIPSIS,
        );
        let mut name = RECT {
            left: r.left + unit(20),
            right: r.right - unit(138),
            top: r.top + unit(6),
            bottom: r.top + unit(29),
        };
        SetTextColor(dc, fg);
        DrawTextW(
            dc,
            wide(filename(&item.target_path)).as_ptr(),
            -1,
            &mut name,
            flags | DT_END_ELLIPSIS,
        );
        let mut path = RECT {
            top: r.top + unit(29),
            bottom: r.bottom - unit(6),
            ..name
        };
        SelectObject(dc, form.fonts.for_control(LIST) as _);
        SetTextColor(dc, if contrast { fg } else { BODY });
        DrawTextW(
            dc,
            wide(&item.target_path).as_ptr(),
            -1,
            &mut path,
            flags | DT_PATH_ELLIPSIS | DT_END_ELLIPSIS,
        );
        if focused && contrast {
            let mut focus = r;
            InflateRect(&mut focus, -unit(2), -unit(2));
            DrawFocusRect(dc, &focus);
        }
        RestoreDC(dc, saved);
    }
    1
}
