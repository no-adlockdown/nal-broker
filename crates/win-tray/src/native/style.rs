//! A dialog owns three fonts. The resident notification icon never creates them.
//! The stock DC brush and system brushes are borrowed, never retained or deleted.
use super::*;
use windows_sys::Win32::{
    Graphics::Gdi::*,
    UI::{
        Accessibility::{HCF_HIGHCONTRASTON, HIGHCONTRASTW},
        Controls::{
            CDDS_PREPAINT, CDIS_DISABLED, CDIS_FOCUS, CDIS_HOT, CDIS_SELECTED, CDRF_SKIPDEFAULT,
            NMCUSTOMDRAW, NMHDR, NM_CUSTOMDRAW,
        },
    },
};

pub(super) const BRAND: u16 = 110;
pub(super) const HEADING: u16 = 111;
pub(super) const INTRO: u16 = 112;
pub(super) const STAGE: u16 = 113;
pub(super) const SECONDARY: u16 = 114;
pub(super) const GUIDE: u16 = 115;
pub(super) const EVIDENCE: u16 = 116;
pub(super) const SIGNED: u16 = 117;
pub(super) const CAUTION: u16 = 118;
pub(super) const DIVIDER: u16 = 119;

#[derive(Default)]
pub(super) struct Fonts {
    body: HFONT,
    title: HFONT,
    strong: HFONT,
}

impl Fonts {
    pub(super) fn new(scale: i32) -> Self {
        let mut ncm = NONCLIENTMETRICSW {
            cbSize: size_of::<NONCLIENTMETRICSW>() as u32,
            ..Default::default()
        };
        unsafe {
            if SystemParametersInfoW(
                SPI_GETNONCLIENTMETRICS,
                ncm.cbSize,
                (&mut ncm as *mut NONCLIENTMETRICSW).cast(),
                0,
            ) == 0
            {
                return Self::default();
            }
            let font = |height: i32, weight: u32| {
                let mut spec = ncm.lfMessageFont;
                // Round half pixels down to leave room for long values at 150%.
                spec.lfHeight = -((height * scale + 47) / 96);
                spec.lfWeight = weight as i32;
                CreateFontIndirectW(&spec)
            };
            Self {
                body: font(15, FW_NORMAL),
                title: font(24, FW_BOLD),
                strong: font(15, FW_SEMIBOLD),
            }
        }
    }
    pub(super) fn for_control(&self, id: u16) -> WPARAM {
        let face = match id {
            HEADING => self.title,
            BRAND | STAGE | SIGNED | CAUTION | SUBMIT | CANCEL | COPY | COPY_ID => self.strong,
            _ => self.body,
        };
        if face.is_null() {
            unsafe { GetStockObject(DEFAULT_GUI_FONT) as WPARAM }
        } else {
            face as WPARAM
        }
    }
}

impl Drop for Fonts {
    fn drop(&mut self) {
        for font in [self.body, self.title, self.strong] {
            if !font.is_null() {
                unsafe {
                    DeleteObject(font);
                }
            }
        }
    }
}

pub(super) fn high_contrast() -> bool {
    let mut data = HIGHCONTRASTW {
        cbSize: size_of::<HIGHCONTRASTW>() as u32,
        ..Default::default()
    };
    unsafe {
        SystemParametersInfoW(
            SPI_GETHIGHCONTRAST,
            data.cbSize,
            (&mut data as *mut HIGHCONTRASTW).cast(),
            0,
        ) == 0
            || data.dwFlags & HCF_HIGHCONTRASTON != 0
    }
}

pub(super) const fn rgb(r: u32, g: u32, b: u32) -> u32 {
    r | g << 8 | b << 16
}

pub(super) const INK: u32 = rgb(0, 0, 0);
pub(super) const BODY: u32 = rgb(68, 68, 68);
pub(super) const ACCENT: u32 = rgb(255, 227, 0);
pub(super) const SOFT: u32 = rgb(247, 247, 247);
pub(super) const LINE: u32 = rgb(230, 230, 230);
pub(super) const WHITE: u32 = rgb(255, 255, 255);

pub(super) const SUCCESS: (u32, u32) = (rgb(8, 105, 73), rgb(235, 247, 241));
pub(super) const WARNING: (u32, u32) = (rgb(146, 52, 22), rgb(255, 241, 231));

pub(super) fn colors(dc: HDC, child: HWND, contrast: bool) -> LRESULT {
    unsafe {
        let id = GetDlgCtrlID(child) as u16;
        let system = (GetSysColor(COLOR_WINDOWTEXT), GetSysColor(COLOR_WINDOW));
        let (fg, bg) = if contrast {
            system
        } else {
            match id {
                BRAND => (INK, ACCENT),
                HEADING => (INK, system.1),
                INTRO | SECONDARY | GUIDE => (BODY, system.1),
                STAGE | EVIDENCE => (INK, SOFT),
                SIGNED => SUCCESS,
                CAUTION => WARNING,
                DIVIDER => (system.0, LINE),
                _ => system,
            }
        };
        SetTextColor(dc, fg);
        SetBkColor(dc, bg);
        SetDCBrushColor(dc, bg);
        GetStockObject(DC_BRUSH) as LRESULT
    }
}

// For fixed-size labels, Windows takes ownership of a successful region.
pub(super) fn round_label(child: HWND, width: i32, height: i32, scale: i32) {
    let diameter = 12 * scale / 96;
    unsafe {
        let shape = CreateRoundRectRgn(0, 0, width + 1, height + 1, diameter, diameter);
        if !shape.is_null() && SetWindowRgn(child, shape, 0) == 0 {
            DeleteObject(shape);
        }
    }
}

/// Keep the native BUTTON class, roles, focus, keyboard and default action.
/// Only paint a known child at its prepaint stage. High contrast uses Windows.
///
/// # Safety
/// Called only during WM_NOTIFY on the owning dialog thread, with the
/// notification structure supplied by the control for this dispatch.
pub(super) unsafe fn button_paint(
    form: &Form,
    window: HWND,
    id: WPARAM,
    notification: LPARAM,
) -> LRESULT {
    if form.contrast.get()
        || notification == 0
        || id > u16::MAX as usize
        || !matches!(id as u16, SUBMIT | CANCEL | COPY | COPY_ID)
    {
        return 0;
    }
    // WM_NOTIFY supplies an NMHDR. Only NM_CUSTOMDRAW carries the larger structure.
    let hdr = unsafe { &*(notification as *const NMHDR) };
    if hdr.code != NM_CUSTOMDRAW
        || hdr.idFrom != id
        || hdr.hwndFrom.is_null()
        || unsafe { GetDlgItem(window, id as i32) } != hdr.hwndFrom
    {
        return 0;
    }
    let note = unsafe { &*(notification as *const NMCUSTOMDRAW) };
    if note.dwDrawStage != CDDS_PREPAINT || note.hdc.is_null() {
        return 0;
    }
    let mut label = [0u16; 64];
    let len = unsafe { GetWindowTextW(hdr.hwndFrom, label.as_mut_ptr(), label.len() as i32) };
    if len <= 0 || len as usize >= label.len() - 1 {
        return 0;
    }
    let primary = if form.consent.is_some() || form.empty_inbox() {
        CANCEL
    } else {
        SUBMIT
    };
    let state = note.uItemState;
    let hot = state & (CDIS_HOT | CDIS_SELECTED) != 0;
    let (text, fill, edge) = if state & CDIS_DISABLED != 0 {
        (rgb(105, 105, 105), SOFT, LINE)
    } else if id as u16 == primary {
        let ink = if hot { BODY } else { INK };
        (WHITE, ink, ink)
    } else if hot {
        (INK, SOFT, BODY)
    } else {
        (INK, WHITE, rgb(192, 192, 192))
    };
    let dc = note.hdc;
    let mut rect = note.rc;
    let radius = 12 * form.scale / 96;
    unsafe {
        let saved = SaveDC(dc);
        if saved == 0 {
            return 0;
        }
        let mut painted = false;
        if !SelectObject(dc, GetStockObject(DC_BRUSH)).is_null()
            && !SelectObject(dc, GetStockObject(DC_PEN)).is_null()
            && !SelectObject(dc, form.fonts.for_control(id as u16) as _).is_null()
        {
            FillRect(dc, &rect, GetSysColorBrush(COLOR_WINDOW));
            SetDCBrushColor(dc, fill);
            SetDCPenColor(dc, edge);
            SetBkMode(dc, TRANSPARENT as i32);
            SetTextColor(dc, text);
            painted = RoundRect(
                dc,
                rect.left,
                rect.top,
                rect.right,
                rect.bottom,
                radius,
                radius,
            ) != 0
                && DrawTextW(
                    dc,
                    label.as_ptr(),
                    len,
                    &mut rect,
                    DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX,
                ) != 0;
            if state & CDIS_FOCUS != 0 || GetFocus() == hdr.hwndFrom {
                let inset = -4 * form.scale / 96;
                InflateRect(&mut rect, inset, inset);
                DrawFocusRect(dc, &rect);
            }
        }
        RestoreDC(dc, saved);
        if painted {
            CDRF_SKIPDEFAULT as LRESULT
        } else {
            0
        }
    }
}
