//! A dialog owns three fonts. The resident notification icon never creates them.
//! The stock DC brush and system brushes are borrowed, never retained or deleted.
use super::*;
use windows_sys::Win32::{
    Graphics::Gdi::*,
    UI::Accessibility::{HCF_HIGHCONTRASTON, HIGHCONTRASTW},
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
                spec.lfHeight = -(height * scale + 48) / 96;
                spec.lfWeight = weight as i32;
                CreateFontIndirectW(&spec)
            };
            Self {
                body: font(14, FW_NORMAL),
                title: font(20, FW_SEMIBOLD),
                strong: font(14, FW_SEMIBOLD),
            }
        }
    }
    pub(super) fn for_control(&self, id: u16) -> WPARAM {
        let face = match id {
            HEADING => self.title,
            BRAND | STAGE | SIGNED | CAUTION | SUBMIT | CANCEL => self.strong,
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

const fn rgb(r: u32, g: u32, b: u32) -> u32 {
    r | g << 8 | b << 16
}

pub(super) fn colors(dc: HDC, child: HWND, contrast: bool) -> LRESULT {
    unsafe {
        let id = GetDlgCtrlID(child) as u16;
        let system = (GetSysColor(COLOR_WINDOWTEXT), GetSysColor(COLOR_WINDOW));
        let (fg, bg) = if contrast {
            system
        } else {
            match id {
                BRAND => (rgb(255, 255, 255), rgb(37, 44, 39)),
                HEADING => (rgb(32, 36, 31), system.1),
                INTRO | SECONDARY => (rgb(84, 91, 82), system.1),
                STAGE => (rgb(39, 47, 39), rgb(235, 238, 232)),
                SIGNED => (rgb(30, 89, 55), rgb(235, 244, 237)),
                CAUTION => (rgb(130, 70, 10), rgb(255, 244, 222)),
                DIVIDER => (system.0, rgb(215, 220, 213)),
                EVIDENCE => (rgb(32, 36, 31), rgb(245, 246, 243)),
                GUIDE => (rgb(65, 68, 64), system.1),
                _ => system,
            }
        };
        SetTextColor(dc, fg);
        SetBkColor(dc, bg);
        SetDCBrushColor(dc, bg);
        GetStockObject(DC_BRUSH) as LRESULT
    }
}
