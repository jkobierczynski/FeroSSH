//! A picture the host printed, shown enlarged in a window of its own (a
//! double click on it), and the menu a right click on it brings up: show
//! it enlarged, save it as a PNG where the user picks, or open it in the
//! Windows picture viewer.
//!
//! The enlarged view is a plain borderless window over FeroSSH that holds
//! the mouse while it shows: any left click closes it, wherever it lands,
//! and the click does nothing else. Esc closes it too, as does switching
//! to another program. A right click on it brings up the same menu.
//!
//! What is saved is a PNG FeroSSH writes from the pixels it decoded, never
//! the host's own bytes ([`crate::picture_file`]).

// Win32 FFI: a window class, GDI drawing, a menu and the save dialog.
#![allow(unsafe_code)]

use std::cell::RefCell;

use ferossh_render::Picture;
use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows::Win32::Graphics::Gdi::{
    BI_RGB, BITMAPINFO, BITMAPINFOHEADER, BeginPaint, COLORONCOLOR, DIB_RGB_COLORS, EndPaint,
    GetMonitorInfoW, HALFTONE, MONITOR_DEFAULTTONEAREST, MONITORINFO, MonitorFromWindow,
    PAINTSTRUCT, SRCCOPY, SetBrushOrgEx, SetStretchBltMode, StretchDIBits,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Controls::Dialogs::{
    GetSaveFileNameW, OFN_EXPLORER, OFN_NOCHANGEDIR, OFN_OVERWRITEPROMPT, OFN_PATHMUSTEXIST,
    OPENFILENAMEW,
};
use windows::Win32::UI::Input::KeyboardAndMouse::{ReleaseCapture, SetCapture, VK_ESCAPE};
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CS_HREDRAW, CS_VREDRAW, CreatePopupMenu, CreateWindowExW, DefWindowProcW,
    DestroyMenu, DestroyWindow, GetClientRect, GetCursorPos, IDC_ARROW, IsWindow, LoadCursorW,
    MB_ICONWARNING, MB_OK, MF_SEPARATOR, MF_STRING, MessageBoxW, RegisterClassW, SW_SHOW,
    SW_SHOWNORMAL, SetForegroundWindow, ShowWindow, TPM_NONOTIFY, TPM_RETURNCMD, TrackPopupMenu,
    WA_INACTIVE, WM_ACTIVATE, WM_DESTROY, WM_ERASEBKGND, WM_KEYDOWN, WM_LBUTTONDOWN, WM_PAINT,
    WM_RBUTTONUP, WNDCLASSW, WS_BORDER, WS_EX_TOOLWINDOW, WS_POPUP,
};
use windows::core::{HSTRING, PCWSTR, PWSTR, w};

const CLASS: PCWSTR = w!("FeroSSHPicture");

/// What the menu on a picture can do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Choice {
    Enlarge,
    SaveAs,
    Viewer,
}

const ID_ENLARGE: u32 = 1;
const ID_SAVE: u32 = 2;
const ID_VIEWER: u32 = 3;
const ID_CLOSE: u32 = 4;

struct Popup {
    hwnd: HWND,
    owner: HWND,
    picture: Picture,
    /// A menu or the save dialog is up: losing the focus to it does not
    /// close the window.
    busy: bool,
}

thread_local! {
    static POPUP: RefCell<Option<Popup>> = const { RefCell::new(None) };
}

/// The menu for a right click on a picture in a pane, at the mouse;
/// `None` when the user picked nothing.
pub fn menu(owner: HWND) -> Option<Choice> {
    match track_menu(owner, true)? {
        ID_ENLARGE => Some(Choice::Enlarge),
        ID_SAVE => Some(Choice::SaveAs),
        ID_VIEWER => Some(Choice::Viewer),
        _ => None,
    }
}

/// Shows a menu at the mouse and returns the item picked.
fn track_menu(owner: HWND, in_pane: bool) -> Option<u32> {
    // SAFETY: a menu we make, show modally for `owner` and destroy; the
    // strings are constants.
    unsafe {
        let menu = CreatePopupMenu().ok()?;
        if in_pane {
            let _ = AppendMenuW(menu, MF_STRING, ID_ENLARGE as usize, w!("Show &enlarged"));
        }
        let _ = AppendMenuW(menu, MF_STRING, ID_SAVE as usize, w!("&Save image as..."));
        let _ = AppendMenuW(
            menu,
            MF_STRING,
            ID_VIEWER as usize,
            w!("&Open in the picture viewer"),
        );
        if !in_pane {
            let _ = AppendMenuW(menu, MF_SEPARATOR, 0, PCWSTR::null());
            let _ = AppendMenuW(menu, MF_STRING, ID_CLOSE as usize, w!("&Close"));
        }
        let mut pt = POINT::default();
        let _ = GetCursorPos(&mut pt);
        let chosen = TrackPopupMenu(
            menu,
            TPM_RETURNCMD | TPM_NONOTIFY,
            pt.x,
            pt.y,
            None,
            owner,
            None,
        );
        let _ = DestroyMenu(menu);
        u32::try_from(chosen.0).ok().filter(|&c| c != 0)
    }
}

/// Shows `picture` enlarged, as large as fits on the screen FeroSSH is on
/// (see [`crate::picture_zoom::popup_scale`]), in the middle of it.
pub fn show(owner: HWND, picture: Picture) {
    close();
    let (w, h) = (picture.width, picture.height);
    if w == 0 || h == 0 {
        return;
    }
    let mut info = MONITORINFO {
        cbSize: std::mem::size_of::<MONITORINFO>() as u32,
        ..Default::default()
    };
    // SAFETY: our window and a struct sized as documented.
    unsafe {
        let monitor = MonitorFromWindow(owner, MONITOR_DEFAULTTONEAREST);
        let _ = GetMonitorInfoW(monitor, &mut info);
    }
    let work = info.rcWork;
    let (room_w, room_h) = (work.right - work.left, work.bottom - work.top);
    // A margin of a twentieth all round.
    let scale = crate::picture_zoom::popup_scale(w, h, room_w * 9 / 10, room_h * 9 / 10);
    let width = ((w as f32 * scale).round() as i32).max(1) + 2;
    let height = ((h as f32 * scale).round() as i32).max(1) + 2;
    let x = work.left + (room_w - width) / 2;
    let y = work.top + (room_h - height) / 2;
    // SAFETY: a class with our window procedure (registering it again
    // fails harmlessly); a popup owned by our window, destroyed by
    // `close` or with its owner.
    let hwnd = unsafe {
        let instance = GetModuleHandleW(None).unwrap_or_default();
        let class = WNDCLASSW {
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(wndproc),
            hInstance: instance.into(),
            hCursor: LoadCursorW(None, IDC_ARROW).unwrap_or_default(),
            lpszClassName: CLASS,
            ..Default::default()
        };
        RegisterClassW(&class);
        CreateWindowExW(
            WS_EX_TOOLWINDOW,
            CLASS,
            &HSTRING::from(format!("Picture {w} x {h}")),
            WS_POPUP | WS_BORDER,
            x,
            y,
            width,
            height,
            Some(owner),
            None,
            Some(instance.into()),
            None,
        )
    };
    let Ok(hwnd) = hwnd else {
        return;
    };
    POPUP.with_borrow_mut(|p| {
        *p = Some(Popup {
            hwnd,
            owner,
            picture,
            busy: false,
        });
    });
    // SAFETY: the window just made. With the mouse held, a left click
    // anywhere over FeroSSH comes here and only closes the picture.
    unsafe {
        let _ = ShowWindow(hwnd, SW_SHOW);
        let _ = SetForegroundWindow(hwnd);
        SetCapture(hwnd);
    }
}

/// Closes the enlarged picture, if one shows.
pub fn close() {
    let Some(popup) = POPUP.with_borrow_mut(Option::take) else {
        return;
    };
    // SAFETY: our popup window, if it still exists; no borrow is held
    // while it gets its last messages.
    unsafe {
        let _ = ReleaseCapture();
        if IsWindow(Some(popup.hwnd)).as_bool() {
            let _ = DestroyWindow(popup.hwnd);
        }
    }
}

/// The right-click menu on the enlarged picture.
fn popup_menu(hwnd: HWND) {
    let Some((owner, picture)) = POPUP.with_borrow_mut(|p| {
        let p = p.as_mut()?;
        p.busy = true;
        Some((p.owner, p.picture.clone()))
    }) else {
        return;
    };
    let chosen = track_menu(hwnd, false);
    match chosen {
        Some(ID_SAVE) => save_as(hwnd, &picture),
        Some(ID_VIEWER) => open_in_viewer(owner, &picture),
        _ => {}
    }
    let still = POPUP.with_borrow_mut(|p| match p.as_mut() {
        Some(p) => {
            p.busy = false;
            true
        }
        None => false,
    });
    if !still {
        return;
    }
    if matches!(chosen, Some(ID_CLOSE | ID_VIEWER)) {
        close();
        return;
    }
    // SAFETY: our popup window, still showing: it takes the mouse back.
    unsafe {
        let _ = SetForegroundWindow(hwnd);
        SetCapture(hwnd);
    }
}

/// Asks where to save `picture` and writes it there as a PNG.
pub fn save_as(owner: HWND, picture: &Picture) {
    let Some(bytes) = crate::picture_file::png(picture.width, picture.height, &picture.pixels)
    else {
        return;
    };
    let name = format!("picture-{}x{}.png", picture.width, picture.height);
    let mut buf = vec![0u16; 4096];
    for (d, c) in buf.iter_mut().zip(name.encode_utf16()) {
        *d = c;
    }
    let filter: Vec<u16> = "PNG pictures (*.png)\0*.png\0All files\0*.*\0\0"
        .encode_utf16()
        .collect();
    let mut ofn = OPENFILENAMEW {
        lStructSize: std::mem::size_of::<OPENFILENAMEW>() as u32,
        hwndOwner: owner,
        lpstrFilter: PCWSTR(filter.as_ptr()),
        lpstrFile: PWSTR(buf.as_mut_ptr()),
        nMaxFile: (buf.len() - 1) as u32,
        lpstrDefExt: w!("png"),
        lpstrTitle: w!("Save the picture as"),
        Flags: OFN_EXPLORER | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR | OFN_OVERWRITEPROMPT,
        ..Default::default()
    };
    // SAFETY: the struct is filled in as documented; `buf` and `filter`
    // outlive the call; the caller holds no state borrow.
    let ok = unsafe { GetSaveFileNameW(&mut ofn) }.as_bool();
    if !ok {
        return;
    }
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    let path = String::from_utf16_lossy(buf.get(..len).unwrap_or_default());
    if path.is_empty() {
        return;
    }
    if let Err(e) = std::fs::write(&path, bytes) {
        warn(
            owner,
            &format!("FeroSSH could not save the picture to {path}: {e}"),
        );
    }
}

/// Opens `picture` in the Windows picture viewer, from a PNG FeroSSH
/// writes in the temporary folder.
pub fn open_in_viewer(owner: HWND, picture: &Picture) {
    match crate::picture_file::write(picture) {
        // SAFETY: a PNG FeroSSH just wrote, handed to the default
        // picture viewer.
        Ok(path) => unsafe {
            ShellExecuteW(
                Some(owner),
                w!("open"),
                &HSTRING::from(path.as_os_str()),
                None,
                None,
                SW_SHOWNORMAL,
            );
        },
        Err(e) => warn(
            owner,
            &format!("FeroSSH could not save the picture to open it: {e}"),
        ),
    }
}

fn warn(owner: HWND, text: &str) {
    // SAFETY: a modal box for our window with valid strings; no state
    // borrow is held.
    unsafe {
        MessageBoxW(
            Some(owner),
            &HSTRING::from(text),
            w!("FeroSSH"),
            MB_OK | MB_ICONWARNING,
        );
    }
}

/// Draws the picture over the whole client area.
fn paint(hwnd: HWND) {
    let picture = POPUP.with_borrow(|p| p.as_ref().map(|p| p.picture.clone()));
    let mut ps = PAINTSTRUCT::default();
    // SAFETY: painting our own window between BeginPaint and EndPaint;
    // the pixels outlive the call and hold width x height u32s, which
    // are BGRA in memory as a 32-bit top-down DIB wants them.
    unsafe {
        let dc = BeginPaint(hwnd, &mut ps);
        if let Some(p) = picture
            && (p.width as usize).saturating_mul(p.height as usize) <= p.pixels.len()
        {
            let mut client = RECT::default();
            let _ = GetClientRect(hwnd, &mut client);
            let (cw, ch) = (client.right - client.left, client.bottom - client.top);
            // Enlarged by whole times: plain copies keep pixels sharp.
            // Otherwise smoothed.
            let whole = cw >= 2 * p.width as i32 && cw % p.width as i32 == 0;
            SetStretchBltMode(dc, if whole { COLORONCOLOR } else { HALFTONE });
            let _ = SetBrushOrgEx(dc, 0, 0, None);
            let info = BITMAPINFO {
                bmiHeader: BITMAPINFOHEADER {
                    biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                    biWidth: p.width as i32,
                    // Negative: rows top first.
                    biHeight: -(p.height as i32),
                    biPlanes: 1,
                    biBitCount: 32,
                    biCompression: BI_RGB.0,
                    ..Default::default()
                },
                ..Default::default()
            };
            // Premultiplied pixels drawn as they are: see-through parts
            // show over black.
            StretchDIBits(
                dc,
                0,
                0,
                cw,
                ch,
                0,
                0,
                p.width as i32,
                p.height as i32,
                Some(p.pixels.as_ptr().cast()),
                &info,
                DIB_RGB_COLORS,
                SRCCOPY,
            );
        }
        let _ = EndPaint(hwnd, &ps);
    }
}

extern "system" fn wndproc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    let ours = POPUP.with_borrow(|p| p.as_ref().is_some_and(|p| p.hwnd == hwnd));
    match msg {
        WM_PAINT => {
            paint(hwnd);
            return LRESULT(0);
        }
        // The picture covers the whole window.
        WM_ERASEBKGND => return LRESULT(1),
        // Any left click, on the picture or anywhere over FeroSSH (the
        // window holds the mouse), closes it.
        WM_LBUTTONDOWN if ours => {
            close();
            return LRESULT(0);
        }
        WM_RBUTTONUP if ours => {
            popup_menu(hwnd);
            return LRESULT(0);
        }
        WM_KEYDOWN if ours && wparam.0 == usize::from(VK_ESCAPE.0) => {
            close();
            return LRESULT(0);
        }
        // Another program came forward (or a click landed outside
        // FeroSSH): the picture goes, unless its own menu or the save
        // dialog took the focus.
        WM_ACTIVATE
            if ours
                && (wparam.0 & 0xFFFF) as u32 == WA_INACTIVE
                && !POPUP.with_borrow(|p| p.as_ref().is_some_and(|p| p.busy)) =>
        {
            close();
            return LRESULT(0);
        }
        WM_DESTROY => {
            POPUP.with_borrow_mut(|p| {
                if p.as_ref().is_some_and(|p| p.hwnd == hwnd) {
                    *p = None;
                }
            });
        }
        _ => {}
    }
    // SAFETY: default handling for our window.
    unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
}
