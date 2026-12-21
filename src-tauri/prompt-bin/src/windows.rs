//! Standard Win32 dialog controls and keyboard navigation. See prompt.rc.
use super::Dialog;
use std::cell::Cell;
use std::ptr::null_mut;
use windows_sys::Win32::{
    Foundation::{HWND, LPARAM, WPARAM},
    System::LibraryLoader::GetModuleHandleW,
    UI::WindowsAndMessaging::*,
};

const DURATION: i32 = 112;
const SCOPE: i32 = 113;
const ALLOW: i32 = 115;

// Take the request once. Never interpret a window message's lParam as a pointer.
thread_local! {
    static INPUT: Cell<Option<Dialog>> = const { Cell::new(None) };
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

fn populate(hwnd: HWND, input: Dialog) -> bool {
    // SAFETY: hwnd belongs to our modal dialog. All text is NUL-terminated
    // and the controls copy the buffers before these synchronous calls return.
    unsafe {
        for (id, value) in [
            (110, input.heading),
            (111, input.details.replace('\n', "\r\n")),
            (114, input.hint),
        ] {
            if SetDlgItemTextW(hwnd, id, wide(&value).as_ptr()) == 0 {
                return false;
            }
        }
        let durations = input.durations.each_ref().map(String::as_str);
        for (id, items) in [
            (DURATION, durations.as_slice()),
            (SCOPE, input.scopes.as_slice()),
        ] {
            for (index, item) in items.iter().enumerate() {
                if SendDlgItemMessageW(hwnd, id, CB_ADDSTRING, 0, wide(item).as_ptr() as LPARAM)
                    != index as isize
                {
                    return false;
                }
            }
            if SendDlgItemMessageW(hwnd, id, CB_SETCURSEL, 0, 0) != 0 {
                return false;
            }
        }
    }
    true
}

unsafe extern "system" fn procedure(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> isize {
    // SAFETY: User32 supplies the window handle for the duration of this
    // callback. Only a click on the native Allow control returns a selection.
    unsafe {
        match msg {
            WM_INITDIALOG => {
                if !INPUT.take().is_some_and(|input| populate(hwnd, input)) {
                    EndDialog(hwnd, 0);
                }
                return 1;
            }
            WM_CLOSE => {
                EndDialog(hwnd, 0);
            }
            WM_COMMAND if wp as u16 as i32 == IDCANCEL => {
                EndDialog(hwnd, 0);
            }
            WM_COMMAND
                if wp == ALLOW as usize && lp != 0 && lp == GetDlgItem(hwnd, ALLOW) as LPARAM =>
            {
                let duration = SendDlgItemMessageW(hwnd, DURATION, CB_GETCURSEL, 0, 0);
                let scope = SendDlgItemMessageW(hwnd, SCOPE, CB_GETCURSEL, 0, 0);
                let result = if (0..3).contains(&duration) && (0..2).contains(&scope) {
                    1 + duration * 2 + scope
                } else {
                    0
                };
                EndDialog(hwnd, result);
            }
            _ => return 0,
        }
    }
    1
}

pub(super) fn ask(input: &Dialog) -> Option<(usize, usize)> {
    INPUT.set(Some(input.clone()));
    // SAFETY: resource 101 is linked into this executable. The dialog owns
    // its message loop until EndDialog or an initialization failure.
    let result = unsafe {
        DialogBoxParamW(
            GetModuleHandleW(null_mut()),
            101usize as *const u16,
            null_mut(),
            Some(procedure),
            0,
        )
    };
    if !(1..=6).contains(&result) {
        return None;
    }
    let choice = result as usize - 1;
    Some((choice / 2, choice % 2))
}
