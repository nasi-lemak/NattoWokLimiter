//! Installing and removing Windows' optional packet driver from the desktop
//! app: runs `nwld.exe --install-driver` (or `--remove-driver`) as
//! administrator, which is when Windows asks for permission. The app itself
//! never runs as one.

/// Runs the service's program to install (`true`) or remove the driver, and
/// waits for it. `Ok(false)`: permission wasn't given.
pub type Tool = fn(bool) -> Result<bool, String>;

/// Where this app can do that: on Windows, installed next to the service.
pub fn tool() -> Option<Tool> {
    #[cfg(windows)]
    if elevated::service_program().is_some() {
        return Some(elevated::run);
    }
    None
}

#[cfg(windows)]
mod elevated {
    use nwl_core::driver::DriverError;
    use std::os::windows::ffi::OsStrExt;
    use std::path::PathBuf;
    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_CANCELLED, WAIT_OBJECT_0};
    use windows_sys::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject, INFINITE};
    use windows_sys::Win32::UI::Shell::{
        ShellExecuteExW, SEE_MASK_FLAG_NO_UI, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

    pub fn service_program() -> Option<PathBuf> {
        let nwld = std::env::current_exe().ok()?.with_file_name("nwld.exe");
        nwld.is_file().then_some(nwld)
    }

    pub fn run(install: bool) -> Result<bool, String> {
        let nwld = service_program().ok_or("nwld.exe isn't next to this app")?;
        run_elevated(&nwld, if install { "--install-driver" } else { "--remove-driver" })
    }

    fn run_elevated(program: &std::path::Path, args: &str) -> Result<bool, String> {
        let wide = |s: &std::ffi::OsStr| s.encode_wide().chain(Some(0)).collect::<Vec<u16>>();
        let (verb, file) = (wide("runas".as_ref()), wide(program.as_os_str()));
        let what = wide(args.as_ref());
        // SAFETY: plain data for which zero means "not given"; the strings
        // outlive the call.
        let mut info: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
        info.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
        // Errors are shown in the app, not in a window of Windows' own (its
        // question for permission still is).
        info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI;
        info.lpVerb = verb.as_ptr();
        info.lpFile = file.as_ptr();
        info.lpParameters = what.as_ptr();
        info.nShow = SW_HIDE;
        // SAFETY: a valid structure of the size it says.
        if unsafe { ShellExecuteExW(&mut info) } == 0 {
            let e = std::io::Error::last_os_error();
            if e.raw_os_error() == Some(ERROR_CANCELLED as i32) {
                return Ok(false);
            }
            return Err(format!("Windows couldn't start nwld.exe: {e}"));
        }
        if info.hProcess.is_null() {
            return Err("Windows didn't say how it went".into());
        }
        let mut code = 0;
        // SAFETY: the process handle asked for above, closed once.
        let known = unsafe {
            let done = WaitForSingleObject(info.hProcess, INFINITE) == WAIT_OBJECT_0;
            let known = done && GetExitCodeProcess(info.hProcess, &mut code) != 0;
            CloseHandle(info.hProcess);
            known
        };
        match code {
            0 if known => Ok(true),
            code => Err(DriverError::from_code(code as i32).to_string()),
        }
    }

    /// On a computer that doesn't ask (CI), as the settings do it.
    #[test]
    fn the_outcome_comes_back() {
        if std::env::var_os("NWL_E2E").is_none() {
            return;
        }
        let cmd = PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join(r"System32\cmd.exe");
        assert_eq!(run_elevated(&cmd, "/c exit 0"), Ok(true));
        let refused = DriverError::Refused;
        assert_eq!(run_elevated(&cmd, &format!("/c exit {}", refused.code())), Err(refused.to_string()));
        assert!(run_elevated(&cmd.with_file_name("no-such.exe"), "").is_err());
    }
}
