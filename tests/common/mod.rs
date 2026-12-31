//! Runs a test as root in its own user and network namespace, so that it can
//! make interfaces without touching the system and without privileges.

use std::ffi::CString;
use std::io;
use std::os::unix::process::CommandExt;
use std::process::Command;

const INSIDE: &str = "AWG_TEST_NAMESPACE";

/// Only makes system calls: it runs between `fork` and `exec`.
fn enter_namespaces(id_maps: &[(CString, CString)]) -> io::Result<()> {
    let check = |ok: bool| if ok { Ok(()) } else { Err(io::Error::last_os_error()) };
    // SAFETY: the pointers are those of C strings with their sizes.
    unsafe {
        let namespaces = libc::CLONE_NEWUSER | libc::CLONE_NEWNET | libc::CLONE_NEWNS;
        check(libc::unshare(namespaces) == 0)?;
        for (path, text) in id_maps {
            let fd = libc::open(path.as_ptr(), libc::O_WRONLY);
            check(fd >= 0)?;
            let size = text.as_bytes().len();
            check(libc::write(fd, text.as_ptr().cast(), size) == size as isize)?;
            libc::close(fd);
        }
    }
    Ok(())
}

/// `true` inside of the namespaces. Outside it runs the test `name` of this
/// program there and returns `false` once that has passed.
pub fn in_namespace(name: &str) -> bool {
    if std::env::var_os(INSIDE).is_some() {
        run("ip", &["link", "set", "lo", "up"]);
        return true;
    }
    // SAFETY: no pointers, no errors.
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
    let id_maps = [
        ("/proc/self/setgroups", "deny".to_owned()),
        ("/proc/self/uid_map", format!("0 {uid} 1")),
        ("/proc/self/gid_map", format!("0 {gid} 1")),
    ]
    .map(|(path, text)| (CString::new(path).unwrap(), CString::new(text).unwrap()));
    let mut command = Command::new(std::env::current_exe().unwrap());
    command.args(["--exact", name, "--nocapture"]).env(INSIDE, "1");
    // SAFETY: the closure does not allocate or lock.
    unsafe { command.pre_exec(move || enter_namespaces(&id_maps)) };
    let status = command.status().expect("user namespaces are needed for this test");
    assert!(status.success(), "{name} failed in its namespace");
    false
}

pub fn run(program: &str, args: &[&str]) -> String {
    let output = Command::new(program).args(args).output().unwrap_or_else(|e| {
        panic!("{program}: {e}");
    });
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{program} {args:?}: {stderr}");
    String::from_utf8(output.stdout).unwrap()
}
