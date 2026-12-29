//! Files that a test writes and runs.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

/// Write a script to `path` and make it executable.
///
/// Linux refuses to run a file that anybody has open for writing ("Text file busy"). When
/// another test of this process forks at the wrong moment, its child holds what is open
/// here until its own exec, so that closing the file first does not help. The file that
/// is run is therefore written by another process.
#[allow(dead_code)]
pub fn executable(path: impl AsRef<Path>, content: impl AsRef<[u8]>) {
    let path = path.as_ref();
    let text = beside(path, "text");
    std::fs::write(&text, content).unwrap();
    copy_executable(&text, path);
    std::fs::remove_file(text).unwrap();
}

/// The same for a copy of a program.
#[allow(dead_code)]
pub fn copy_executable(from: impl AsRef<Path>, to: impl AsRef<Path>) {
    let to = to.as_ref();
    let new = beside(to, "new");
    let copied = Command::new("cp").arg(from.as_ref()).arg(&new).output();
    let copied = copied.unwrap();
    assert!(copied.status.success(), "{copied:?}");
    std::fs::set_permissions(&new, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::rename(new, to).unwrap();
}

fn beside(path: &Path, what: &str) -> std::path::PathBuf {
    let mut name = path.file_name().unwrap().to_os_string();
    name.push(format!(".{what}"));
    path.with_file_name(name)
}
