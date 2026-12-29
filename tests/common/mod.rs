//! Files that a test writes and runs.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output, Stdio};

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

/// `Command::output` for a command that leaves a process running, as `proxy --ensure`
/// does.
///
/// On macOS a pipe is open for a moment before it is closed to child processes. If another
/// test starts one right then, that child has our end of the pipe as well, and hands it on
/// to a proxy that it leaves behind. The end of the output never comes then, and the test
/// hangs. A file has no end to wait for.
#[allow(dead_code)]
pub fn output_of_a_launch(command: &mut Command) -> Output {
    use std::io::{Read, Seek};
    let mut files = [(); 2].map(|()| tempfile::tempfile().unwrap());
    let [stdout, stderr] = files
        .each_ref()
        .map(|file| Stdio::from(file.try_clone().unwrap()));
    let status = command.stdout(stdout).stderr(stderr).status().unwrap();
    let [stdout, stderr] = files.each_mut().map(|file| {
        let mut text = Vec::new();
        file.rewind().unwrap();
        file.read_to_end(&mut text).unwrap();
        text
    });
    Output {
        status,
        stdout,
        stderr,
    }
}
