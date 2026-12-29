//! The helper that the other tests write their fake tools with. Without it a busy machine
//! failed one of them now and then with "Text file busy", each time another.

mod common;
use common::executable;

use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};

#[test]
fn a_script_runs_while_other_threads_start_processes() {
    let root = tempfile::tempdir().unwrap();
    let done = AtomicBool::new(false);
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                while !done.load(Ordering::SeqCst) {
                    let _ = Command::new("true").status();
                }
            });
        }
        let writers = (0..4).map(|writer| {
            let root = root.path();
            scope.spawn(move || {
                for turn in 0..50 {
                    let script = root.join(format!("{writer}-{turn}"));
                    executable(&script, "#!/bin/sh\nprintf ran\n");
                    let ran = Command::new(&script).output()?;
                    assert_eq!(ran.stdout, b"ran");
                    // One that is there already, as a fake that changes its answer.
                    executable(&script, "#!/bin/sh\nprintf again\n");
                    assert_eq!(Command::new(&script).output()?.stdout, b"again");
                }
                Ok::<_, std::io::Error>(())
            })
        });
        let ran: Vec<_> = writers
            .collect::<Vec<_>>()
            .into_iter()
            .map(|w| w.join())
            .collect();
        done.store(true, Ordering::SeqCst);
        for result in ran {
            result.unwrap().unwrap();
        }
    });
}
