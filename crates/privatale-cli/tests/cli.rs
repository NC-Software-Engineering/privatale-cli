// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 NC Software Engineering
//
// This file is part of privatale-cli.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published
// by the Free Software Foundation, version 3.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program. If not, see <https://www.gnu.org/licenses/>.
use std::{
    io::Write,
    process::{Command, Stdio},
};

#[test]
fn cli_calls_core_and_rejects_invalid_inputs() {
    let binary = env!("CARGO_BIN_EXE_privatale-prototype");
    let result = Command::new(binary)
        .args(["padme-length", "257"])
        .output()
        .unwrap();
    assert!(result.status.success());
    assert_eq!(result.stdout, b"272\n");
    assert!(result.stderr.is_empty());
    for input in ["-1", "text", "18446744073709551615", "18446744073709551616"] {
        let result = Command::new(binary)
            .args(["padme-length", input])
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(2));
        assert!(result.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&result.stderr).contains(input));
    }
    assert_eq!(
        Command::new(binary).output().unwrap().status.code(),
        Some(2)
    );
}

struct Isolated {
    data: std::path::PathBuf,
    keys: std::path::PathBuf,
    runtime: std::path::PathBuf,
    root: std::path::PathBuf,
}

impl Isolated {
    fn new() -> Self {
        let name = format!("privatale-offline-module-{}", std::process::id());
        let root = std::env::temp_dir().join(&name);
        let runtime = std::path::Path::new("/dev/shm").join(&name);
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&runtime);
        Self {
            data: root.join("data"),
            keys: root.join("keys"),
            runtime,
            root,
        }
    }

    fn command(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_privatale"));
        command
            .arg("--data-dir")
            .arg(&self.data)
            .arg("--key-dir")
            .arg(&self.keys)
            .arg("--runtime-dir")
            .arg(&self.runtime)
            .env("RUST_MIN_STACK", "262144")
            .env_remove("RUST_BACKTRACE");
        command
    }
}

impl Drop for Isolated {
    fn drop(&mut self) {
        let _ = self
            .command()
            .args(["agent", "stop"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let _ = std::fs::remove_dir_all(&self.root);
        let _ = std::fs::remove_dir_all(&self.runtime);
    }
}

fn run(home: &Isolated, args: &[&str], stdin: &str) -> std::process::Output {
    let mut command = home.command();
    command
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(stdin.as_bytes())
        .unwrap();
    let result = child.wait_with_output().unwrap();
    assert!(
        result.status.success(),
        "args {args:?} status {:?} stdout {} stderr {}",
        result.status.code(),
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
    result
}

fn json_line(output: &std::process::Output) -> serde_json::Value {
    serde_json::from_slice(output.stdout.trim_ascii()).unwrap_or_else(|_| {
        panic!(
            "not json: {} {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

/// Offline finance and contacts stay readable after a process restart and a
/// recovery-code restore. Sync is refused. Account-linked paths are untouched.
#[test]
fn offline_module_finance_and_contacts_survive_restart_and_recovery_restore() {
    let home = Isolated::new();
    let password = "synthetic-local-test-passphrase";
    let restored_password = "synthetic-restored-passphrase";
    let mut init = Command::new("python3");
    init.arg("-c")
        .arg(
            "import os,subprocess,sys
read_fd,write_fd=os.pipe()
cmd=[sys.argv[1],'--data-dir',sys.argv[2],'--key-dir',sys.argv[3],'--runtime-dir',sys.argv[4],'profile','init','--headless','--password-stdin','--recovery-code-fd',str(write_fd)]
child=subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,pass_fds=(write_fd,))
os.close(write_fd)
out,err=child.communicate(sys.argv[5].encode())
os.write(1,out)
os.write(2,err)
code=os.read(read_fd,4096)
os.write(1,bytes([10])+code)
raise SystemExit(child.returncode)
",
        )
        .arg(env!("CARGO_BIN_EXE_privatale"))
        .arg(&home.data)
        .arg(&home.keys)
        .arg(&home.runtime)
        .arg(format!("{password}\n"))
        .env("RUST_MIN_STACK", "262144")
        .env_remove("RUST_BACKTRACE");
    let init_result = init.output().unwrap();
    assert!(
        init_result.status.success(),
        "{} {}",
        String::from_utf8_lossy(&init_result.stdout),
        String::from_utf8_lossy(&init_result.stderr)
    );
    let code = String::from_utf8_lossy(&init_result.stdout)
        .lines()
        .last()
        .unwrap()
        .trim()
        .to_owned();
    assert!(code.contains('-'), "{code}");

    run(
        &home,
        &["unlock", "--password-stdin"],
        &format!("{password}\n"),
    );
    run(
        &home,
        &["profile", "confirm", "--code-stdin"],
        &format!("{code}\n"),
    );
    run(&home, &["finance", "enable"], "");
    run(&home, &["contacts", "enable"], "");
    let account = json_line(&run(
        &home,
        &[
            "--json",
            "finance",
            "account",
            "Cash",
            "--currency",
            "EUR",
            "--scale",
            "2",
        ],
        "",
    ));
    let account_id = account["id"].as_str().unwrap().to_owned();
    let income = json_line(&run(
        &home,
        &["--json", "finance", "income", &account_id, "1.25"],
        "",
    ));
    let posting = income["id"].as_str().unwrap().to_owned();
    let base = income["heads"][0]["id"].as_str().unwrap().to_owned();
    let edited = json_line(&run(
        &home,
        &[
            "--json", "finance", "correct", &posting, "1.50", "--base", &base,
        ],
        "",
    ));
    assert_eq!(edited["value"], "1.50");
    let contact = json_line(&run(&home, &["--json", "contacts", "create"], "Ada\n"));
    let contact_id = contact["id"].as_str().unwrap().to_owned();
    let renamed = json_line(&run(
        &home,
        &["--json", "contacts", "set", &contact_id, "name"],
        "Ada Lovelace\n",
    ));
    assert!(
        renamed["fields"]["name"]
            .to_string()
            .contains("Ada Lovelace")
    );

    run(&home, &["agent", "stop"], "");
    run(
        &home,
        &["unlock", "--password-stdin"],
        &format!("{password}\n"),
    );
    let after_restart = json_line(&run(&home, &["--json", "finance", "show", &posting], ""));
    assert_eq!(after_restart["value"], "1.50");
    let contact_again = json_line(&run(
        &home,
        &["--json", "contacts", "show", &contact_id],
        "",
    ));
    assert!(
        contact_again["fields"]["name"]
            .to_string()
            .contains("Ada Lovelace")
    );
    let assert_empty_outboxes = || {
        for label in ["finance", "contacts"] {
            let path = home
                .data
                .join("default/modules")
                .join(label)
                .join("mailbox.db");
            let db = rusqlite::Connection::open_with_flags(
                path,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
            )
            .unwrap();
            let count: i64 = db
                .query_row("SELECT count(*) FROM outbox", [], |row| row.get(0))
                .unwrap();
            assert_eq!(count, 0, "unexpected offline queue for {label}");
        }
    };
    assert_empty_outboxes();
    let sync = home
        .command()
        .args(["sync"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert!(
        !sync.status.success(),
        "offline profile must not sync: {}",
        String::from_utf8_lossy(&sync.stderr)
    );
    let sync_text = format!(
        "{}{}",
        String::from_utf8_lossy(&sync.stdout),
        String::from_utf8_lossy(&sync.stderr)
    );
    assert!(
        sync_text.contains("E_NO_ACCOUNT"),
        "unexpected sync result: {sync_text}"
    );

    run(&home, &["agent", "stop"], "");
    run(
        &home,
        &["profile", "restore", "--password-stdin", "--code-stdin"],
        &format!("{restored_password}\n{code}\n"),
    );
    run(
        &home,
        &["unlock", "--password-stdin"],
        &format!("{restored_password}\n"),
    );
    let after_restore = json_line(&run(&home, &["--json", "finance", "show", &posting], ""));
    assert_eq!(after_restore["value"], "1.50");
    let contact_restored = json_line(&run(
        &home,
        &["--json", "contacts", "show", &contact_id],
        "",
    ));
    assert!(
        contact_restored["fields"]["name"]
            .to_string()
            .contains("Ada Lovelace")
    );
    let sync_after = home.command().args(["sync"]).output().unwrap();
    assert_empty_outboxes();
    assert!(!sync_after.status.success());
    assert!(String::from_utf8_lossy(&sync_after.stderr).contains("E_NO_ACCOUNT"));
}
