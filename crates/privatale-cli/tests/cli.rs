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
        let mut nonce = [0; 8];
        getrandom::fill(&mut nonce).unwrap();
        let name = format!("privatale-offline-module-{:x}", u64::from_be_bytes(nonce));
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

/// Creates a headless profile and returns its recovery code, not yet confirmed.
fn new_profile(home: &Isolated, password: &str) -> String {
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
    code
}

fn confirmed_profile(home: &Isolated, password: &str) -> String {
    let code = new_profile(home, password);
    run(
        home,
        &["unlock", "--password-stdin"],
        &format!("{password}\n"),
    );
    run(
        home,
        &["profile", "confirm", "--code-stdin"],
        &format!("{code}\n"),
    );
    code
}

/// Offline finance and contacts stay readable after a process restart and a
/// recovery-code restore. Sync is refused. Account-linked paths are untouched.
#[test]
fn offline_module_finance_and_contacts_survive_restart_and_recovery_restore() {
    let home = Isolated::new();
    let password = "synthetic-local-test-passphrase";
    let restored_password = "synthetic-restored-passphrase";
    let code = confirmed_profile(&home, password);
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

struct BackupTestDir(std::path::PathBuf);

impl BackupTestDir {
    fn new() -> Self {
        use std::os::unix::fs::DirBuilderExt;

        let mut random = [0; 16];
        getrandom::fill(&mut random).unwrap();
        let path =
            std::env::temp_dir().join(format!("privatale-backup-{}", privatale_cli::hex(&random)));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .unwrap();
        Self(path)
    }
}

impl Drop for BackupTestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn backup_cells() -> [&'static str; 12] {
    include_str!("../../../test-vectors/backup-v1.csv")
        .lines()
        .nth(1)
        .unwrap()
        .split(',')
        .collect::<Vec<_>>()
        .try_into()
        .unwrap()
}

fn unhex(value: &str) -> Vec<u8> {
    let (pairs, tail) = value.as_bytes().as_chunks::<2>();
    assert!(tail.is_empty());
    pairs
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn backup_fixture() -> (&'static str, Vec<u8>) {
    let cells = backup_cells();
    (cells[0], unhex(cells[1]))
}

#[test]
fn backup_info_reads_external_vector_without_a_profile_and_rejects_damaged_ciphertext() {
    use std::fs;
    use std::os::unix::fs::OpenOptionsExt;

    let (code, mut archive) = backup_fixture();
    let temp = BackupTestDir::new();
    let path = temp.0.join("vector.ptb");
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .unwrap();
    file.write_all(&archive).unwrap();

    let inspect = |input: Option<&str>| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_privatale"));
        cmd.env_remove("HOME")
            .args(["--json", "backup", "info"])
            .arg(&path);
        if let Some(code) = input {
            let mut child = cmd
                .arg("--code-stdin")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            writeln!(child.stdin.take().unwrap(), "{code}").unwrap();
            child.wait_with_output().unwrap()
        } else {
            cmd.output().unwrap()
        }
    };
    let clear = inspect(None);
    assert!(clear.status.success());
    let header: serde_json::Value = serde_json::from_slice(&clear.stdout).unwrap();
    assert_eq!(
        header,
        serde_json::json!({"version": 1, "size":archive.len(),"codeId":"02".repeat(16)})
    );
    // The header is public. A worker lacking the agent's lock budget must
    // refuse before reading even an empty stdin or emitting clear fields.
    for (args, should_pass) in [(vec![], true), (vec!["--code-stdin"], false)] {
        use std::os::unix::process::CommandExt;
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_privatale"));
        cmd.env_remove("HOME")
            .args(["--json", "backup", "info"])
            .arg(&path)
            .args(args);
        // SAFETY: setrlimit is async-signal-safe and acts only on the child.
        unsafe {
            cmd.pre_exec(|| {
                let low = libc::rlimit {
                    rlim_cur: 0,
                    rlim_max: 0,
                };
                if libc::setrlimit(libc::RLIMIT_MEMLOCK, &low) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let result = cmd.output().unwrap();
        assert_eq!(result.status.success(), should_pass);
        if should_pass {
            assert_eq!(result.stdout, clear.stdout);
        } else {
            assert!(result.stdout.is_empty());
            assert_eq!(result.stderr, b"E_MEMLOCK_LIMIT\n");
        }
    }
    let full = inspect(Some(code));
    assert!(
        full.status.success(),
        "backup info: {}",
        String::from_utf8_lossy(&full.stderr)
    );
    let info: serde_json::Value = serde_json::from_slice(&full.stdout).unwrap();
    assert_eq!(info["createdAt"], -700);
    assert_eq!(info["modules"], serde_json::json!(["contacts", "journal"]));
    assert_eq!(info["documentCount"], 1);
    assert_eq!(info["attachmentCount"], 1);
    assert_eq!(info["omittedAttachmentCount"], 0);
    *archive.last_mut().unwrap() ^= 1;
    fs::write(&path, archive).unwrap();
    let bad = inspect(Some(code));
    assert!(!bad.status.success());
    assert!(bad.stdout.is_empty());
    assert_eq!(bad.stderr, b"E_BACKUP_AUTH\n");
}

#[test]
fn verify_and_restore_preview_on_an_empty_machine_leave_the_tree_unchanged() {
    use std::fs;
    use std::os::unix::fs::DirBuilderExt;

    fn snapshot(base: &std::path::Path) -> Vec<(std::path::PathBuf, Vec<u8>)> {
        let mut entries = Vec::new();
        for entry in fs::read_dir(base).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                entries.push((path.clone(), Vec::new()));
                entries.extend(snapshot(&path));
            } else {
                entries.push((path.clone(), fs::read(path).unwrap()));
            }
        }
        entries.sort();
        entries
    }

    let (code, archive) = backup_fixture();
    let temp = BackupTestDir::new();
    let root = &temp.0;
    let file = root.join("vector.ptb");
    fs::write(&file, archive).unwrap();
    let execute = |args: &[&str], recovery: &str| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_privatale"))
            .env("HOME", root)
            .env("XDG_DATA_HOME", root.join("data"))
            .env("XDG_CONFIG_HOME", root.join("keys"))
            .env("XDG_RUNTIME_DIR", root.join("runtime"))
            .args(args)
            .arg("--json")
            .arg(&file)
            .arg("--code-stdin")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // A rejected destination can cause the process to exit before reading stdin.
        let _ = writeln!(child.stdin.take().unwrap(), "{recovery}");
        child.wait_with_output().unwrap()
    };
    let preview = ["restore", "--dry-run", "--profile", "new"];
    let restore = [
        "restore",
        "--headless",
        "--password-stdin",
        "--profile",
        "new",
    ];
    let inputs = format!("Synthetic test password 7149!\n{code}");
    let before = snapshot(root);
    for args in [&["backup", "verify"][..], preview.as_slice()] {
        let success = execute(args, code);
        assert!(
            success.status.success(),
            "{}",
            String::from_utf8_lossy(&success.stderr)
        );
        let result: serde_json::Value = serde_json::from_slice(&success.stdout).unwrap();
        assert_eq!(result["verified"], true);
        assert_eq!(result["documentCount"], 1);
        assert_eq!(result["includedAttachmentCount"], 1);
        assert_eq!(result["omittedAttachments"], serde_json::json!([]));
        if args == preview {
            assert_eq!(result["profile"], "new");
            assert_eq!(result["dryRun"], true);
        }
        let rejected = execute(args, &"ab".repeat(32));
        assert!(!rejected.status.success());
        assert!(rejected.stdout.is_empty());
        assert_eq!(
            String::from_utf8(rejected.stderr).unwrap(),
            format!("codeId={}\nE_BACKUP_AUTH\n", "02".repeat(16))
        );
        assert!(snapshot(root) == before);
    }
    for (fixture, reason, id) in [
        (
            BackupChange::Document,
            "E_BACKUP_DOCUMENT",
            backup_cells()[6],
        ),
        (BackupChange::Blob, "E_BACKUP_BLOB", backup_cells()[10]),
    ] {
        fs::write(&file, changed_backup(fixture)).unwrap();
        let before = snapshot(root);
        for args in [&["backup", "verify"][..], preview.as_slice()] {
            let rejected = execute(args, code);
            assert_eq!(rejected.status.code(), Some(1));
            assert!(rejected.stdout.is_empty());
            assert_eq!(
                String::from_utf8(rejected.stderr).unwrap(),
                format!("objectId={id}\n{reason}\n")
            );
            assert!(snapshot(root) == before);
        }
        let failed = execute(&restore, &inputs);
        assert_eq!(failed.status.code(), Some(1));
        assert!(failed.stdout.is_empty());
        assert_eq!(
            String::from_utf8(failed.stderr).unwrap(),
            format!("objectId={id}\n{reason}\n")
        );
        assert!(!root.join("data/privatale/new").exists());
        assert!(!root.join("data/privatale/.restore-new").exists());
        assert!(!root.join("keys/privatale-keys/new.json").exists());
    }

    for (fixture, unsupported, expected) in [
        (
            BackupChange::UnknownDocument,
            &["zz-future"][..],
            "unsupportedModules=zz-future\nE_BACKUP_MODULE\n",
        ),
        (
            BackupChange::UnknownEmpty,
            &["zz-future"][..],
            "unsupportedModules=zz-future\nE_BACKUP_MODULE\n",
        ),
        (BackupChange::NoJournal, &[][..], "E_BACKUP_JOURNAL\n"),
    ] {
        fs::write(&file, changed_backup(fixture)).unwrap();
        let before = snapshot(root);
        let verified = execute(
            &[
                "backup",
                "verify",
                "--fields",
                "verified,unsupportedModules",
            ],
            code,
        );
        assert!(
            verified.status.success(),
            "{}",
            String::from_utf8_lossy(&verified.stderr)
        );
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&verified.stdout).unwrap(),
            serde_json::json!({"verified": true, "unsupportedModules": unsupported})
        );
        let refused = execute(&preview, code);
        assert_eq!(refused.status.code(), Some(1));
        assert!(refused.stdout.is_empty());
        assert_eq!(refused.stderr, expected.as_bytes());
        assert!(snapshot(root) == before);
    }

    fs::write(&file, backup_fixture().1).unwrap();
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(root.join("data/privatale/new"))
        .unwrap();
    fs::write(
        root.join("data/privatale/new/profile.json"),
        b"existing profile marker",
    )
    .unwrap();
    let existing = snapshot(root);
    let refused = execute(&preview, code);
    assert!(!refused.status.success());
    assert!(refused.stdout.is_empty());
    assert!(
        refused
            .stderr
            .split(|b| *b == b'\n')
            .any(|line| line == b"E_EXISTS")
    );
    assert!(snapshot(root) == existing);
    let refused = execute(&restore, &inputs);
    assert_eq!(refused.stderr, b"E_EXISTS\n");
    assert!(refused.stdout.is_empty());
    assert!(snapshot(root) == existing);
}

#[derive(Clone, Copy)]
enum BackupChange {
    LegacyTags,
    Document,
    Blob,
    UnknownDocument,
    UnknownEmpty,
    NoJournal,
}

fn changed_backup(change: BackupChange) -> Vec<u8> {
    use privatale_core::{
        backup_v1::{self, BackupSource, Blob, Document, Error, Manifest},
        recovery_v1::writer_keys,
    };
    use std::io::Read;

    struct Fixture {
        manifest: Manifest,
        document: Vec<u8>,
        blob: Vec<u8>,
    }
    impl BackupSource for Fixture {
        fn manifest(&mut self) -> Result<Manifest, Error> {
            Ok(self.manifest.clone())
        }
        fn document(&mut self, _: &Document) -> Result<Box<dyn Read + '_>, Error> {
            Ok(Box::new(self.document.as_slice()))
        }
        fn blob(&mut self, _: &Blob) -> Result<Box<dyn Read + '_>, Error> {
            Ok(Box::new(self.blob.as_slice()))
        }
    }

    let [
        code,
        _,
        owner,
        created_at,
        labels,
        _,
        doc_id,
        epoch,
        snapshot,
        _,
        blob_id,
        ciphertext,
    ] = backup_cells();
    let mut snapshot = unhex(snapshot);
    let mut ciphertext = unhex(ciphertext);
    let mut modules: Vec<String> = labels.split('|').map(String::from).collect();
    let mut module = "journal";
    match change {
        BackupChange::LegacyTags => {
            use privatale_core::documents::{Budget, Entry, Packet, Replica};
            let packet = Packet {
                doc_id: unhex(doc_id).try_into().unwrap(),
                epoch: epoch.parse().unwrap(),
                bytes: snapshot,
            };
            let mut entry = Entry::from_snapshot(
                &packet,
                Replica {
                    device_id: [91; 16],
                    peer_id: 989,
                },
                Budget {
                    text_bytes: 1_000_000,
                    encoded_bytes: 4_000_000,
                },
            )
            .unwrap();
            for name in [
                "Работа",
                "работа",
                "работа ",
                "0123456789abcdef0123456789abcdef",
            ] {
                entry.set_tag(name, true).unwrap();
            }
            snapshot = entry.snapshot().unwrap().bytes;
        }
        BackupChange::Document => snapshot[0] ^= 1,
        BackupChange::Blob => *ciphertext.last_mut().unwrap() ^= 1,
        BackupChange::UnknownDocument => {
            modules[1] = "zz-future".into();
            module = "zz-future";
        }
        BackupChange::UnknownEmpty => modules.push("zz-future".into()),
        BackupChange::NoJournal => {
            modules.pop();
        }
    }
    let id = unhex(doc_id).try_into().unwrap();
    // The journal-free fixture has an empty known module. The other cases
    // preserve the same snapshot and its linked blob except for the mutation.
    let (documents, blobs) = if matches!(change, BackupChange::NoJournal) {
        (Vec::new(), Vec::new())
    } else {
        (
            vec![Document {
                module: module.into(),
                id,
                epoch: epoch.parse().unwrap(),
                size: snapshot.len() as u64,
            }],
            vec![Blob {
                module: module.into(),
                doc_id: id,
                id: unhex(blob_id).try_into().unwrap(),
                size: Some(ciphertext.len() as u64),
            }],
        )
    };
    let mut fixture = Fixture {
        manifest: Manifest {
            owner: unhex(owner).try_into().unwrap(),
            created_at: created_at.parse().unwrap(),
            modules,
            documents,
            blobs,
        },
        document: snapshot,
        blob: ciphertext,
    };
    let mut archive = Vec::new();
    let code_id = [2; 16];
    let keys = writer_keys(&unhex(code).try_into().unwrap(), &code_id).unwrap();
    backup_v1::encode_native(&mut archive, &mut fixture, &code_id, &keys).unwrap();
    archive
}

#[test]
fn legacy_tag_backup_restores_catalogue_before_first_write() {
    let home = Isolated::new();
    let tmp = BackupTestDir::new();
    let archive = tmp.0.join("old.ptb");
    std::fs::write(&archive, changed_backup(BackupChange::LegacyTags)).unwrap();
    let password = "Synthetic tag restore password";
    let inputs = format!("{password}\n{}\n", backup_cells()[0]);
    run(
        &home,
        &[
            "--profile",
            "default",
            "restore",
            "--headless",
            "--password-stdin",
            "--code-stdin",
            archive.to_str().unwrap(),
        ],
        &inputs,
    );
    run(&home, &["agent", "start"], "");
    run(&home, &["unlock", "--password-stdin"], password);
    let tags = json_line(&run(&home, &["--json", "tags", "list"], ""));
    let names: std::collections::BTreeSet<_> = tags["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    for name in ["Работа", "работа", "0123456789abcdef0123456789abcdef"] {
        assert!(names.contains(name));
        let found = json_line(&run(
            &home,
            &["--json", "search", "--query"],
            &format!("tag:{name}"),
        ));
        assert_eq!(found["ids"], serde_json::json!([backup_cells()[6]]));
    }
    assert!(!names.contains("работа "));
}

#[test]
fn journal_export_through_cli_and_agent() {
    let home = Isolated::new();
    let folder = home.root.join("export");
    let file = home.root.join("single.json");
    let canary = format!(
        "journal-export-{}",
        home.root.file_name().unwrap().to_string_lossy()
    );
    let mut command = home.command();
    let refused = command
        .args(["export", "--json"])
        .arg(&folder)
        .output()
        .unwrap();
    assert!(
        !refused.status.success() && String::from_utf8_lossy(&refused.stderr).contains("--yes")
    );
    assert!(!home.root.exists() && !home.runtime.exists());
    confirmed_profile(&home, "synthetic-export-passphrase");
    let id = json_line(&run(&home, &["--json", "add", "--undated"], &canary))["id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        run(&home, &["show", &id], "").stdout,
        run(&home, &["show", &format!("journal/{id}")], "").stdout
    );
    let other = home
        .command()
        .args(["show", &format!("contacts/{id}")])
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&other.stderr).contains("E_MODULE_COMMAND"));
    let folder_arg = folder.to_str().unwrap();
    run(&home, &["export", "--json", folder_arg, "--yes"], "");
    let existing = home
        .command()
        .args(["export", "--json", folder_arg, "--yes"])
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&existing.stderr).contains("E_EXISTS"));
    run(
        &home,
        &[
            "export",
            "--json",
            file.to_str().unwrap(),
            "--yes",
            "--single-file",
        ],
        "",
    );
    let record: serde_json::Value =
        serde_json::from_slice(&std::fs::read(folder.join(format!("{id}.json"))).unwrap()).unwrap();
    let single: serde_json::Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    assert_eq!(record["markdown"], canary);
    assert_eq!(single["entries"][0], record);
    fn inspect(dir: &std::path::Path, canary: &[u8]) {
        for f in std::fs::read_dir(dir).unwrap() {
            let f = f.unwrap();
            let kind = f.file_type().unwrap();
            if kind.is_dir() {
                inspect(&f.path(), canary);
            } else if kind.is_file() {
                assert!(
                    !std::fs::read(f.path())
                        .unwrap()
                        .windows(canary.len())
                        .any(|w| w == canary)
                );
            }
        }
    }
    for dir in [&home.runtime, &home.data, &home.keys] {
        inspect(dir, canary.as_bytes());
    }
}

#[test]
fn export_refuses_modules_without_a_writer_before_profile_access() {
    let home = Isolated::new();
    for label in ["test-record", "unknown"] {
        let output = home
            .command()
            .args(["export", "--json", "--yes", "--module", label])
            .arg(home.root.join("export"))
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("E_USAGE"));
        assert!(!home.root.exists());
    }
}

/// Runs a command that must fail with the fixed code as the last line of stderr.
fn refused(
    home: &Isolated,
    args: &[&str],
    stdin: &str,
    code: &str,
    status: i32,
) -> std::process::Output {
    let mut child = home
        .command()
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(stdin.as_bytes())
        .unwrap();
    let result = child.wait_with_output().unwrap();
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert_eq!(
        (result.status.code(), stderr.lines().last()),
        (Some(status), Some(code)),
        "args {args:?} stderr {stderr}"
    );
    result
}

/// Runs a command whose standard input is a terminal and types one line there.
fn on_terminal(home: &Isolated, args: &[&str], line: &str) -> std::process::Output {
    Command::new("python3")
        .arg("-c")
        .arg(
            "import os,pty,subprocess,sys
master,slave=pty.openpty()
child=subprocess.Popen(sys.argv[2:],stdin=slave,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
os.close(slave)
os.write(master,(sys.argv[1]+'\\n').encode())
out,err=child.communicate(timeout=60)
os.close(master)
os.write(1,out)
os.write(2,err)
raise SystemExit(child.returncode)
",
        )
        .arg(line)
        .arg(env!("CARGO_BIN_EXE_privatale"))
        .arg("--data-dir")
        .arg(&home.data)
        .arg("--key-dir")
        .arg(&home.keys)
        .arg("--runtime-dir")
        .arg(&home.runtime)
        .args(args)
        .env("RUST_MIN_STACK", "262144")
        .env_remove("RUST_BACKTRACE")
        .output()
        .unwrap()
}

/// One `mcp serve` process and its line-delimited JSON-RPC exchange.
struct Mcp {
    child: std::process::Child,
    stdin: std::process::ChildStdin,
    stdout: std::io::BufReader<std::process::ChildStdout>,
    sent: u64,
}

impl Mcp {
    fn start(home: &Isolated, grant: &str) -> Self {
        let mut child = home
            .command()
            .args(["mcp", "serve", "--grant", grant])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        Self {
            stdin: child.stdin.take().unwrap(),
            stdout: std::io::BufReader::new(child.stdout.take().unwrap()),
            child,
            sent: 0,
        }
    }

    fn rpc(&mut self, method: &str, params: serde_json::Value) -> serde_json::Value {
        use std::io::BufRead;
        self.sent += 1;
        let request =
            serde_json::json!({"jsonrpc":"2.0","id":self.sent,"method":method,"params":params});
        writeln!(self.stdin, "{request}").unwrap();
        self.stdin.flush().unwrap();
        let mut line = String::new();
        assert_ne!(self.stdout.read_line(&mut line).unwrap(), 0, "{method}");
        let reply: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(reply["id"], self.sent);
        reply
    }

    fn initialize(&mut self) -> serde_json::Value {
        self.rpc(
            "initialize",
            serde_json::json!({"protocolVersion":"2025-03-26","capabilities":{},
                "clientInfo":{"name":"synthetic","version":"1"}}),
        )
    }

    fn call(&mut self, tool: &str, arguments: &serde_json::Value) -> serde_json::Value {
        self.rpc(
            "tools/call",
            serde_json::json!({"name":tool,"arguments":arguments}),
        )
    }

    /// The server answers a locked profile once and then ends.
    fn assert_locked(&mut self, reply: &serde_json::Value) {
        assert_eq!(reply["result"]["isError"], true, "{reply}");
        assert_eq!(reply["result"]["content"][0]["text"], "E_LOCKED");
        assert!(self.child.wait().unwrap().success());
    }
}

impl Drop for Mcp {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A grant gives only its tools, lasts at most 90 days and needs a typed
/// confirmation on a terminal. A locked profile refuses every tool and the
/// server itself. The access log holds reasons and codes, not record text.
#[test]
fn access_grants_refuse_missing_tools_long_expiry_unconfirmed_and_locked_use() {
    let home = Isolated::new();
    let password = "synthetic-grant-passphrase";
    confirmed_profile(&home, password);
    let text =
        |output: std::process::Output| String::from_utf8(output.stdout).unwrap().trim().to_owned();
    let marker = format!(
        "grant-canary-{}",
        home.root.file_name().unwrap().to_string_lossy()
    );
    let body = format!("# Grant example\n\nBlue kite {marker}");
    let doc = text(run(&home, &["add", "--date", "2026-01-03"], &body));
    let grant = |tools: &str, expires: &str| -> Vec<String> {
        [
            "mcp",
            "grant",
            "--module",
            "journal",
            "--tools",
            tools,
            "--expires",
            expires,
        ]
        .map(str::to_owned)
        .to_vec()
    };
    let with = |mut args: Vec<String>, extra: &str| {
        args.push(extra.to_owned());
        args
    };
    fn refs(args: &[String]) -> Vec<&str> {
        args.iter().map(String::as_str).collect()
    }
    let grants = || {
        json_line(&run(&home, &["mcp", "grants"], ""))
            .as_array()
            .unwrap()
            .clone()
    };

    // The longest grant is 90 days in every unit.
    for expires in ["91d", "2161h", "129601m", "7776001s", "0s"] {
        refused(
            &home,
            &refs(&with(grant("read", expires), "--yes")),
            "",
            "E_USAGE",
            2,
        );
    }
    assert!(grants().is_empty());
    let longest = text(run(&home, &refs(&with(grant("read", "90d"), "--yes")), ""));
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let listed = grants();
    assert_eq!(
        (listed.len(), listed[0]["id"].as_str()),
        (1, Some(&*longest))
    );
    let left = listed[0]["expires"].as_i64().unwrap() - now;
    assert!((90 * 86400 - 300..=90 * 86400).contains(&left), "{left}");

    // Without a terminal only --yes confirms; on a terminal only the word yes.
    let warning = "Granting access lets the AI application";
    let unconfirmed = refused(&home, &refs(&grant("read", "1h")), "yes\n", "E_CONFIRM", 1);
    assert!(String::from_utf8_lossy(&unconfirmed.stderr).contains(warning));
    let declined = on_terminal(&home, &refs(&grant("read", "1h")), "y");
    let declined_text = String::from_utf8_lossy(&declined.stderr);
    assert_eq!(declined.status.code(), Some(1), "{declined_text}");
    assert!(declined_text.contains(warning));
    assert!(declined_text.ends_with("Type yes to confirm: E_CONFIRM\n"));
    assert!(declined.stdout.is_empty());
    assert_eq!(grants().len(), 1);
    let typed = on_terminal(&home, &refs(&grant("read", "1h")), "yes");
    assert!(
        typed.status.success(),
        "{}",
        String::from_utf8_lossy(&typed.stderr)
    );
    assert!(String::from_utf8_lossy(&typed.stderr).contains(warning));
    let typed = text(typed);
    assert_eq!(typed.len(), 32);
    assert!(grants().iter().any(|row| row["id"] == *typed));

    // A grant without `read` returns a fixed code and no text.
    let find_only = text(run(&home, &refs(&with(grant("find", "1h"), "--yes")), ""));
    let denied = refused(
        &home,
        &["show", &doc, "--grant", &find_only],
        "reason without read",
        "E_GRANT",
        1,
    );
    assert!(denied.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&denied.stderr).contains(&marker));
    let log = json_line(&run(&home, &["mcp", "log", "--grant", &find_only], ""));
    assert_eq!(log.as_array().unwrap().len(), 1);
    assert_eq!(
        (&log[0]["tool"], &log[0]["result"], &log[0]["reason"]),
        (
            &serde_json::json!("read"),
            &serde_json::json!("E_GRANT"),
            &serde_json::json!("reason without read")
        )
    );

    let tools = ["find", "read", "propose_entry", "propose_edit"];
    let full = text(run(
        &home,
        &refs(&with(grant(&tools.join(","), "1h"), "--yes")),
        "",
    ));
    assert_eq!(
        run(&home, &["show", &doc, "--grant", &full], "cli reason").stdout,
        body.as_bytes()
    );
    let target = format!("journal/{doc}");
    let calls = [
        serde_json::json!({"reason":"synthetic check","query":"kite"}),
        serde_json::json!({"reason":"synthetic check","target":target}),
        serde_json::json!({"reason":"synthetic check","markdown":"New page"}),
        serde_json::json!({"reason":"synthetic check","target":target,"find":"kite","replace":"sail"}),
    ];
    // One session for each tool, and one that stays idle until the next unlock.
    let mut sessions: Vec<Mcp> = (0..5).map(|_| Mcp::start(&home, &full)).collect();
    for session in &mut sessions {
        assert!(session.initialize()["result"].is_object());
    }
    let listed = sessions[0].rpc("tools/list", serde_json::json!({}));
    let names: Vec<_> = listed["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|tool| tool["name"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(names, tools);
    assert_eq!(
        sessions[1].call("read", &calls[1])["result"]["content"][0]["text"],
        *body
    );

    run(&home, &["lock"], "");
    for ((session, tool), arguments) in sessions.iter_mut().zip(tools).zip(&calls) {
        let reply = session.call(tool, arguments);
        session.assert_locked(&reply);
    }
    // A server started for a locked profile ends at the first request.
    let mut late = Mcp::start(&home, &full);
    assert_eq!(late.initialize()["error"]["message"], "E_LOCKED");
    assert!(late.child.wait().unwrap().success());
    for args in [
        &["show", &doc, "--grant", &full][..],
        &["list", "--grant", &full],
        &["mcp", "grants"],
        &["mcp", "log"],
    ] {
        let locked = refused(&home, args, "cli reason", "E_LOCKED", 3);
        assert!(locked.stdout.is_empty());
    }

    // The next unlock does not revive a session of the previous one.
    run(
        &home,
        &["unlock", "--password-stdin"],
        &format!("{password}\n"),
    );
    let reply = sessions[4].call("read", &calls[1]);
    sessions[4].assert_locked(&reply);
    let mut fresh = Mcp::start(&home, &full);
    assert!(fresh.initialize()["result"].is_object());
    assert_eq!(
        fresh.call("read", &calls[1])["result"]["content"][0]["text"],
        *body
    );

    // The access log repeats reasons and fixed codes, never the record.
    let log = String::from_utf8(run(&home, &["mcp", "log"], "").stdout).unwrap();
    assert!(log.contains("cli reason") && log.contains("synthetic check"));
    assert!(log.contains("E_GRANT") && !log.contains(&marker));
    fn inspect(dir: &std::path::Path, canary: &[u8]) {
        for f in std::fs::read_dir(dir).unwrap() {
            let f = f.unwrap();
            let kind = f.file_type().unwrap();
            if kind.is_dir() {
                inspect(&f.path(), canary);
            } else if kind.is_file() {
                assert!(
                    !std::fs::read(f.path())
                        .unwrap()
                        .windows(canary.len())
                        .any(|w| w == canary)
                );
            }
        }
    }
    for dir in [&home.runtime, &home.data, &home.keys] {
        inspect(dir, marker.as_bytes());
    }
}

/// Before the recovery code is confirmed, every writing command names the next
/// step. A reference to another module names that module's command.
#[test]
fn unconfirmed_profile_and_other_module_references_name_the_next_step() {
    let home = Isolated::new();
    let password = "synthetic-hint-passphrase";
    let code = new_profile(&home, password);
    run(
        &home,
        &["unlock", "--password-stdin"],
        &format!("{password}\n"),
    );
    // `new` is refused before it starts an editor. A new profile has no entry to edit.
    for (args, stdin) in [
        (&["add", "--date", "2026-01-03"][..], "text"),
        (&["add", "--undated"], "text"),
        (&["new", "--date", "2026-01-03"], ""),
        (&["new", "--undated"], ""),
        (&["mcp", "grants"], ""),
    ] {
        let blocked = refused(&home, args, stdin, "E_PROFILE_CONFIRM_REQUIRED", 1);
        assert_eq!(
            String::from_utf8_lossy(&blocked.stderr)
                .lines()
                .collect::<Vec<_>>(),
            [
                "Unlock and run `privatale profile confirm` before writing.",
                "E_PROFILE_CONFIRM_REQUIRED"
            ],
            "{args:?}"
        );
        assert!(blocked.stdout.is_empty());
    }
    // Reading stays available and nothing was written.
    let listed = run(&home, &["list"], "").stdout;
    assert_eq!(
        String::from_utf8_lossy(&listed).trim(),
        "[]",
        "an unconfirmed profile holds no entry"
    );
    run(
        &home,
        &["profile", "confirm", "--code-stdin"],
        &format!("{code}\n"),
    );
    let doc = String::from_utf8(run(&home, &["add", "--undated"], "text").stdout).unwrap();
    let doc = doc.trim();
    for module in ["contacts", "finance"] {
        let other = refused(
            &home,
            &["show", &format!("{module}/{doc}")],
            "",
            "E_MODULE_COMMAND",
            1,
        );
        assert_eq!(
            String::from_utf8_lossy(&other.stderr)
                .lines()
                .collect::<Vec<_>>(),
            [
                format!("Use the {module} module command for this reference.").as_str(),
                "E_MODULE_COMMAND"
            ]
        );
        assert!(other.stdout.is_empty());
    }
}

/// The real CLI and agent write an export only into the new private folder or
/// file: owner-only modes, and nothing staged in the temporary directory.
#[test]
fn journal_export_is_owner_only_and_stages_nothing_in_tmpdir() {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    let home = Isolated::new();
    let password = "synthetic-export-mode-passphrase";
    confirmed_profile(&home, password);
    let scratch = home.root.join("tmpdir");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&scratch)
        .unwrap();
    // The agent keeps the environment of the command that starts it.
    run(&home, &["agent", "stop"], "");
    let run_with_tmpdir = |args: &[&str], stdin: &str| {
        let mut child = home
            .command()
            .args(args)
            .env("TMPDIR", &scratch)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(stdin.as_bytes())
            .unwrap();
        let result = child.wait_with_output().unwrap();
        assert!(
            result.status.success(),
            "args {args:?} stderr {}",
            String::from_utf8_lossy(&result.stderr)
        );
        result
    };
    run_with_tmpdir(&["unlock", "--password-stdin"], &format!("{password}\n"));
    run_with_tmpdir(&["add", "--date", "2026-01-03"], "first synthetic page");
    run_with_tmpdir(&["add", "--undated"], "second synthetic page");
    let folder = home.root.join("export");
    let file = home.root.join("single.json");
    run_with_tmpdir(&["export", "--json", folder.to_str().unwrap(), "--yes"], "");
    run_with_tmpdir(
        &[
            "export",
            "--json",
            file.to_str().unwrap(),
            "--yes",
            "--single-file",
        ],
        "",
    );
    let uid = std::fs::metadata(&home.root).unwrap().uid();
    fn modes(dir: &std::path::Path, uid: u32, files: &mut usize) {
        let meta = std::fs::symlink_metadata(dir).unwrap();
        assert_eq!((meta.mode() & 0o7777, meta.uid()), (0o700, uid), "{dir:?}");
        for item in std::fs::read_dir(dir).unwrap() {
            let path = item.unwrap().path();
            let meta = std::fs::symlink_metadata(&path).unwrap();
            if meta.is_dir() {
                modes(&path, uid, files);
            } else {
                assert!(meta.is_file(), "{path:?}");
                assert_eq!((meta.mode() & 0o7777, meta.uid()), (0o600, uid), "{path:?}");
                *files += 1;
            }
        }
    }
    let mut files = 0;
    modes(&folder, uid, &mut files);
    // Two records and the manifest.
    assert_eq!(files, 3);
    let single = std::fs::symlink_metadata(&file).unwrap();
    assert!(single.is_file());
    assert_eq!((single.mode() & 0o7777, single.uid()), (0o600, uid));
    assert_eq!(std::fs::read_dir(&scratch).unwrap().count(), 0);
}

/// Runs one CLI step whose standard output is a terminal, or that writes to an
/// extra descriptor: `{fd}` in the arguments becomes that descriptor's number.
/// Replies with stdout, stderr and the descriptor's bytes, each length-prefixed.
const STEP: &str = "import os,pty,subprocess,sys,tty
mode,data,cmd=sys.argv[1],sys.argv[2].encode(),sys.argv[3:]
extra=b''
if mode=='fd':
    r,w=os.pipe()
    cmd=[a.replace('{fd}',str(w)) for a in cmd]
    child=subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,pass_fds=(w,))
    os.close(w)
    out,err=child.communicate(data,timeout=120)
    os.set_blocking(r,False)
    try:
        extra=os.read(r,65536)
    except BlockingIOError:
        pass
else:
    master,slave=pty.openpty()
    tty.setraw(slave)
    child=subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=slave,stderr=subprocess.PIPE)
    os.close(slave)
    child.stdin.write(data)
    child.stdin.close()
    out=b''
    while True:
        try:
            chunk=os.read(master,65536)
        except OSError:
            break
        if not chunk:
            break
        out+=chunk
    err=child.stderr.read()
    child.wait(timeout=120)
for part in (out,err,extra):
    sys.stdout.buffer.write(len(part).to_bytes(8,'big')+part)
raise SystemExit(child.returncode if child.returncode>=0 else 128-child.returncode)
";

#[derive(Clone, Copy, PartialEq)]
enum Stdout {
    Pipe,
    Terminal,
    Descriptor,
}

/// A recorded CLI session. Each step records its arguments, input, exit status,
/// standard output and standard error. Random IDs, codes, digests, cursors,
/// times and today's date get stable names in order of first appearance, so
/// the record also shows which outputs name the same object.
struct Transcript<'a> {
    home: &'a Isolated,
    text: String,
    names: Vec<(String, String)>,
    days: Vec<String>,
    env: Vec<(&'static str, String)>,
}

/// Times that differ between runs and are replaced instead of compared.
const TIMES: [&str; 7] = [
    "createdAt",
    "lastBackupAt",
    "purgeEligibleAt",
    "expires",
    "time",
    "lastSeenAt",
    "durationMs",
];

fn utc_day() -> String {
    let days = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
        / 86_400;
    // Civil date from days since 1970-01-01 (proleptic Gregorian calendar).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}")
}

impl<'a> Transcript<'a> {
    fn new(home: &'a Isolated) -> Self {
        Self {
            home,
            text: String::new(),
            names: Vec::new(),
            days: vec![utc_day()],
            env: Vec::new(),
        }
    }

    fn section(&mut self, title: &str) {
        self.text.push_str(&format!("## {title}\n\n"));
    }

    fn name(&mut self, kind: &str, raw: &str) -> String {
        if let Some((_, name)) = self.names.iter().find(|(value, _)| value == raw) {
            return name.clone();
        }
        let n = self
            .names
            .iter()
            .filter(|(_, name)| name.starts_with(&format!("<{kind} ")))
            .count()
            + 1;
        let name = format!("<{kind} {n}>");
        self.names.push((raw.to_owned(), name.clone()));
        name
    }

    /// Replaces the value that follows each `marker` up to one of `end`: with
    /// a numbered name of `kind`, or with `<time>` when `kind` is None (two
    /// times may fall in the same second in one run and not in the next).
    fn values(&mut self, text: &str, marker: &str, end: &[char], kind: Option<&str>) -> String {
        let mut out = String::new();
        let mut rest = text;
        while let Some(at) = rest.find(marker) {
            let start = at + marker.len();
            out.push_str(&rest[..start]);
            let len = rest[start..].find(end).unwrap_or(rest.len() - start);
            let value = &rest[start..start + len];
            match kind {
                _ if value.is_empty()
                    || value.starts_with(['<', '"', '{', '['])
                    || value == "null" =>
                {
                    out.push_str(value)
                }
                Some(kind) => {
                    let name = self.name(kind, value);
                    out.push_str(&name);
                }
                None => out.push_str("<time>"),
            }
            rest = &rest[start + len..];
        }
        out.push_str(rest);
        out
    }

    /// Names hexadecimal IDs, digests, device UUIDs and recovery codes.
    fn tokens(&mut self, text: &str) -> String {
        let hex = |c: u8| c.is_ascii_digit() || (b'a'..=b'f').contains(&c);
        let bytes = text.as_bytes();
        let mut out = String::new();
        let mut i = 0;
        while i < bytes.len() {
            if hex(bytes[i]) && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric()) {
                let mut j = i;
                while j < bytes.len() && (hex(bytes[j]) || bytes[j] == b'-') {
                    j += 1;
                }
                while j > i && bytes[j - 1] == b'-' {
                    j -= 1;
                }
                if j == bytes.len() || !bytes[j].is_ascii_alphanumeric() {
                    let token = &text[i..j];
                    let groups: Vec<usize> = token.split('-').map(str::len).collect();
                    let kind = match groups.as_slice() {
                        [32] => Some("id"),
                        [64] => Some("sha"),
                        [8, 4, 4, 4, 12] => Some("device"),
                        g if g.len() == 16 && g.iter().all(|&n| n == 4) => Some("code"),
                        _ => None,
                    };
                    if let Some(kind) = kind {
                        let name = self.name(kind, token);
                        out.push_str(&name);
                        i = j;
                        continue;
                    }
                    out.push_str(token);
                    i = j.max(i + 1);
                    continue;
                }
            }
            let c = text[i..].chars().next().unwrap();
            out.push(c);
            i += c.len_utf8();
        }
        out
    }

    fn normalize(&mut self, text: &str) -> String {
        let mut text = text
            .replace(self.home.runtime.to_str().unwrap(), "<runtime>")
            .replace(self.home.root.to_str().unwrap(), "<root>");
        for day in self.days.clone() {
            text = text.replace(&day, "<today>");
        }
        text = self.values(&text, "\"nextCursor\":\"", &['"'], Some("cursor"));
        text = self.values(&text, "--cursor ", &[' ', '\n'], Some("cursor"));
        let end = [',', '}', ']', '\n', '\\'];
        for key in TIMES {
            text = self.values(&text, &format!("\"{key}\":"), &end, None);
            text = self.values(&text, &format!("\\\"{key}\\\":"), &end, None);
        }
        // Grant numbers are random; a name keeps them comparable in one run.
        for key in ["number", "target"] {
            text = self.values(&text, &format!("\"{key}\":"), &end, Some("number"));
            text = self.values(&text, &format!("\\\"{key}\\\":"), &end, Some("number"));
        }
        text = self.values(&text, "Unix time ", &[' ', '\n'], None);
        self.tokens(&text)
    }

    fn block(&mut self, label: &str, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        let text = self.normalize(&String::from_utf8_lossy(bytes));
        self.text.push_str(label);
        self.text.push_str(":\n");
        for line in text.split_inclusive('\n') {
            // An empty line gets no space, so the record has no trailing blanks.
            self.text.push_str(if line == "\n" { "|" } else { "| " });
            self.text.push_str(line);
        }
        if !text.ends_with('\n') {
            self.text.push_str("\n(no newline at end)\n");
        }
    }

    /// Runs one step. `expect` is None for success, or the code that must be
    /// the last line of standard error. Returns the raw standard output.
    fn step(
        &mut self,
        how: Stdout,
        args: &[&str],
        stdin: &str,
        expect: Option<&str>,
    ) -> (String, Vec<u8>) {
        let (status, out, err, extra) = if how == Stdout::Pipe {
            let mut child = self
                .home
                .command()
                .args(args)
                .envs(self.env.iter().map(|(k, v)| (*k, v.as_str())))
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            child
                .stdin
                .take()
                .unwrap()
                .write_all(stdin.as_bytes())
                .unwrap();
            let result = child.wait_with_output().unwrap();
            (
                result.status.code(),
                result.stdout,
                result.stderr,
                Vec::new(),
            )
        } else {
            let command = self.home.command();
            let result = Command::new("python3")
                .arg("-c")
                .arg(STEP)
                .arg(if how == Stdout::Descriptor {
                    "fd"
                } else {
                    "tty"
                })
                .arg(stdin)
                .arg(command.get_program())
                .args(command.get_args())
                .args(args)
                .env("RUST_MIN_STACK", "262144")
                .env_remove("RUST_BACKTRACE")
                .envs(self.env.iter().map(|(k, v)| (*k, v.as_str())))
                .output()
                .unwrap();
            let mut parts = Vec::new();
            let mut rest = result.stdout.as_slice();
            for _ in 0..3 {
                let len = u64::from_be_bytes(rest[..8].try_into().unwrap()) as usize;
                parts.push(rest[8..8 + len].to_vec());
                rest = &rest[8 + len..];
            }
            let extra = parts.pop().unwrap();
            let err = parts.pop().unwrap();
            let out = parts.pop().unwrap();
            (result.status.code(), out, err, extra)
        };
        let stderr = String::from_utf8_lossy(&err).into_owned();
        match expect {
            None => assert_eq!(
                status,
                Some(0),
                "args {args:?} stdout {} stderr {stderr}",
                String::from_utf8_lossy(&out)
            ),
            Some(code) => assert_eq!(
                (status != Some(0), stderr.lines().last()),
                (true, Some(code)),
                "args {args:?} stdout {}",
                String::from_utf8_lossy(&out)
            ),
        }
        let line = self.normalize(&format!("$ privatale {}", args.join(" ")));
        self.text.push_str(&line);
        self.text.push_str(match how {
            Stdout::Pipe => "\n",
            Stdout::Terminal => "  (standard output is a terminal)\n",
            Stdout::Descriptor => "  ({fd} is a pipe)\n",
        });
        let shown = if stdin.contains(PASSWORD) {
            stdin.replace(PASSWORD, "<password>")
        } else {
            stdin.to_owned()
        };
        self.block("stdin", shown.as_bytes());
        self.block("stdout", &out);
        self.block("stderr", &err);
        self.block("fd", &extra);
        self.text
            .push_str(&format!("exit {}\n\n", status.unwrap_or(-1)));
        (String::from_utf8_lossy(&out).trim().to_owned(), extra)
    }

    fn ok(&mut self, args: &[&str], stdin: &str) -> String {
        self.step(Stdout::Pipe, args, stdin, None).0
    }

    fn fail(&mut self, args: &[&str], stdin: &str, code: &str) {
        self.step(Stdout::Pipe, args, stdin, Some(code));
    }

    fn tty(&mut self, args: &[&str], stdin: &str) -> String {
        self.step(Stdout::Terminal, args, stdin, None).0
    }

    /// The plain command, then the same command with `--json`.
    fn both(&mut self, args: &[&str], stdin: &str) -> (String, String) {
        let plain = self.ok(args, stdin);
        let json = self.ok(&[&["--json"], args].concat(), stdin);
        (plain, json)
    }

    fn both_fail(&mut self, args: &[&str], stdin: &str, code: &str) {
        self.fail(args, stdin, code);
        self.fail(&[&["--json"], args].concat(), stdin, code);
    }

    /// Records one `mcp serve` exchange.
    fn rpc(&mut self, mcp: &mut Mcp, method: &str, params: serde_json::Value) -> serde_json::Value {
        let reply = mcp.rpc(method, params.clone());
        let line = self.normalize(&format!("> {method} {params}\n< {reply}\n"));
        self.text.push_str(&line);
        reply
    }

    fn compare(&self, file: &str) {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/output")
            .join(file);
        if let Some(target) = std::env::var_os("PRIVATALE_WRITE_OUTPUT") {
            std::fs::write(std::path::Path::new(&target).join(file), &self.text).unwrap();
            return;
        }
        let expected = std::fs::read_to_string(&path).unwrap();
        if expected != self.text {
            let line = expected
                .lines()
                .zip(self.text.lines())
                .position(|(a, b)| a != b)
                .unwrap_or_else(|| expected.lines().count().min(self.text.lines().count()));
            let context = |text: &str| {
                text.lines()
                    .skip(line.saturating_sub(3))
                    .take(8)
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            panic!(
                "{file} differs at line {}. If the change is intended, run the test with \
                 PRIVATALE_WRITE_OUTPUT=<directory>, review the new file and replace \
                 tests/output/{file}.\nexpected:\n{}\nactual:\n{}",
                line + 1,
                context(&expected),
                context(&self.text)
            );
        }
    }
}

const PASSWORD: &str = "Synthetic-output-2026!";

/// Plain, `--json` and terminal output of the commands an offline profile runs,
/// recorded before the logic moves into the shared operations layer. The record
/// is `tests/output/offline.txt`; commands that need an account are recorded by
/// `scripts/check-b32-host.sh --outputs`. To record again, run this test with
/// PRIVATALE_WRITE_OUTPUT=<directory> and review the difference.
#[test]
fn offline_command_output_matches_the_recorded_transcript() {
    let home = Isolated::new();
    std::fs::create_dir_all(&home.root).unwrap();
    let root = home.root.to_str().unwrap().to_owned();
    let editor = home.root.join("editor.sh");
    std::fs::write(&editor, "printf '%s' \"$PRIVATALE_TEST_EDIT\" > \"$1\"\n").unwrap();
    let attachment = home.root.join("note.txt");
    std::fs::write(&attachment, "Synthetic attachment\n").unwrap();
    let mut t = Transcript::new(&home);
    let pw = format!("{PASSWORD}\n");
    let fd = Stdout::Descriptor;

    t.section("Profile and agent");
    t.both_fail(&["status"], "", "E_AGENT_UNAVAILABLE");
    let (_, code) = t.step(
        fd,
        &[
            "profile",
            "init",
            "--headless",
            "--password-stdin",
            "--recovery-code-fd",
            "{fd}",
        ],
        &pw,
        None,
    );
    let code = String::from_utf8(code).unwrap().trim().to_owned();
    t.both(&["status"], "");
    t.fail(
        &["unlock", "--password-stdin"],
        "Wrong-password-2026!\n",
        "E_UNLOCK",
    );
    t.ok(&["unlock", "--password-stdin"], &pw);
    t.both_fail(&["unlock", "--password-stdin"], &pw, "E_ALREADY_UNLOCKED");
    t.both(&["status"], "");
    t.ok(&["--json", "lock"], "");
    t.ok(&["--json", "unlock", "--password-stdin"], &pw);
    t.fail(
        &["add", "--date", "2026-01-01"],
        "Too early\n",
        "E_PROFILE_CONFIRM_REQUIRED",
    );
    t.fail(
        &["profile", "confirm", "--code-stdin"],
        "0000\n",
        "E_RECOVERY_CODE",
    );
    t.ok(
        &["profile", "confirm", "--code-stdin"],
        &format!("{code}\n"),
    );
    t.both(
        &["profile", "verify-recovery", "--code-stdin"],
        &format!("{code}\n"),
    );
    t.both(&["agent", "start"], "");

    t.section("Second profile with --json");
    let second = ["--profile", "second", "--json"];
    let (_, code2) = t.step(
        fd,
        &[
            &second[..],
            &[
                "profile",
                "init",
                "--headless",
                "--password-stdin",
                "--recovery-code-fd",
                "{fd}",
            ],
        ]
        .concat(),
        &pw,
        None,
    );
    let code2 = String::from_utf8(code2).unwrap().trim().to_owned();
    t.ok(
        &[&second[..], &["unlock", "--password-stdin"]].concat(),
        &pw,
    );
    t.ok(
        &[&second[..], &["profile", "confirm", "--code-stdin"]].concat(),
        &format!("{code2}\n"),
    );
    let (_, code3) = t.step(
        fd,
        &[
            &second[..],
            &["profile", "add-recovery", "--recovery-code-fd", "{fd}"],
        ]
        .concat(),
        "",
        None,
    );
    let code3 = String::from_utf8(code3).unwrap().trim().to_owned();
    t.fail(
        &[
            &second[..],
            &["profile", "restore", "--password-stdin", "--code-stdin"],
        ]
        .concat(),
        &format!("{PASSWORD}\n{code3}\n"),
        "E_BUSY",
    );
    t.ok(&[&second[..], &["lock"]].concat(), "");
    t.ok(
        &[
            &second[..],
            &["profile", "restore", "--password-stdin", "--code-stdin"],
        ]
        .concat(),
        &format!("{PASSWORD}\n{code3}\n"),
    );
    t.ok(
        &[
            "--profile",
            "second",
            "profile",
            "restore",
            "--password-stdin",
        ],
        &pw,
    );
    t.ok(&[&second[..], &["agent", "stop"]].concat(), "");

    t.section("Journal entries");
    let a = t.ok(&["add", "--date", "2026-01-05"], "Blue paper kite\n");
    let b = t.ok(
        &["--json", "add", "--date", "2026-01-06", "--tag", "Trips"],
        "Second entry\n",
    );
    let b: serde_json::Value = serde_json::from_str(&b).unwrap();
    let b = b["id"].as_str().unwrap().to_owned();
    let c = t.tty(
        &["add", "--date", "2026-01-11", "--parent", &a],
        "Child entry\n",
    );
    let c = c.rsplit(' ').next().unwrap().to_owned();
    let u = t.ok(&["add", "--undated"], "Undated note\n");
    t.fail(&["add", "--date", "2026-13-01"], "Bad date\n", "E_DATE");
    t.fail(
        &["add", "--date", "2026-01-08", "--parent", &"0".repeat(31)],
        "x\n",
        "E_ID",
    );
    t.env = vec![
        ("VISUAL", format!("sh {}", editor.display())),
        ("PRIVATALE_TEST_EDIT", "Written in the editor\n".to_owned()),
    ];
    let n = t.ok(&["new", "--date", "2026-01-08"], "");
    t.ok(&["--json", "new", "--date", "2026-01-09"], "");
    t.ok(&["show", &a], "");
    t.ok(&["show", &format!("journal/{a}")], "");
    t.tty(&["show", &c], "");
    t.ok(&["--json", "show", &a], "");
    t.ok(&["--json", "--fields", "id,text,backlinks", "show", &a], "");
    t.fail(&["show", &format!("contacts/{a}")], "", "E_MODULE_COMMAND");
    t.fail(&["show", &"f".repeat(32)], "", "E_NOT_FOUND");
    t.env[1].1 = "Blue paper kite, edited\n".to_owned();
    t.ok(&["edit", &a], "");
    t.ok(&["--json", "edit", &a], "");
    t.env.clear();
    t.both(&["edit", &a, "--date", "2026-01-10"], "");
    t.ok(&["edit", &u, "--undated"], "");
    let shown: serde_json::Value =
        serde_json::from_str(&t.ok(&["--json", "show", &a], "")).unwrap();
    let revision = shown["revision"].to_string();
    t.fail(
        &["edit", &a, "--find", "--replace", "--if-revision", "1"],
        "{\"find\":\"edited\",\"replace\":\"changed\"}",
        "E_STALE_REVISION",
    );
    t.fail(
        &[
            "edit",
            &a,
            "--find",
            "--replace",
            "--if-revision",
            &revision,
        ],
        "{\"find\":\"absent\",\"replace\":\"changed\"}",
        "E_FIND_MATCH",
    );
    t.ok(
        &[
            "--json",
            "edit",
            &a,
            "--find",
            "--replace",
            "--if-revision",
            &revision,
        ],
        "{\"find\":\"edited\",\"replace\":\"changed\"}",
    );
    t.ok(&["move", &c, "--root"], "");
    t.ok(&["--json", "move", &c, "--parent", &a], "");
    t.fail(&["move", &a, "--parent", &c], "", "E_PARENT_CYCLE");

    t.section("Lists and search");
    t.ok(&["list"], "");
    t.ok(
        &["list", "--since", "2026-01-01", "--until", "2026-01-31"],
        "",
    );
    t.ok(
        &[
            "--json",
            "list",
            "--since",
            "2026-01-01",
            "--until",
            "2026-01-31",
        ],
        "",
    );
    t.tty(&["list", "--since", "2026-01-01"], "");
    // Roots are ordered by their random IDs, so the range holds one root.
    let tree = [
        "list",
        "--tree",
        "--since",
        "2026-01-10",
        "--until",
        "2026-01-11",
    ];
    t.ok(&[&["--json"][..], &tree].concat(), "");
    t.tty(&tree, "");
    t.ok(&["--json", "list", "--parent", &a], "");
    t.ok(&["--json", "list", "--undated"], "");
    t.ok(
        &["--json", "--fields", "date,id", "list", "--tag", "Trips"],
        "",
    );
    let page: serde_json::Value =
        serde_json::from_str(&t.ok(&["--json", "list", "--limit", "2"], "")).unwrap();
    let cursor = page["nextCursor"].as_str().unwrap().to_owned();
    t.ok(&["--json", "list", "--limit", "2", "--cursor", &cursor], "");
    t.tty(&["list", "--limit", "2"], "");
    t.fail(&["list", "--limit", "0"], "", "E_USAGE");
    t.fail(&["--fields", "text", "--json", "list"], "", "E_USAGE");
    t.both(&["search"], "paper kite\n");
    t.both(&["search", "--query"], "date:2026-01 kite*\n");
    t.both(&["search", "--query"], "tag:Trips\n");
    t.fail(&["search", "--query"], "date:\n", "E_QUERY");

    t.section("Trash");
    t.ok(&["rm", &u], "");
    t.ok(&["--json", "rm", &n], "");
    t.both(&["trash", "list"], "");
    t.tty(&["trash", "list"], "");
    t.ok(&["trash", "restore", &u], "");
    t.ok(&["--json", "trash", "restore", &u], "");
    t.fail(&["purge", &n], "", "E_CONFIRM_REQUIRED");
    t.fail(&["purge", &a, "--yes"], "", "E_NOT_DELETED");
    t.ok(&["purge", &n, "--yes"], "");
    t.fail(&["trash", "restore", &n], "", "E_PURGED");
    t.ok(&["--json", "forget", &u], "");

    t.section("Sync state without an account");
    t.both(&["notices"], "");
    t.both(&["sync-waiting"], "");
    t.both(&["sync-reviews"], "");
    t.both(&["abandon-waiting", &a, "--yes"], "");
    t.fail(&["abandon-waiting", &a], "", "E_CONFIRM_REQUIRED");
    t.fail(
        &[
            "resolve-sync-review",
            &a,
            "--sequence",
            "1",
            "--revision",
            "1",
            "--choice",
            "keep-copy",
            "--yes",
        ],
        "",
        "E_STALE_REVISION",
    );
    t.both_fail(&["sync"], "", "E_NO_ACCOUNT");
    t.both_fail(&["journal-enable"], "", "E_NO_ACCOUNT");
    t.both_fail(&["devices"], "", "E_NO_ACCOUNT");
    t.fail(
        &["revoke", "00000000-0000-4000-8000-000000000000", "--yes"],
        "",
        "E_NO_ACCOUNT",
    );
    t.both_fail(&["rotate-key"], "", "E_NO_ACCOUNT");

    t.section("Attachments");
    let file = attachment.to_str().unwrap();
    let at = t.ok(&["attachment", "add", &a, file, "--mime", "text/plain"], "");
    t.ok(&["--json", "attachment", "add", &b, file], "");
    t.both(&["attachment", "list", &a], "");
    t.ok(&["attachment", "caption", &a, &at], "A caption\n");
    t.ok(&["attachment", "remove", &a, &at], "");
    t.ok(&["--json", "attachment", "restore", &a, &at], "");
    t.fail(
        &["attachment", "review", &a, &at, "--restore"],
        "",
        "E_REVIEW",
    );
    let out = format!("{root}/attachment-out.txt");
    t.ok(&["attachment", "get", &a, &at, "--out", &out], "");
    t.fail(
        &["attachment", "get", &a, &at, "--out", &out],
        "",
        "E_EXISTS",
    );

    t.section("Tags");
    t.both(&["tags", "list"], "");
    let trips: serde_json::Value = serde_json::from_str(&t.tty(&["tags", "list"], "")).unwrap();
    let trips = trips["items"][0]["id"].as_str().unwrap().to_owned();
    t.both(&["tags", "show", &trips], "");
    let sea: serde_json::Value =
        serde_json::from_str(&t.ok(&["tags", "create", "--parent", &trips], "Sea\n")).unwrap();
    let sea = sea["id"].as_str().unwrap().to_owned();
    t.ok(&["--json", "tags", "create"], "Sea\n");
    t.ok(&["tags", "rename", &sea], "Seaside\n");
    t.fail(&["tags", "rename", &sea], "Trips\n", "E_TAG_NAME_TAKEN");
    t.fail(
        &["tags", "move", &trips, "--parent", &sea],
        "",
        "E_TAG_CYCLE",
    );
    t.ok(&["--json", "tags", "move", &sea], "");
    t.ok(&["tags", "delete", &sea], "");
    t.ok(&["tags", "show", &sea], "");
    t.ok(&["--json", "tags", "show", &sea], "");
    t.ok(&["tags", "purge", &sea, "--yes"], "");
    t.both_fail(&["tags", "disable"], "", "E_MODULE_REQUIRED");

    t.section("Contacts");
    t.fail(&["contacts", "show", &a], "", "E_NOT_FOUND");
    t.both(&["contacts", "enable"], "");
    let casey: serde_json::Value =
        serde_json::from_str(&t.ok(&["contacts", "create"], "Casey Example\n")).unwrap();
    let casey = casey["id"].as_str().unwrap().to_owned();
    t.both(&["contacts", "show", &casey], "");
    t.both(&["contacts", "list"], "");
    t.tty(&["contacts", "list"], "");
    t.ok(
        &["contacts", "set", &casey, "email"],
        "casey@example.invalid\n",
    );
    let robin: serde_json::Value =
        serde_json::from_str(&t.ok(&["--json", "contacts", "create"], "Robin Example\n")).unwrap();
    let robin = robin["id"].as_str().unwrap().to_owned();
    t.ok(&["contacts", "link", &casey, &robin], "");
    t.fail(&["contacts", "link", &casey, &casey], "", "E_USAGE");
    t.ok(&["--json", "contacts", "unlink", &casey, &robin], "");
    t.ok(&["contacts", "delete", &robin], "");
    t.ok(&["contacts", "restore", &robin], "");
    t.fail(
        &[
            "contacts", "resolve", &casey, "name", "--heads", &a, "--choose", &a,
        ],
        "",
        "E_CONFLICT",
    );
    t.fail(
        &["contacts", "--show-sensitive", "delete", &casey],
        "",
        "E_USAGE",
    );
    t.both(&["contacts", "disable"], "");

    t.section("Finance");
    t.both(&["finance", "enable"], "");
    let cash: serde_json::Value = serde_json::from_str(&t.ok(
        &[
            "finance",
            "--date",
            "2026-01-02",
            "account",
            "Cash",
            "--currency",
            "EUR",
            "--scale",
            "2",
        ],
        "",
    ))
    .unwrap();
    let cash = cash["id"].as_str().unwrap().to_owned();
    let bank: serde_json::Value = serde_json::from_str(&t.ok(
        &[
            "--json",
            "finance",
            "--date",
            "2026-01-03",
            "account",
            "Bank",
            "--currency",
            "EUR",
            "--scale",
            "2",
        ],
        "",
    ))
    .unwrap();
    let bank = bank["id"].as_str().unwrap().to_owned();
    t.ok(
        &["finance", "--date", "2026-01-04", "income", &cash, "10.00"],
        "",
    );
    let spent: serde_json::Value = serde_json::from_str(&t.ok(
        &["finance", "--date", "2026-01-05", "expense", &cash, "2.50"],
        "",
    ))
    .unwrap();
    t.ok(
        &[
            "finance",
            "--date",
            "2026-01-06",
            "transfer",
            &cash,
            &bank,
            "1.00",
        ],
        "",
    );
    t.fail(
        &["finance", "--date", "2026-01-07", "expense", &cash, "1.234"],
        "",
        "E_MONEY",
    );
    t.both(&["finance", "balance", &cash], "");
    let spent_id = spent["id"].as_str().unwrap().to_owned();
    t.both(&["finance", "show", &spent_id], "");
    t.both(&["finance", "list"], "");
    t.tty(&["finance", "list"], "");
    let head = spent["heads"][0]["id"].as_str().unwrap().to_owned();
    t.ok(
        &["finance", "correct", &spent_id, "3.00", "--base", &head],
        "",
    );
    t.fail(
        &["finance", "correct", &spent_id, "4.00", "--base", &head],
        "",
        "E_CONFLICT",
    );
    t.fail(
        &[
            "finance", "resolve", &spent_id, "--choose", &head, "--heads", &head,
        ],
        "",
        "E_CONFLICT",
    );
    t.fail(
        &["finance", "--date", "2026-01-08", "show", &spent_id],
        "",
        "E_USAGE",
    );
    t.both(&["finance", "disable"], "");
    t.both(&["modules-release"], "");
    t.both(&["modules-release", "--sizes"], "");
    t.ok(&["modules-release", "finance"], "");
    t.ok(&["--json", "modules-release", "--all"], "");

    t.section("Scoped access");
    let grant = t.ok(
        &[
            "mcp",
            "grant",
            "--module",
            "journal",
            "--tools",
            "find,read,propose_entry",
            "--expires",
            "1h",
            "--since",
            "2026-01-10",
            "--until",
            "2026-01-10",
            "--yes",
        ],
        "",
    );
    t.both(&["mcp", "grants"], "");
    t.ok(&["list", "--grant", &grant], "Synthetic listing\n");
    t.ok(&["show", &a, "--grant", &grant], "Synthetic reading\n");
    t.ok(
        &["--json", "show", &a, "--grant", &grant],
        "Synthetic reading\n",
    );
    let mut mcp = Mcp::start(&home, &grant);
    let line = t.normalize(&format!("$ privatale mcp serve --grant {grant}\n"));
    t.text.push_str(&line);
    t.rpc(&mut mcp, "initialize", serde_json::json!({"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"synthetic","version":"1"}}));
    t.rpc(&mut mcp, "tools/list", serde_json::json!({}));
    t.rpc(
        &mut mcp,
        "tools/call",
        serde_json::json!({"name":"find","arguments":{"reason":"Synthetic find","query":"kite"}}),
    );
    t.rpc(&mut mcp, "tools/call", serde_json::json!({"name":"read","arguments":{"reason":"Synthetic read","reference":format!("journal/{a}")}}));
    t.rpc(&mut mcp, "tools/call", serde_json::json!({"name":"read","arguments":{"reason":"Synthetic read","target":format!("journal/{a}"),"mode":"outline"}}));
    t.rpc(&mut mcp, "tools/call", serde_json::json!({"name":"propose_entry","arguments":{"reason":"Synthetic proposal","date":"2026-01-10","markdown":"Proposed entry\n"}}));
    t.rpc(&mut mcp, "tools/call", serde_json::json!({"name":"propose_entry","arguments":{"reason":"Second proposal","date":"2026-01-10","markdown":"Rejected entry\n"}}));
    drop(mcp);
    t.text.push('\n');
    t.both(&["mcp", "proposals"], "");
    t.ok(&["mcp", "accept", "1", "--yes"], "");
    t.ok(&["--json", "mcp", "reject", "2"], "");
    t.fail(&["mcp", "reject", "2"], "", "E_PROPOSAL");
    t.both(&["mcp", "log"], "");
    t.ok(&["mcp", "revoke", &grant], "");
    t.fail(
        &["show", &a, "--grant", &grant],
        "Synthetic reading\n",
        "E_GRANT",
    );

    t.section("Export and backup");
    t.fail(
        &["export", &format!("{root}/export"), "--yes"],
        "",
        "E_USAGE",
    );
    t.fail(
        &["--json", "export", &format!("{root}/export")],
        "",
        "E_CONFIRM",
    );
    t.ok(
        &[
            "--json",
            "export",
            &format!("{root}/export"),
            "--yes",
            "--attachments",
        ],
        "",
    );
    t.ok(
        &[
            "--json",
            "export",
            &format!("{root}/export.json"),
            "--yes",
            "--single-file",
            "--since",
            "2026-01-06",
        ],
        "",
    );
    let backup = format!("{root}/one.ptb");
    t.ok(&["backup", "create", "--out", &backup], "");
    t.ok(
        &[
            "--json",
            "backup",
            "create",
            "--out",
            &format!("{root}/two.ptb"),
            "--no-attachments",
        ],
        "",
    );
    t.fail(&["backup", "create", "--out", &backup], "", "E_EXISTS");
    t.both(&["status"], "");
    t.both(&["backup", "info", &backup], "");
    t.ok(
        &["backup", "info", &backup, "--code-stdin"],
        &format!("{code}\n"),
    );
    t.both(
        &["backup", "verify", &backup, "--code-stdin"],
        &format!("{code}\n"),
    );
    t.both(
        &[
            "--profile",
            "restored",
            "restore",
            &backup,
            "--code-stdin",
            "--dry-run",
        ],
        &format!("{code}\n"),
    );
    t.ok(
        &[
            "--profile",
            "restored",
            "restore",
            &backup,
            "--code-stdin",
            "--headless",
            "--password-stdin",
        ],
        &format!("{PASSWORD}\n{code}\n"),
    );

    t.section("Doctor");
    t.both(&["doctor"], "");
    t.ok(&["doctor", "--log"], "");
    let preview = t.ok(&["doctor", "--preview"], "");
    let digest = preview.lines().last().unwrap().to_owned();
    t.ok(
        &[
            "doctor",
            "--export",
            &format!("{root}/diagnostic"),
            "--confirm",
            &digest,
        ],
        "",
    );
    t.both(&["doctor", "--deep"], "");

    t.section("Locked profile");
    t.ok(&["lock"], "");
    t.both(&["status"], "");
    t.both_fail(&["list"], "", "E_LOCKED");
    t.fail(&["show", &a], "", "E_LOCKED");
    t.fail(&["add", "--date", "2026-01-13"], "Late\n", "E_LOCKED");
    t.ok(&["doctor", "--deep"], "");
    t.ok(&["agent", "stop"], "");
    t.fail(&["agent", "stop"], "", "E_AGENT_UNAVAILABLE");
    t.ok(&["--json", "agent", "start"], "");
    t.ok(&["--json", "agent", "stop"], "");
    t.compare("offline.txt");
}
