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

fn confirmed_profile(home: &Isolated, password: &str) -> String {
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
    for label in ["contacts", "finance", "tags"] {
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
