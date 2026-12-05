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
//! Minimal Linux local client. Passwords use TTY or explicitly selected stdin.
mod access;
mod backup;
mod mcp;
mod restore;

use crate::{
    Result, Safe, agent,
    profile::{self, Config, Paths},
    secure,
    wire::{Reply, Request},
};
use clap::{Parser, Subcommand};
use std::os::unix::process::CommandExt;
use std::{
    fs::{File, OpenOptions},
    io::{IsTerminal, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::OpenOptionsExt,
    },
    path::PathBuf,
    process::{Command, Stdio},
    time::{Duration, Instant},
};
use zeroize::{Zeroize, Zeroizing};
#[derive(Parser)]
#[command(
    name = "privatale",
    version,
    about = "Experimental Linux CLI. Sync requires an explicitly configured test server. Google sign-in is unavailable."
)]
struct Args {
    #[arg(long, global = true, help = "Profile name (default: default)")]
    profile: Option<String>,
    #[arg(long, global = true)]
    data_dir: Option<PathBuf>,
    #[arg(long, global = true)]
    key_dir: Option<PathBuf>,
    #[arg(long, global = true)]
    runtime_dir: Option<PathBuf>,
    #[arg(long, global = true)]
    json: bool,
    #[arg(long, global = true, requires = "json", value_delimiter = ',')]
    fields: Vec<String>,
    #[command(subcommand)]
    command: Action,
}
#[derive(Subcommand)]
enum Action {
    /// Manage scoped access and proposals, or serve MCP over stdio.
    Mcp {
        #[command(subcommand)]
        action: access::Action,
    },
    /// Export the journal as plaintext JSON into a new destination.
    Export {
        destination: PathBuf,
        #[arg(long)]
        yes: bool,
        #[arg(long)]
        attachments: bool,
        #[arg(long)]
        single_file: bool,
        /// Include module field values marked sensitive in the plaintext export.
        #[arg(long)]
        include_sensitive: bool,
        #[arg(long)]
        since: Option<String>,
        #[arg(long)]
        until: Option<String>,
        #[arg(long)]
        tag: Option<String>,
        #[arg(long)]
        module: Option<String>,
    },
    /// Manage the shared tag catalogue.
    Tags {
        #[command(subcommand)]
        action: crate::agent::tags::Command,
    },
    /// Manage contacts and review concurrent edits.
    Contacts {
        /// Reveal sensitive values in read commands.
        #[arg(long, global = true)]
        show_sensitive: bool,
        #[command(subcommand)]
        action: crate::agent::contacts::Command,
    },
    /// Manage accounts and transfers and review concurrent corrections.
    Finance {
        /// Reveal sensitive values in read commands.
        #[arg(long, global = true)]
        show_sensitive: bool,
        #[command(subcommand)]
        action: crate::finance::Command,
        #[arg(long)]
        date: Option<String>,
        #[arg(long)]
        tag: Option<String>,
    },
    /// Create or explicitly restore a local profile.
    Profile {
        #[command(subcommand)]
        action: ProfileAction,
    },
    /// Restore a backup into a new profile, or preview with --dry-run.
    Restore {
        file: PathBuf,
        #[arg(long, conflicts_with = "headless")]
        dry_run: bool,
        #[arg(long, required = true)]
        code_stdin: bool,
        #[arg(long)]
        headless: bool,
        /// Read the new password on the line before the recovery code.
        #[arg(long, requires = "headless")]
        password_stdin: bool,
    },
    /// Create, inspect or verify a logical backup.
    Backup {
        #[command(subcommand)]
        action: backup::Action,
    },
    /// Start or stop the local profile agent.
    Agent {
        #[command(subcommand)]
        action: AgentAction,
    },
    /// Unlock the selected profile.
    Unlock {
        #[arg(long)]
        password_stdin: bool,
    },
    /// Lock the selected profile.
    Lock,
    /// Show the local agent status.
    Status,
    /// Offline profile checks. Logging is opt-in for this invocation.
    Doctor {
        /// Verify the unlocked profile and its local module stores.
        #[arg(long, conflicts_with_all=["preview","export","log"])]
        deep: bool,
        #[arg(long, conflicts_with_all=["preview","export"])]
        log: bool,
        #[arg(long, conflicts_with = "export")]
        preview: bool,
        #[arg(long, requires = "confirm")]
        export: Option<PathBuf>,
        #[arg(long, requires = "export")]
        confirm: Option<String>,
    },
    /// Add a journal entry from Markdown on standard input.
    Add {
        #[arg(long, conflicts_with = "undated")]
        date: Option<String>,
        #[arg(long)]
        undated: bool,
        #[arg(long)]
        tag: Option<String>,
        #[arg(long)]
        parent: Option<String>,
    },
    /// Create a journal entry in your trusted $VISUAL or $EDITOR.
    New {
        #[arg(long, conflicts_with = "undated")]
        date: Option<String>,
        #[arg(long)]
        undated: bool,
        #[arg(long)]
        tag: Option<String>,
        #[arg(long)]
        parent: Option<String>,
    },
    /// Search the unlocked local journal for a phrase read from standard input.
    Search {
        #[arg(long, requires = "reason_fd")]
        grant: Option<String>,
        #[arg(long, requires = "grant")]
        reason_fd: Option<i32>,
        /// Combine words, quoted phrases, prefixes, exclusions, tag and date filters.
        #[arg(long)]
        query: bool,
    },
    /// List journal entries, optionally filtered by date or tag.
    List {
        #[arg(long, conflicts_with_all=["tree","parent","undated","since","until","tag","limit","cursor"])]
        grant: Option<String>,
        #[command(flatten)]
        query: crate::calendar::Calendar,
        #[arg(long)]
        tree: bool,
        #[arg(long)]
        parent: Option<String>,
        #[arg(long, conflicts_with_all = ["since","until"])]
        undated: bool,
    },
    /// Move an entry below another journal entry or back to the root.
    Move {
        id: String,
        #[arg(long, required_unless_present = "root", conflicts_with = "root")]
        parent: Option<String>,
        #[arg(long)]
        root: bool,
    },
    /// Print a journal entry by ID.
    Show {
        id: String,
        #[arg(long)]
        grant: Option<String>,
    },
    /// Edit in your trusted editor, or apply a revision-checked JSON find/replace from stdin.
    Edit {
        id: String,
        #[arg(long, conflicts_with = "undated")]
        date: Option<String>,
        #[arg(long)]
        undated: bool,
        #[arg(long, requires_all = ["replace", "if_revision"], conflicts_with_all = ["date", "undated"])]
        find: bool,
        #[arg(long, requires = "find")]
        replace: bool,
        #[arg(long, requires = "find")]
        if_revision: Option<u64>,
    },
    /// Move a journal entry to the trash.
    Rm { id: String },
    /// List or restore journal entries in the trash.
    Trash {
        #[command(subcommand)]
        action: TrashAction,
    },
    /// Forget an entry’s history by starting a new epoch (CONF-08).
    /// For an account profile, the next sync applies it after the device pulls
    /// all new changes. The entry stays unchanged while `forget-pending`.
    Forget { id: String },
    /// Show local counts and reasons for pending sync items.
    SyncWaiting,
    /// Skip pending changes for one entry while retaining its transitions.
    AbandonWaiting {
        id: String,
        #[arg(long)]
        yes: bool,
    },
    /// Permanently purge a deleted entry (CONF-06). Requires --yes.
    Purge {
        #[arg(long)]
        discard_unapplied: bool,
        id: String,
        #[arg(long)]
        yes: bool,
    },
    /// Show sync notices for conflict copies and deleted entries.
    Notices,
    /// List transitions awaiting review by entry, sequence number and revision.
    SyncReviews,
    /// Resolve one sync review. Keeping a copy syncs all visible
    /// local text, including text forgotten on another device.
    ResolveSyncReview {
        id: String,
        #[arg(long)]
        sequence: u64,
        #[arg(long)]
        revision: u64,
        #[arg(long, value_enum)]
        choice: SyncReviewChoice,
        #[arg(long)]
        yes: bool,
    },
    /// Connect a profile to a sync server account using a recovery code.
    Account {
        #[command(subcommand)]
        action: AccountAction,
    },
    /// Push, pull and apply changes in one sync round. Requires an unlocked agent.
    Sync {
        /// Timer invocation: wait for the next tick if locked or stopped.
        #[arg(long)]
        scheduled: bool,
    },
    /// Pause journal sync for this profile.
    JournalDisable,
    /// Resume journal sync.
    JournalEnable,
    /// Open the contact linked from a test record.
    #[command(hide = true)]
    TestRecordOpenContact {
        id: String,
        #[arg(long)]
        enable: bool,
    },
    /// Add a local test record to exercise module sync.
    TestRecordAdd {
        #[arg(long)]
        contact: Option<String>,
        #[arg(long, default_value = "test-record")]
        module: String,
        date: String,
        #[arg(long)]
        with_file: bool,
    },
    /// Pause test-record sync for this profile.
    TestRecordDisable {
        #[arg(long, default_value = "test-record")]
        module: String,
    },
    /// Check whether the paused test-record module is ready to release local storage.
    TestRecordCheckRelease,
    /// Schedule release of local module storage for the next unlock.
    TestRecordBeginRelease,
    /// Save the receipt and release local files for the paused test-record module.
    TestRecordRelease,
    /// List paused modules or release eligible modules by name or with --all.
    ModulesRelease {
        #[arg(long, conflicts_with = "modules")]
        all: bool,
        #[arg(long,conflicts_with_all=["all","sizes"],requires="modules")]
        sync: bool,
        #[arg(long,conflicts_with_all=["all","modules"])]
        sizes: bool,
        modules: Vec<String>,
    },
    /// Resume test-record sync and restore released entries and files from the server.
    TestRecordEnable {
        #[arg(long, default_value = "test-record")]
        module: String,
    },
    #[command(hide = true)]
    TestRecordShow {
        #[arg(long, default_value = "test-record")]
        module: String,
        id: String,
    },
    #[command(hide = true)]
    TestRecordEdit {
        #[arg(long, default_value = "test-record")]
        module: String,
        id: String,
        #[arg(long)]
        revision: u64,
    },
    /// List account devices and flag those inactive for 180 days (SYNC-12).
    Devices,
    /// Revoke another device and rotate the account master key (CONF-14, KEY-07). Requires --yes.
    Revoke {
        device: String,
        #[arg(long)]
        yes: bool,
    },
    /// Rotate the account master key for all active devices (KEY-07, CONF-13).
    RotateKey,
    /// Manage entry attachments, encrypted locally and uploaded during sync (CONF-12).
    Attachment {
        #[arg(long, value_parser=["finance"])]
        module: Option<String>,
        #[command(subcommand)]
        action: AttachmentAction,
    },
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
enum SyncReviewChoice {
    AcceptRemote,
    KeepCopy,
    /// Keep a copy and report any missing or damaged attachments it skips.
    KeepCopyWithoutUnreadable,
}

#[derive(Subcommand)]
enum AttachmentAction {
    /// Attach a file (up to 5 GB) to an entry and print the attachment ID.
    Add {
        /// Journal entry ID from the list command.
        record: String,
        /// Path to the file to attach.
        file: PathBuf,
        /// MIME type. Defaults to application/octet-stream.
        #[arg(long)]
        mime: Option<String>,
    },
    /// List an entry’s attachments as JSON.
    List { record: String },
    /// Read the new caption from standard input.
    Caption { record: String, attachment: String },
    /// Remove an attachment. Its file is retained until the entry is purged.
    Remove { record: String, attachment: String },
    /// Restore a removed attachment.
    Restore { record: String, attachment: String },
    /// Resolve a conflict between attachment removal and caption changes (CONF-12/CONF-05).
    Review {
        record: String,
        attachment: String,
        #[arg(long, conflicts_with = "restore", required_unless_present = "restore")]
        keep_deleted: bool,
        #[arg(long)]
        restore: bool,
    },
    /// Decrypt an attachment to a new file specified by --out.
    Get {
        record: String,
        attachment: String,
        #[arg(long)]
        out: PathBuf,
    },
}
#[derive(Subcommand)]
enum AccountAction {
    /// Prepare to link an existing offline profile. Enter the recovery code for an existing account.
    Link {
        #[arg(long)]
        server: String,
        #[arg(long)]
        ca: PathBuf,
        #[arg(long)]
        token_file: PathBuf,
        #[arg(long)]
        password_stdin: bool,
        #[arg(long)]
        existing: bool,
        #[arg(long, requires = "existing")]
        code_stdin: bool,
    },
    /// Confirm the recovery code, verify the copy and switch the profile. Select streams after unlocking.
    LinkConfirm {
        #[arg(long)]
        password_stdin: bool,
        #[arg(long)]
        code_stdin: bool,
    },
    /// Take over a registered device using its existing key.
    Takeover {
        #[arg(long)]
        token_file: PathBuf,
    },
    /// Set up the first account profile with a new account master key and a recovery code shown once.
    Create {
        #[arg(long)]
        server: String,
        #[arg(long)]
        ca: PathBuf,
        /// Owner-only file containing the native access token.
        #[arg(long)]
        token_file: PathBuf,
        #[arg(long)]
        headless: bool,
        #[arg(long)]
        password_stdin: bool,
    },
    /// Activate the account by re-entering the recovery code (KEY-05).
    Confirm {
        #[arg(long)]
        code_stdin: bool,
    },
    /// Join an existing account from a new profile using the recovery code.
    Join {
        #[arg(long)]
        server: String,
        #[arg(long)]
        ca: PathBuf,
        #[arg(long)]
        token_file: PathBuf,
        #[arg(long)]
        headless: bool,
        #[arg(long)]
        password_stdin: bool,
        #[arg(long)]
        code_stdin: bool,
    },
}
#[derive(Subcommand)]
enum TrashAction {
    /// List trashed entries and account purge deadlines (Unix seconds).
    List(crate::calendar::Calendar),
    /// Restore a journal entry by ID.
    Restore { id: String },
}

#[derive(Subcommand)]
enum ProfileAction {
    /// Create a local profile.
    Init {
        #[arg(long)]
        headless: bool,
        #[arg(long)]
        password_stdin: bool,
        #[arg(long)]
        recovery_code_fd: Option<i32>,
    },
    /// Confirm the recovery code after unlocking the profile.
    Confirm {
        #[arg(long)]
        code_stdin: bool,
    },
    /// Restore a locked profile with a new device ID, peer ID and OS marker.
    Restore {
        #[arg(long)]
        password_stdin: bool,
        #[arg(long)]
        code_stdin: bool,
    },
    /// Verify the recovery code for an unlocked profile without changing it.
    VerifyRecovery {
        #[arg(long)]
        code_stdin: bool,
    },
    /// Add local recovery to an unlocked profile or replace a lost offline code.
    AddRecovery {
        #[arg(long)]
        code_stdin: bool,
        #[arg(long, conflicts_with = "code_stdin")]
        recovery_code_fd: Option<i32>,
    },
}
#[derive(Subcommand)]
enum AgentAction {
    /// Start the local agent in the background.
    Start {
        #[arg(long, default_value_t = 900)]
        timeout_seconds: u64,
    },
    #[command(hide = true)]
    Run {
        #[arg(long, default_value_t = 900)]
        timeout_seconds: u64,
    },
    /// Stop the local agent.
    Stop,
}
fn home() -> Result<PathBuf> {
    std::env::var_os("HOME").map(PathBuf::from).ok_or("E_HOME")
}
fn paths(a: &Args) -> Result<Paths> {
    let data = if let Some(p) = &a.data_dir {
        p.clone()
    } else {
        std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .map_or_else(|| home().map(|p| p.join(".local/share")), Ok)?
            .join("privatale")
    };
    let vault = if let Some(p) = &a.key_dir {
        p.clone()
    } else {
        std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .map_or_else(|| home().map(|p| p.join(".config")), Ok)?
            .join("privatale-keys")
    };
    let runtime = if let Some(p) = &a.runtime_dir {
        p.clone()
    } else {
        std::env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .unwrap_or(PathBuf::from("/dev/shm"))
            .join(format!("privatale-{}", secure::uid()))
    };
    let mut p = Paths {
        data,
        vault,
        runtime,
        profile: a.profile.clone().unwrap_or_else(|| "default".into()),
    };
    if matches!(
        a.command,
        Action::Mcp {
            action: access::Action::Serve { .. }
        }
    ) {
        p.validate_name()?;
        p.runtime = privatale_sync::secure::existing_directory(&p.runtime)?;
        secure::tmpfs(&p.runtime)?;
        return Ok(p);
    }
    if matches!(
        a.command,
        Action::Doctor { .. }
            | Action::Sync { scheduled: true }
            | Action::Restore { .. }
            | Action::Backup {
                action: backup::Action::Worker {
                    operation: backup::Operation::Preview | backup::Operation::Restore,
                    ..
                }
            }
    ) {
        p.validate_name()?;
    } else {
        p.prepare()?;
    }
    Ok(p)
}
pub fn run() -> Result<()> {
    run_parsed(Args::try_parse(), false)
}

pub fn run_contacts() -> Result<()> {
    use clap::{CommandFactory, FromArgMatches};
    let shared = Args::command();
    let commands = shared
        .get_subcommands()
        .filter(|cmd| {
            matches!(
                cmd.get_name(),
                "agent" | "account" | "unlock" | "lock" | "status" | "contacts" | "sync"
            )
        })
        .cloned();
    let parsed = clap::Command::new("privatecon")
        .version(env!("CARGO_PKG_VERSION"))
        .about("Linux contacts client")
        .subcommand_required(true)
        .args(shared.get_arguments().cloned())
        .subcommands(commands)
        .try_get_matches()
        .and_then(|matches| Args::from_arg_matches(&matches));
    run_parsed(parsed, true)
}

fn run_parsed(parsed: std::result::Result<Args, clap::Error>, contacts_only: bool) -> Result<()> {
    let mut a = match parsed {
        Ok(a) => a,
        Err(e) => {
            if matches!(
                e.kind(),
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
            ) {
                e.print().safe("E_OUTPUT")?;
                return Ok(());
            }
            return Err("E_USAGE");
        }
    };
    if let Action::Show { id, grant: None } = &mut a.command {
        if id.contains('/') {
            let doc = id
                .parse::<privatale_core::references::Document>()
                .safe("E_ID")?;
            if doc.module() != privatale_core::stream_v1::JOURNAL {
                eprintln!(
                    "Use the {} module command for this reference.",
                    doc.module()
                );
                return Err("E_MODULE_COMMAND");
            }
            *id = crate::hex(&doc.id());
        } else {
            crate::id(id)?;
        }
    }
    let fmt = Format::new(&a)?;
    if let Action::Export {
        yes,
        destination,
        module,
        ..
    } = &a.command
    {
        if !yes {
            eprintln!("Export writes decrypted profile data. Confirm with --yes.");
            return Err("E_CONFIRM");
        }
        if !fmt.json
            || module.as_deref().is_some_and(|label| {
                label != privatale_core::stream_v1::JOURNAL
                    && !privatale_core::export_json::modules::LABELS.contains(&label)
            })
        {
            return Err("E_USAGE");
        }
        if std::fs::symlink_metadata(destination).is_ok() {
            return Err("E_EXISTS");
        }
    }
    secure::harden()?;
    // These offline commands never prepare directories or connect to an agent.
    match &a.command {
        Action::Backup {
            action: backup::Action::Info { file, code_stdin },
        } => {
            return if *code_stdin {
                backup::protected(&fmt, file, backup::Operation::Info, None, false, false)
            } else {
                backup::inspect(&fmt, file, None, None, false, false)
            };
        }
        Action::Backup {
            action: backup::Action::Verify { file, .. },
        } => {
            return backup::protected(&fmt, file, backup::Operation::Verify, None, false, false);
        }
        Action::Restore {
            file,
            dry_run,
            headless,
            password_stdin,
            ..
        } => {
            if a.profile.is_none() {
                return Err("E_USAGE");
            }
            let operation = if *dry_run {
                backup::Operation::Preview
            } else {
                backup::Operation::Restore
            };
            return backup::protected(
                &fmt,
                file,
                operation,
                Some(&paths(&a)?),
                *headless,
                *password_stdin,
            );
        }
        Action::Backup {
            action:
                backup::Action::Worker {
                    file,
                    operation,
                    headless,
                    password_stdin,
                },
        } => {
            let target = if matches!(
                operation,
                backup::Operation::Preview | backup::Operation::Restore
            ) {
                if a.profile.is_none() {
                    return Err("E_USAGE");
                }
                Some(paths(&a)?)
            } else {
                None
            };
            return backup::inspect(
                &fmt,
                file,
                Some(*operation),
                target.as_ref(),
                *headless,
                *password_stdin,
            );
        }
        Action::Backup { .. } => {}
        _ => agent::signals()?,
    }
    let p = paths(&a)?;
    match a.command {
        Action::Mcp { action } => access::manage(&p, action, a.json),
        Action::Search {
            grant: Some(grant),
            reason_fd: Some(fd),
            ..
        } => access::scoped(
            &p,
            &grant,
            "find",
            None,
            Some(input()?.trim_end().to_owned()),
            Some(fd),
            a.json,
        ),
        Action::List {
            grant: Some(grant), ..
        } => access::scoped(&p, &grant, "find", None, None, None, a.json),
        Action::Show {
            id,
            grant: Some(grant),
        } => access::scoped(&p, &grant, "read", Some(id), None, None, a.json),
        Action::Backup {
            action:
                backup::Action::Create {
                    out,
                    no_attachments,
                    allow_missing,
                },
        } => backup::create(&fmt, &p, &out, no_attachments, allow_missing),
        Action::Backup {
            action:
                backup::Action::Info { .. }
                | backup::Action::Worker { .. }
                | backup::Action::Verify { .. },
        }
        | Action::Restore { .. } => unreachable!("handled above"),
        Action::Profile {
            action:
                ProfileAction::Init {
                    headless,
                    password_stdin,
                    recovery_code_fd,
                },
        } => {
            let mut sink = recovery_sink(recovery_code_fd)?;
            let pass = if headless {
                password(password_stdin)?
            } else {
                if password_stdin {
                    return Err("E_BACKEND");
                }
                Zeroizing::new(String::new())
            };
            if headless && !password_stdin {
                let second = password(false)?;
                if *second != *pass {
                    return Err("E_PASSWORD_MISMATCH");
                }
            }
            start(&p, 900)?;
            let mut r = Request::new("init");
            r.headless = headless;
            r.password = pass.to_string();
            let reply = request(&p, r)?;
            check(&reply)?;
            let warning = "Save the recovery code now. Losing the code and access to all devices means losing your data. Unlock and run `privatale profile confirm`.";
            if recovery_code_fd.is_none() {
                writeln!(sink, "{warning}").safe("E_OUTPUT")?;
            } else {
                eprintln!("{warning}");
            }
            writeln!(sink, "{}", reply.body).safe("E_OUTPUT")?;
            fmt.emit(Reply::success("created".into()), true)
        }
        Action::Profile {
            action: ProfileAction::Confirm { code_stdin },
        } => {
            let mut r = Request::new("profile-confirm");
            r.code = secret(code_stdin, "Recovery code: ")?.to_string();
            fmt.emit(request(&p, r)?, true)
        }
        Action::Profile {
            action: ProfileAction::VerifyRecovery { code_stdin },
        } => {
            let mut r = Request::new("profile-verify-recovery");
            r.code = secret(code_stdin, "Recovery code: ")?.to_string();
            fmt.emit(request(&p, r)?, true)
        }
        Action::Profile {
            action:
                ProfileAction::AddRecovery {
                    code_stdin,
                    recovery_code_fd,
                },
        } => {
            let account = agent::link::effective(&p)?
                .root()
                .join("account.pte")
                .try_exists()
                .safe("E_FILE")?;
            let mut r = Request::new("profile-add-recovery");
            if account {
                if recovery_code_fd.is_some() {
                    return Err("E_BACKEND");
                }
                r.code = secret(code_stdin, "Account recovery code: ")?.to_string();
            } else {
                if code_stdin {
                    return Err("E_BACKEND");
                }
                let mut sink = recovery_sink(recovery_code_fd)?;
                let raw = Zeroizing::new(crate::random::<32>()?);
                let code = crate::account::format_code(&raw);
                let warning = "Save the new recovery code now. It takes effect after the command succeeds. Old backups still require their original code.";
                if recovery_code_fd.is_some() {
                    eprintln!("{warning}");
                } else {
                    writeln!(sink, "{warning}").safe("E_OUTPUT")?;
                }
                writeln!(sink, "{}", code.as_str()).safe("E_OUTPUT")?;
                sink.flush().safe("E_OUTPUT")?;
                r.code = code.to_string();
            }
            fmt.emit(request(&p, r)?, true)
        }
        Action::Profile {
            action:
                ProfileAction::Restore {
                    password_stdin,
                    code_stdin,
                },
        } => {
            let c = Config::read(&agent::link::effective(&p)?)?;
            let pass = if code_stdin {
                new_password(c.headless, password_stdin)?
            } else if c.headless {
                password(password_stdin)?
            } else {
                if password_stdin {
                    return Err("E_BACKEND");
                }
                Zeroizing::new(String::new())
            };
            let mut r = Request::new(if code_stdin {
                "restore-with-code"
            } else {
                "restore"
            });
            r.password = pass.to_string();
            if code_stdin {
                r.code = secret(true, "Recovery code: ")?.to_string();
            }
            start(&p, 900)?;
            fmt.emit(request(&p, r)?, true)
        }
        Action::Agent {
            action: AgentAction::Run { timeout_seconds },
        } => agent::serve(&p, Duration::from_secs(timeout_seconds)),
        Action::Agent {
            action: AgentAction::Start { timeout_seconds },
        } => {
            start(&p, timeout_seconds)?;
            fmt.emit(Reply::success("running".into()), true)
        }
        Action::Agent {
            action: AgentAction::Stop,
        } => fmt.emit(request(&p, Request::new("stop"))?, true),
        Action::Unlock { password_stdin } => {
            let c = Config::read(&agent::link::effective(&p)?)?;
            start(&p, 900)?;
            let mut r = Request::new("unlock");
            if c.headless {
                r.password = password(password_stdin)?.to_string();
            } else if password_stdin {
                return Err("E_BACKEND");
            }
            fmt.emit(request(&p, r)?, true)
        }
        Action::Account {
            action:
                AccountAction::Link {
                    server,
                    ca,
                    token_file,
                    password_stdin,
                    existing,
                    code_stdin,
                },
        } => {
            let mut r = account_request("account-link", &server, &ca, &token_file)?;
            if crate::profile::Config::read(&agent::link::effective(&p)?)?.headless {
                r.password = secret(password_stdin, "Password: ")?.to_string();
            }
            if existing {
                r.code = secret(code_stdin, "Recovery code: ")?.to_string();
            }
            start(&p, 900)?;
            fmt.emit(request(&p, r)?, true)
        }
        Action::Account {
            action:
                AccountAction::LinkConfirm {
                    password_stdin,
                    code_stdin,
                },
        } => {
            let mut r = Request::new("account-link-confirm");
            if crate::profile::Config::read(&agent::link::effective(&p)?)?.headless {
                r.password = secret(password_stdin, "Password: ")?.to_string();
            }
            r.code = secret(code_stdin, "Recovery code: ")?.to_string();
            start(&p, 900)?;
            let reply = request(&p, r)?;
            if check(&reply).is_ok() {
                eprintln!(
                    "The account recovery code now protects this profile. Old backups still require their original code."
                );
            }
            fmt.emit(reply, true)
        }
        Action::Account {
            action: AccountAction::Takeover { token_file },
        } => {
            let mut r = Request::new("account-takeover");
            let bytes = zeroize::Zeroizing::new(secure::read(&token_file)?);
            let t = std::str::from_utf8(&bytes).safe("E_TOKEN_FILE")?.trim();
            if t.is_empty() || t.len() > 4096 || !t.bytes().all(|b| b.is_ascii_graphic()) {
                return Err("E_TOKEN_FILE");
            }
            r.token = t.into();
            fmt.emit(request(&p, r)?, true)
        }
        Action::Account {
            action:
                AccountAction::Create {
                    server,
                    ca,
                    token_file,
                    headless,
                    password_stdin,
                },
        } => {
            let pass = new_password(headless, password_stdin)?;
            let mut r = account_request("account-create", &server, &ca, &token_file)?;
            r.headless = headless;
            r.password = pass.to_string();
            start(&p, 900)?;
            let reply = request(&p, r)?;
            check(&reply)?;
            eprintln!(
                "Save the recovery code now. It is shown only once. You will lose access to your data if you lose both the code and access to every device. Run `privatale account confirm` to activate the account."
            );
            fmt.emit(reply, true)
        }
        Action::Account {
            action: AccountAction::Confirm { code_stdin },
        } => {
            let mut r = Request::new("account-confirm");
            r.code = secret(code_stdin, "Recovery code: ")?.to_string();
            fmt.emit(request(&p, r)?, true)
        }
        Action::Account {
            action:
                AccountAction::Join {
                    server,
                    ca,
                    token_file,
                    headless,
                    password_stdin,
                    code_stdin,
                },
        } => {
            let pass = new_password(headless, password_stdin)?;
            let mut r = account_request("account-join", &server, &ca, &token_file)?;
            r.headless = headless;
            r.password = pass.to_string();
            r.code = secret(code_stdin, "Recovery code: ")?.to_string();
            start(&p, 900)?;
            fmt.emit(request(&p, r)?, true)
        }
        Action::Tags { action } => {
            use crate::agent::tags::Command;
            let mut r = Request::new("tags");
            if matches!(action, Command::Create { .. } | Command::Rename { .. }) {
                r.body = input()?.trim_end_matches(['\r', '\n']).to_owned();
            }
            r.choice = serde_json::to_string(&action).safe("E_PROTOCOL")?;
            let reply = request(&p, r)?;
            if matches!(action, Command::Show { .. }) && !fmt.json {
                check(&reply)?;
                let tag: serde_json::Value =
                    serde_json::from_str(&reply.body).safe("E_PROTOCOL")?;
                if tag["status"] == "unknown" {
                    return output("Unknown tag\n");
                }
            }
            fmt.emit(reply, true)
        }
        Action::Contacts {
            action,
            show_sensitive,
        } => {
            use crate::agent::contacts::Command;
            let mut r = Request::new("contacts");
            if show_sensitive && !matches!(action, Command::Show { .. } | Command::List(_)) {
                return Err("E_USAGE");
            }
            r.show_sensitive = show_sensitive;
            if matches!(&action, Command::Create | Command::Set { .. }) {
                r.body = input()?.trim_end_matches(['\r', '\n']).to_owned();
            }
            if !matches!(&action, Command::Show { .. } | Command::List(_)) {
                warn_test_record("contacts");
            }
            r.date = today()?;
            r.choice = serde_json::to_string(&action).safe("E_PROTOCOL")?;
            if let Command::Restore { id } = &action {
                crate::id(id)?;
                let mut show = Request::new("contacts-restore-revision");
                show.choice = r.choice.clone();
                let current = request(&p, show)?;
                check(&current)?;
                r.revision = current.revision;
            }
            fmt.emit(request(&p, r)?, true)
        }
        Action::Finance {
            action,
            date,
            tag,
            show_sensitive,
        } => {
            use crate::finance::Command;
            if (date.is_some() || tag.is_some())
                && !matches!(
                    action,
                    Command::Account { .. }
                        | Command::Income { .. }
                        | Command::Expense { .. }
                        | Command::Transfer { .. }
                )
            {
                return Err("E_USAGE");
            }
            let mut r = Request::new("finance");
            if show_sensitive
                && !matches!(
                    action,
                    Command::Show { .. } | Command::List(_) | Command::Balance { .. }
                )
            {
                return Err("E_USAGE");
            }
            r.show_sensitive = show_sensitive;
            r.choice = tag.unwrap_or_default();
            r.date = match date {
                Some(d) => d,
                None => today()?,
            };
            r.body = serde_json::to_string(&action).safe("E_PROTOCOL")?;
            if !matches!(
                action,
                crate::finance::Command::Show { .. }
                    | crate::finance::Command::Balance { .. }
                    | crate::finance::Command::List(_)
            ) {
                warn_test_record("finance");
            }
            fmt.emit(request(&p, r)?, true)
        }
        Action::TestRecordOpenContact { id, enable } => {
            let mut r = Request::new("test-record-open-contact");
            r.id = id;
            let probe = || {
                let mut q = Request::new("test-record-open-contact");
                q.id = r.id.clone();
                request(&p, q)
            };
            let mut reply = probe()?;
            check(&reply)?;
            let current: serde_json::Value =
                serde_json::from_str(&reply.body).safe("E_PROTOCOL")?;
            if enable && matches!(current["status"].as_str(), Some("disabled" | "not-enabled")) {
                warn_test_record("contacts");
                let mut select = Request::new("contacts");
                select.choice = serde_json::to_string(&crate::agent::contacts::Command::Enable)
                    .safe("E_PROTOCOL")?;
                check(&request(&p, select)?)?;
                let mut sync = Request::new("sync");
                sync.choice = "contacts".into();
                check(&request(&p, sync)?)?;
                reply = request(&p, r)?;
            }
            fmt.emit(reply, true)
        }
        Action::TestRecordAdd {
            contact,
            module,
            date,
            with_file,
        } => {
            warn_test_record(&module);
            let mut r = Request::new(if with_file {
                "test-record-add-with-file"
            } else {
                "test-record-add"
            });
            r.date = date;
            if let Some(id) = contact {
                crate::id(&id)?;
                r.choice = id;
            }
            r.module = module;
            fmt.emit(request(&p, r)?, true)
        }
        Action::ModulesRelease {
            all,
            sync,
            sizes,
            modules,
        } => {
            let mut r = Request::new("modules-release");
            r.choice = if sync {
                if modules.len() != 1 {
                    return Err("E_USAGE");
                }
                "sync-one"
            } else if sizes {
                "sizes"
            } else if all {
                "all"
            } else if modules.is_empty() {
                "list"
            } else {
                "selected"
            }
            .into();
            r.body = serde_json::to_string(&modules).safe("E_PROTOCOL")?;
            fmt.emit(request(&p, r)?, true)
        }
        Action::TestRecordRelease => {
            fmt.emit(request(&p, Request::new("test-record-release"))?, true)
        }
        Action::TestRecordBeginRelease => fmt.emit(
            request(&p, Request::new("test-record-begin-release"))?,
            true,
        ),
        Action::TestRecordCheckRelease => fmt.emit(
            request(&p, Request::new("test-record-check-release"))?,
            true,
        ),
        Action::TestRecordEnable { module } => {
            let mut r = Request::new("test-record-enable");
            r.module = module;
            fmt.emit(request(&p, r)?, true)
        }
        Action::JournalDisable => fmt.emit(request(&p, Request::new("journal-disable"))?, true),
        Action::JournalEnable => fmt.emit(request(&p, Request::new("journal-enable"))?, true),
        Action::TestRecordDisable { module } => {
            let mut r = Request::new("test-record-disable");
            r.module = module;
            fmt.emit(request(&p, r)?, true)
        }
        Action::TestRecordShow { module, id } => {
            crate::id(&id)?;
            let mut r = Request::new("test-record-show");
            r.id = id;
            r.module = module;
            fmt.emit(request(&p, r)?, true)
        }
        Action::TestRecordEdit {
            module,
            id,
            revision,
        } => {
            crate::id(&id)?;
            warn_test_record(&module);
            let mut r = Request::new("test-record-edit");
            r.id = id;
            r.revision = Some(revision);
            r.body = input()?.to_string();
            r.module = module;
            fmt.emit(request(&p, r)?, true)
        }
        Action::Sync { scheduled } => {
            use std::os::fd::AsFd;
            if scheduled {
                if !p.runtime.try_exists().safe("E_PATH")? {
                    return output("waiting\n");
                }
                privatale_sync::secure::existing_directory(&p.runtime)?;
                secure::tmpfs(&p.runtime)?;
                if !p.socket().try_exists().safe("E_PATH")? {
                    return output("waiting\n");
                }
            }
            let lease = match secure::Lease::take(&p.sync_lock()) {
                Ok(lease) => lease,
                Err("E_BUSY") => return fmt.emit(Reply::success("running".into()), true),
                Err(code) => return Err(code),
            };
            let target = crate::agent::link::effective(&p)?;
            for module in privatale_core::stream_v1::modules() {
                if (!contacts_only || module == privatale_core::stream_v1::CONTACTS)
                    && target.root().join("modules").join(module).exists()
                {
                    warn_test_record(module);
                }
            }
            let mut r = Request::new("sync");
            if contacts_only {
                r.choice = "contacts".into();
            }
            if scheduled {
                r.op = "scheduled-sync".into();
            }
            fmt.emit(agent::call_with_fd(&p, &r, lease.file.as_fd())?, true)
        }
        Action::Lock => fmt.emit(request(&p, Request::new("lock"))?, true),
        Action::Doctor {
            deep,
            log,
            preview,
            export,
            confirm,
        } => {
            use privatale_sync::secure::existing_directory;
            if deep {
                let report = match request(&p, Request::new("doctor-deep")) {
                    Ok(mut reply) => {
                        check(&reply)?;
                        std::mem::take(&mut reply.body)
                    }
                    Err("E_AGENT_UNAVAILABLE") => {
                        serde_json::json!({"status":"unchecked"}).to_string()
                    }
                    Err(code) => return Err(code),
                };
                return output(&format!("{report}\n"));
            }
            let runtime = existing_directory(&p.runtime);
            if preview || export.is_some() {
                runtime?;
                secure::tmpfs(&p.runtime)?;
                let reply = request(&p, Request::new("doctor-preview"))?;
                check(&reply)?;
                if reply.body.len() > 4096 {
                    return Err("E_LIMIT");
                }
                let digest = crate::hex(&privatale_core::sha256(reply.body.as_bytes()));
                if let Some(path) = export {
                    if confirm.as_deref() != Some(&digest) {
                        return Err("E_STALE_REVISION");
                    }
                    secure::create(&path, reply.body.as_bytes())?;
                    return Ok(());
                }
                return output(&format!("{}\n{}\n", reply.body, digest));
            }
            let mut report = serde_json::json!({
                "launcherMemlock":secure::inspect_memlock(),
                "runtime":runtime.as_ref().err().copied().unwrap_or("ok"),
                "tmpfs":"unchecked","agent":"unchecked","agentMemlock":"unchecked","keyStore":"unchecked",
                "sqlcipher":"unchecked","schema":"unchecked","journalQueued":null,"log":"skipped"
            });
            report["profile"] = agent::link::effective(&p)
                .and_then(|target| {
                    existing_directory(&target.root())?;
                    privatale_sync::secure::inspect_file(&target.config())
                })
                .err()
                .unwrap_or("ok")
                .into();
            report["vaultDirectory"] = existing_directory(&p.vault).err().unwrap_or("ok").into();
            report["vaultFile"] = if report["vaultDirectory"] == "ok" {
                privatale_sync::secure::inspect_file(&p.vault_file())
                    .err()
                    .unwrap_or("ok")
            } else {
                "unchecked"
            }
            .into();
            if runtime.is_ok() {
                let mount = secure::tmpfs(&p.runtime);
                report["tmpfs"] = mount.err().unwrap_or("ok").into();
                if mount.is_ok() {
                    let mut query = Request::new("doctor");
                    if log {
                        query.choice = "log".into()
                    }
                    match request(&p, query) {
                        Ok(reply) if reply.ok => {
                            let result: serde_json::Value =
                                serde_json::from_str(&reply.body).safe("E_PROTOCOL")?;
                            for (k, v) in result.as_object().ok_or("E_PROTOCOL")? {
                                report[k] = v.clone();
                            }
                        }
                        Err(code) => report["agent"] = code.into(),
                        _ => report["agent"] = "E_PROTOCOL".into(),
                    }
                }
            }
            if report["migrationBackup"].is_null() {
                report["migrationBackup"] = if report["profile"] == "ok" {
                    match crate::agent::link::effective(&p) {
                        Ok(target) => profile::migration_backup_status(Some(&target)),
                        Err(_) => serde_json::json!({"status":"E_MIGRATION_BACKUP"}),
                    }
                } else {
                    profile::migration_backup_status(None)
                };
            }
            let mut hints = std::collections::BTreeSet::new();
            if report["migrationBackup"]["status"] == "E_MIGRATION_BACKUP"
                && let (_, Some(hint)) = diagnostic("E_MIGRATION_BACKUP")
            {
                hints.insert(hint);
            }
            for code in report
                .as_object()
                .ok_or("E_PROTOCOL")?
                .values()
                .filter_map(|v| v.as_str())
            {
                if let Some(hint) = match code {
                    "E_PATH" | "E_FILE" => {
                        Some("Check the profile selection and the existing profile files.")
                    }
                    "E_PERMISSIONS" => {
                        Some("Check owner, private directory mode 0700 and file mode 0600.")
                    }
                    "E_MEMLOCK_LIMIT" => Some(
                        "Inspect the service journal for 205/LIMITS and its service-specific 64 MiB limit.",
                    ),
                    "E_TMPFS" => Some("Use a private directory on the runtime tmpfs."),
                    "E_AGENT_UNAVAILABLE" | "E_SOCKET" => {
                        Some("Check the foreground agent or its service journal.")
                    }
                    "E_SECRET_SERVICE" => Some("Check the session keyring and session bus."),
                    "locked" => Some("Unlock interactively to inspect the protected store."),
                    "E_SQLCIPHER" => Some(
                        "Check the SQLCipher build and its memory, temp-store and secure-delete settings.",
                    ),
                    "E_SCHEMA" => Some(
                        "Check the installed client version and the database pair before opening it.",
                    ),
                    _ => None,
                } {
                    hints.insert(hint);
                }
            }
            report["hints"] = serde_json::json!(hints);
            output(&format!("{report}\n"))
        }
        Action::Status => fmt.emit(
            request(
                &p,
                Request::new(if fmt.json { "status-json" } else { "status" }),
            )?,
            true,
        ),
        Action::Search {
            query, grant: None, ..
        } => {
            let mut r = Request::new("search");
            let input = input()?;
            if query {
                r.choice = "query".into();
                let text = input
                    .strip_suffix("\r\n")
                    .or_else(|| input.strip_suffix('\n'))
                    .unwrap_or(&input);
                if let Err(error) = privatale_core::documents::query::Query::parse(text) {
                    eprintln!("E_QUERY {:?} at byte {}", error.kind, error.position);
                    return Err("E_QUERY");
                }
                r.body = text.to_owned();
            } else {
                r.body = input.trim().to_owned();
                if r.body.is_empty() || r.body.len() > 1024 || r.body.chars().any(char::is_control)
                {
                    return Err("E_USAGE");
                }
            }
            fmt.emit(request(&p, r)?, true)
        }
        Action::Search { .. } => Err("E_USAGE"),
        Action::List {
            grant: None,
            mut query,
            undated,
            tree,
            parent,
        } => {
            query.tree = tree;
            query.parent = parent;
            query.undated = undated;
            let legacy = !tree
                && query.parent.is_none()
                && !undated
                && query.since.is_none()
                && query.until.is_none()
                && query.limit.is_none()
                && query.tag.is_none()
                && query.cursor.is_none()
                && !a.json
                && !std::io::stdout().is_terminal();
            let page = |query: &crate::calendar::Calendar| -> Result<Reply> {
                let mut r = Request::new("calendar");
                r.body = serde_json::to_string(query).safe("E_PROTOCOL")?;
                request(&p, r)
            };
            if !legacy {
                return fmt.emit(page(&query)?, true);
            }
            // Existing unformatted pipe consumers expect one complete metadata array.
            query.limit = Some(1000);
            let mut items = Vec::new();
            loop {
                let response = page(&query)?;
                check(&response)?;
                let mut result: serde_json::Value =
                    serde_json::from_str(&response.body).safe("E_PROTOCOL")?;
                items.append(result["items"].as_array_mut().ok_or("E_PROTOCOL")?);
                query.cursor = result["nextCursor"].as_str().map(str::to_owned);
                if query.cursor.is_none() {
                    break;
                }
            }
            output(&format!("{}\n", serde_json::Value::Array(items)))
        }
        Action::Export {
            destination,
            yes: _,
            attachments,
            single_file,
            include_sensitive,
            since,
            until,
            tag,
            module,
        } => {
            use std::os::{fd::AsFd, unix::fs::DirBuilderExt};
            let options = agent::export::Options {
                include_sensitive,
                attachments,
                single_file,
                filters: privatale_core::export_json::writer::Filters {
                    since,
                    until,
                    tag,
                    module,
                },
            };
            options.filters.validate().safe("E_USAGE")?;
            let mut r = Request::new("export-json");
            r.body = serde_json::to_string(&options).safe("E_PROTOCOL")?;
            if single_file {
                let output = NewOutput::open(&destination)?;
                check(&agent::call_with_fd(&p, &r, output.file.as_fd())?)?;
                output.publish()?;
                output.parent.sync_all().safe("E_OUTPUT")?;
            } else {
                std::fs::DirBuilder::new()
                    .mode(0o700)
                    .create(&destination)
                    .map_err(|e| {
                        if e.kind() == std::io::ErrorKind::AlreadyExists {
                            "E_EXISTS"
                        } else {
                            "E_OUTPUT"
                        }
                    })?;
                let dir = OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
                    .open(&destination)
                    .safe("E_OUTPUT")?;
                if let Err(e) = agent::call_with_fd(&p, &r, dir.as_fd()).and_then(|r| check(&r)) {
                    let _ = std::fs::remove_dir(&destination);
                    return Err(e);
                }
            }
            fmt.emit(Reply::success("saved".into()), true)
        }
        Action::Show { id, grant: None } => {
            if fmt.json {
                let mut r = Request::new("show-json");
                r.id = id;
                r.choice = fmt.fields.join(",");
                return fmt.emit(request(&p, r)?, true);
            }
            let terminal = std::io::stdout().is_terminal();
            let mut r = Request::new(if terminal { "view" } else { "show" });
            r.id = id;
            let reply = request(&p, r)?;
            check(&reply)?;
            if terminal {
                output(&terminal_text(&reply.body))
            } else {
                fmt.emit(reply, false)
            }
        }
        Action::Add {
            date,
            tag,
            undated,
            parent,
        } => {
            let body = input()?;
            add(
                &fmt,
                &p,
                &body,
                date.or_else(|| undated.then(String::new)),
                tag,
                parent,
            )
        }
        Action::New {
            date,
            tag,
            undated,
            parent,
        } => {
            let mut begin = Request::new("begin-new");
            begin.parent.clone_from(&parent);
            check(&request(&p, begin)?)?;
            let body = editor(&p, "")?;
            add(
                &fmt,
                &p,
                &body,
                date.or_else(|| undated.then(String::new)),
                tag,
                parent,
            )
        }
        Action::Edit {
            id,
            date,
            undated,
            find,
            if_revision,
            ..
        } => {
            if find {
                crate::id(&id)?;
                let mut r = Request::new("edit-replace");
                r.id = id;
                r.revision = if_revision;
                r.body = input()?.to_string();
                return fmt.emit(request(&p, r)?, true);
            }
            if let Some(value) = date.or_else(|| undated.then(String::new)) {
                return revised_with(&fmt, &p, "", "edit-date", id, |r| r.date = value);
            }
            crate::id(&id)?;
            let mut show = Request::new("begin-edit");
            show.id = id.clone();
            let current = request(&p, show)?;
            check(&current)?;
            let edited = editor(&p, &current.body)?;
            let mut update = Request::new("edit");
            update.id = id;
            update.body = edited.to_string();
            update.revision = current.revision;
            fmt.emit(request(&p, update)?, true)
        }
        Action::Move { id, parent, .. } => {
            revised_with(&fmt, &p, "", "move", id, |r| r.parent = parent)
        }
        Action::Rm { id } => revised(&fmt, &p, "rm", id),
        Action::Trash {
            action: TrashAction::List(query),
        } => {
            let mut r = Request::new("trash-list");
            r.body = serde_json::to_string(&query).safe("E_PROTOCOL")?;
            fmt.emit(request(&p, r)?, true)
        }
        Action::Trash {
            action: TrashAction::Restore { id },
        } => revised(&fmt, &p, "trash-restore", id),
        Action::Forget { id } => revised(&fmt, &p, "forget", id),
        Action::SyncWaiting => fmt.emit(request(&p, Request::new("sync-waiting"))?, true),
        Action::AbandonWaiting { id, yes } => {
            if !yes {
                return Err("E_CONFIRM_REQUIRED");
            }
            let mut r = Request::new("abandon-waiting");
            r.id = id;
            fmt.emit(request(&p, r)?, true)
        }
        Action::Purge {
            id,
            yes,
            discard_unapplied,
        } => {
            if !yes {
                return Err("E_CONFIRM_REQUIRED");
            }
            revised(
                &fmt,
                &p,
                if discard_unapplied {
                    "purge-discard-unapplied"
                } else {
                    "purge"
                },
                id,
            )
        }
        Action::Notices => fmt.emit(request(&p, Request::new("notices"))?, true),
        Action::SyncReviews => fmt.emit(request(&p, Request::new("sync-reviews"))?, true),
        Action::ResolveSyncReview {
            id,
            sequence,
            revision,
            choice,
            yes,
        } => {
            if !yes {
                return Err("E_CONFIRM_REQUIRED");
            }
            crate::id(&id)?;
            let mut r = Request::new("resolve-sync-review");
            r.id = id;
            r.sequence = Some(sequence);
            r.revision = Some(revision);
            r.choice = match choice {
                SyncReviewChoice::AcceptRemote => "accept-remote",
                SyncReviewChoice::KeepCopy => "keep-copy",
                SyncReviewChoice::KeepCopyWithoutUnreadable => "keep-copy-without-unreadable",
            }
            .into();
            fmt.emit(request(&p, r)?, true)
        }
        Action::Devices => fmt.emit(request(&p, Request::new("devices"))?, true),
        Action::Revoke { device, yes } => {
            if !yes {
                return Err("E_CONFIRM_REQUIRED");
            }
            crate::sync_v1::wire::parse_uuid(&device).map_err(|_| "E_DEVICE_ID")?;
            let mut r = Request::new("revoke");
            r.id = device;
            fmt.emit(request(&p, r)?, true)
        }
        Action::RotateKey => fmt.emit(request(&p, Request::new("rotate"))?, true),
        Action::Attachment { action, module } => {
            attachment(&fmt, &p, action, module.as_deref().unwrap_or(""))
        }
    }
}
fn attachment(fmt: &Format, p: &Paths, action: AttachmentAction, module: &str) -> Result<()> {
    if !module.is_empty()
        && !matches!(
            action,
            AttachmentAction::List { .. } | AttachmentAction::Get { .. }
        )
    {
        warn_test_record(module);
    }
    match action {
        AttachmentAction::Add { record, file, mime } => {
            crate::id(&record)?;
            // The CLI opens the file; the agent only reads the descriptor.
            let f = File::open(&file).safe("E_FILE")?;
            if !f.metadata().safe("E_FILE")?.is_file() {
                return Err("E_FILE");
            }
            let mut show = Request::new(if module.is_empty() {
                "revision"
            } else {
                "attachment-revision"
            });
            show.module = module.into();
            show.id = record.clone();
            let current = request(p, show)?;
            check(&current)?;
            let mut r = Request::new("attachment-add");
            r.module = module.into();
            r.id = record;
            r.body = file
                .file_name()
                .and_then(|s| privatale_core::documents::attachment_file_name(&s.to_string_lossy()))
                .unwrap_or_default();
            r.mime = mime.unwrap_or_default();
            r.revision = current.revision;
            use std::os::fd::AsFd;
            fmt.emit(agent::call_with_fd(p, &r, f.as_fd())?, true)
        }
        AttachmentAction::List { record } => {
            crate::id(&record)?;
            let mut r = Request::new("attachment-list");
            r.module = module.into();
            r.id = record;
            fmt.emit(request(p, r)?, true)
        }
        AttachmentAction::Caption { record, attachment } => {
            let caption = input()?;
            revised_with(fmt, p, module, "attachment-caption", record, |r| {
                r.attachment = attachment;
                r.body = caption.to_string();
            })
        }
        AttachmentAction::Remove { record, attachment } => {
            revised_with(fmt, p, module, "attachment-remove", record, |r| {
                r.attachment = attachment
            })
        }
        AttachmentAction::Restore { record, attachment } => {
            revised_with(fmt, p, module, "attachment-restore", record, |r| {
                r.attachment = attachment
            })
        }
        AttachmentAction::Review {
            record,
            attachment,
            keep_deleted,
            restore: _,
        } => revised_with(fmt, p, module, "attachment-review", record, |r| {
            r.attachment = attachment;
            r.choice = if keep_deleted {
                "keep-deleted"
            } else {
                "restore"
            }
            .into();
        }),
        AttachmentAction::Get {
            record,
            attachment,
            out,
        } => {
            crate::id(&record)?;
            crate::id(&attachment)?;
            get_attachment(fmt, p, record, attachment, &out, module)
        }
    }
}
/// The agent writes the plaintext into an unlinked `O_TMPFILE` in the target
/// directory; only a complete, verified export is linked as `out`.
fn get_attachment(
    fmt: &Format,
    p: &Paths,
    record: String,
    attachment: String,
    out: &std::path::Path,
    module: &str,
) -> Result<()> {
    use std::os::fd::AsFd;
    let dest = NewOutput::open(out)?;
    let mut r = Request::new("attachment-get");
    r.module = module.into();
    r.id = record;
    r.attachment = attachment;
    check(&agent::call_with_fd(p, &r, dest.file.as_fd())?)?;
    dest.publish()?;
    dest.parent.sync_all().safe("E_OUTPUT")?;
    fmt.emit(Reply::success("saved".into()), true)
}
/// An unnamed private inode and its pinned parent. The final link never
/// replaces an existing directory entry, even when two writers race.
struct NewOutput {
    file: File,
    parent: File,
    name: std::ffi::CString,
}

impl NewOutput {
    fn open(out: &std::path::Path) -> Result<Self> {
        use std::os::unix::ffi::OsStrExt;
        if std::fs::symlink_metadata(out).is_ok() {
            return Err("E_EXISTS");
        }
        // Path::file_name normalizes trailing slashes and "/."; preserve
        // the user's directory-only spelling instead of creating a file.
        let raw = out.as_os_str().as_bytes();
        if raw.ends_with(b"/") || raw.ends_with(b"/.") {
            return Err("E_PATH");
        }
        let name =
            std::ffi::CString::new(out.file_name().ok_or("E_PATH")?.as_bytes()).safe("E_PATH")?;
        let dir = out
            .parent()
            .filter(|d| !d.as_os_str().is_empty())
            .unwrap_or_else(|| std::path::Path::new("."));
        let parent = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY)
            .open(dir)
            .safe("E_OUTPUT")?;
        // SAFETY: valid borrowed directory fd and NUL-terminated literal.
        let fd = unsafe {
            libc::openat(
                parent.as_raw_fd(),
                c".".as_ptr(),
                libc::O_TMPFILE | libc::O_WRONLY | libc::O_CLOEXEC,
                0o600,
            )
        };
        if fd < 0 {
            return Err("E_OUTPUT");
        }
        // SAFETY: openat returned a new, exclusively owned descriptor.
        let file = unsafe { File::from_raw_fd(fd) };
        Ok(Self { file, parent, name })
    }

    fn publish(&self) -> Result<()> {
        let from = std::ffi::CString::new(format!("/proc/self/fd/{}", self.file.as_raw_fd()))
            .safe("E_OUTPUT")?;
        // SAFETY: both path strings and the directory descriptor remain live.
        let result = unsafe {
            libc::linkat(
                libc::AT_FDCWD,
                from.as_ptr(),
                self.parent.as_raw_fd(),
                self.name.as_ptr(),
                libc::AT_SYMLINK_FOLLOW,
            )
        };
        if result != 0 {
            return Err(
                if std::io::Error::last_os_error().raw_os_error() == Some(libc::EEXIST) {
                    "E_EXISTS"
                } else {
                    "E_OUTPUT"
                },
            );
        }
        Ok(())
    }
}

/// An operation bound to the record's current revision (stale writes are refused).
fn revised(fmt: &Format, p: &Paths, op: &str, id: String) -> Result<()> {
    revised_with(fmt, p, "", op, id, |_| {})
}
fn revised_with(
    fmt: &Format,
    p: &Paths,
    module: &str,
    op: &str,
    id: String,
    fill: impl FnOnce(&mut Request),
) -> Result<()> {
    crate::id(&id)?;
    let mut show = Request::new(if op == "trash-restore" {
        "trash-revision"
    } else if module.is_empty() {
        "revision"
    } else {
        "attachment-revision"
    });
    show.module = module.into();
    show.id = id.clone();
    let current = request(p, show)?;
    check(&current)?;
    let mut r = Request::new(op);
    r.module = module.into();
    r.id = id;
    r.revision = current.revision;
    fill(&mut r);
    fmt.emit(request(p, r)?, true)
}
fn add(
    fmt: &Format,
    p: &Paths,
    body: &str,
    date: Option<String>,
    tag: Option<String>,
    parent: Option<String>,
) -> Result<()> {
    let mut r = Request::new("add");
    r.parent = parent;
    r.choice = tag.unwrap_or_default();
    r.body = body.to_owned();
    r.date = match date {
        Some(d) => d,
        None => today()?,
    };
    fmt.emit(request(p, r)?, true)
}
fn request(p: &Paths, r: Request) -> Result<Reply> {
    agent::call(p, &r)
}
fn check(r: &Reply) -> Result<()> {
    if r.ok {
        return Ok(());
    }
    Err(match r.code.as_str() {
        "E_EXPORT_UNRESOLVED_TAG" => "E_EXPORT_UNRESOLVED_TAG",
        "E_OUTPUT" => "E_OUTPUT",
        "E_QUERY" => "E_QUERY",
        "E_USAGE" => "E_USAGE",
        "E_WEAK_PASSWORD" => "E_WEAK_PASSWORD",
        "E_EXISTS" => "E_EXISTS",
        "E_BUSY" => "E_BUSY",
        "E_LOCKED" => "E_LOCKED",
        "E_UNLOCK" => "E_UNLOCK",
        "E_WAITING_LIMIT" => "E_WAITING_LIMIT",
        "E_RESTORE_REQUIRED" => "E_RESTORE_REQUIRED",
        "E_SECRET_SERVICE" => "E_SECRET_SERVICE",
        "E_ALREADY_UNLOCKED" => "E_ALREADY_UNLOCKED",
        "E_STALE_REVISION" => "E_STALE_REVISION",
        "E_GRANT" => "E_GRANT",
        "E_REASON" => "E_REASON",
        "E_PROPOSAL" => "E_PROPOSAL",
        "E_DELETED" => "E_DELETED",
        "E_FIND_MATCH" => "E_FIND_MATCH",
        "E_NOT_FOUND" => "E_NOT_FOUND",
        "E_PURGED" => "E_PURGED",
        "E_ENCRYPTED_ONLY" => "E_ENCRYPTED_ONLY",
        "E_MLOCK" => "E_MLOCK",
        "E_MIGRATION_BACKUP" => "E_MIGRATION_BACKUP",
        "E_DOCUMENT" => "E_DOCUMENT",
        "E_DATE" => "E_DATE",
        "E_ACCOUNT_EXISTS" => "E_ACCOUNT_EXISTS",
        "E_PROFILE_CONFIRM_REQUIRED" => {
            eprintln!("Unlock and run `privatale profile confirm` before writing.");
            "E_PROFILE_CONFIRM_REQUIRED"
        }
        "E_BACKUP_PENDING_HISTORY" => "E_BACKUP_PENDING_HISTORY",
        "E_BACKUP_SOURCE" => "E_BACKUP_SOURCE",
        "E_BACKUP_RECEIPT" => "E_BACKUP_RECEIPT",
        "E_BACKUP_PUBLICATION" => "E_BACKUP_PUBLICATION",
        "E_RECOVERY_MISSING" => "E_RECOVERY_MISSING",
        "E_RECOVERY_CODE" => "E_RECOVERY_CODE",
        "E_CONFLICT" => "E_CONFLICT",
        "E_ACCOUNT_CONFLICT" => "E_ACCOUNT_CONFLICT",
        "E_RESTORE_SAME_ACCOUNT" => "E_RESTORE_SAME_ACCOUNT",
        "E_NO_ACCOUNT" => "E_NO_ACCOUNT",
        "E_RELOCK" => "E_RELOCK",
        "E_NOT_CONFIRMED" => "E_NOT_CONFIRMED",
        "E_ALREADY_CONFIRMED" => "E_ALREADY_CONFIRMED",
        "E_SYNC_AUTH" => "E_SYNC_AUTH",
        "E_BINDING_REQUIRED" => "E_BINDING_REQUIRED",
        "E_SYNC_DEVICE" => "E_SYNC_DEVICE",
        "E_SYNC_QUOTA" => "E_SYNC_QUOTA",
        "E_RELEASE_SELECTION" => "E_RELEASE_SELECTION",
        "E_RELEASE_MEDIA_PENDING" => "E_RELEASE_MEDIA_PENDING",
        "E_RELEASE_PENDING" => "E_RELEASE_PENDING",
        "E_RELEASE_PULL" => "E_RELEASE_PULL",
        "E_RELEASE_DEVICE_AHEAD" => {
            eprintln!(
                "The server accepted a newer write from this device after release. The stream remains paused."
            );
            "E_RELEASE_DEVICE_AHEAD"
        }
        "E_RELEASE_PROGRESS" => "E_RELEASE_PROGRESS",
        "E_RELEASE_IN_PROGRESS" => "E_RELEASE_IN_PROGRESS",
        "E_MODULE_RELEASED" => "E_MODULE_RELEASED",
        "E_RELEASE_RECOVERY" => "E_RELEASE_RECOVERY",
        "E_RELEASE_FILE" => "E_RELEASE_FILE",
        "E_MODULE_SYNC" => "E_MODULE_SYNC",
        "E_MODULES_UNSUPPORTED" => "E_MODULES_UNSUPPORTED",
        "E_SYNC_STREAM_LIMIT" => "E_SYNC_STREAM_LIMIT",
        "E_SYNC_ENVELOPE_LIMIT" => "E_SYNC_ENVELOPE_LIMIT",
        "E_SYNC_UNAVAILABLE" => "E_SYNC_UNAVAILABLE",
        "E_SYNC_TLS" => "E_SYNC_TLS",
        "E_SYNC_AHEAD" => "E_SYNC_AHEAD",
        "E_FORMAT_OUTDATED" => "E_FORMAT_OUTDATED",
        "E_FORMAT_RECORD" => "E_FORMAT_RECORD",
        "E_SYNC_PROTOCOL" => "E_SYNC_PROTOCOL",
        "E_SERVER" => "E_SERVER",
        "E_ACCOUNT" => "E_ACCOUNT",
        "E_CRYPTO" => "E_CRYPTO",
        "E_NOT_DELETED" => "E_NOT_DELETED",
        "E_STORE" => "E_STORE",
        "E_KEY_MISSING" => "E_KEY_MISSING",
        "E_KEY_WRAP" => "E_KEY_WRAP",
        "E_RECOVERY_KEY" => "E_RECOVERY_KEY",
        "E_PARENT_CYCLE" => "E_PARENT_CYCLE",
        "E_ID" => "E_ID",
        "E_TAG_NAME_TAKEN" => "E_TAG_NAME_TAKEN",
        "E_TAG_CYCLE" => "E_TAG_CYCLE",
        "E_MODULE_REQUIRED" => "E_MODULE_REQUIRED",
        "E_DEVICE_ID" => "E_DEVICE_ID",
        "E_REVOKE_SELF" => "E_REVOKE_SELF",
        "E_ATTACHMENT" => "E_ATTACHMENT",
        "E_MEDIA" => "E_MEDIA",
        "E_MEDIA_MISSING" => "E_MEDIA_MISSING",
        "E_REVIEW" => "E_REVIEW",
        "E_REVIEW_REQUIRED" => "E_REVIEW_REQUIRED",
        "E_TRASH_REVIEW_REQUIRED" => "E_TRASH_REVIEW_REQUIRED",
        "E_TRASH_ENTRY_REVIEW_REQUIRED" => "E_TRASH_ENTRY_REVIEW_REQUIRED",
        "E_PURGE_UNSEEN" => "E_PURGE_UNSEEN",
        "E_FORGET_UNSEEN" => "E_FORGET_UNSEEN",
        "E_FILE" => "E_FILE",
        "E_INPUT_CHANGED" => "E_INPUT_CHANGED",
        "E_LIMIT" => "E_LIMIT",
        "E_MEMLOCK_LIMIT" => "E_MEMLOCK_LIMIT",
        "E_FINANCE" => "E_FINANCE",
        "E_MONEY" => "E_MONEY",
        "E_CURRENCY" => "E_CURRENCY",
        "E_COMMAND" => "E_COMMAND",
        _ => "E_AGENT",
    })
}
fn warn_test_record(module: &str) {
    if !privatale_core::stream_v1::modules().any(|m| m == module) {
        return;
    }
    eprintln!(
        "Before writing or syncing, update all devices that use {module}. After the first typed write, older clients may stop applying changes to this stream."
    );
}

struct Format {
    json: bool,
    kind: &'static str,
    fields: Vec<String>,
}

impl Format {
    fn new(args: &Args) -> Result<Self> {
        let (kind, allowed): (_, &[&str]) = match &args.command {
            Action::Add { .. } | Action::New { .. } => ("write", &["id", "saved"]),
            Action::List { tree: true, .. } => (
                "list",
                &[
                    "id",
                    "date",
                    "revision",
                    "deleted",
                    "needsReview",
                    "parent",
                    "parentState",
                    "copyOf",
                    "copyOfRevision",
                    "storedParent",
                    "depth",
                ],
            ),
            Action::List { .. } => (
                "list",
                &[
                    "id",
                    "date",
                    "revision",
                    "deleted",
                    "needsReview",
                    "copyOf",
                    "copyOfRevision",
                ],
            ),
            Action::Trash {
                action: TrashAction::List(_),
            } => (
                "trash",
                &[
                    "id",
                    "date",
                    "revision",
                    "deleted",
                    "needsReview",
                    "purgeEligibleAt",
                ],
            ),
            Action::Show { .. } => (
                "record",
                &[
                    "id",
                    "date",
                    "revision",
                    "deleted",
                    "needsReview",
                    "backlinks",
                    "text",
                    "copyOf",
                    "copyOfRevision",
                ],
            ),
            Action::Tags { .. } => (
                "record",
                &[
                    "id",
                    "status",
                    "name",
                    "aliasOf",
                    "parent",
                    "enabled",
                    "purged",
                    "items",
                    "nextCursor",
                ],
            ),
            Action::Contacts { action, .. } => match action {
                crate::agent::contacts::Command::List(_) => (
                    "list",
                    &[
                        "id",
                        "date",
                        "revision",
                        "fields",
                        "hiddenSensitive",
                        "needsReview",
                        "deleted",
                    ],
                ),
                crate::agent::contacts::Command::Restore { .. } => ("record", &["id", "deleted"]),
                crate::agent::contacts::Command::Enable
                | crate::agent::contacts::Command::Disable => ("record", &["enabled"]),
                _ => (
                    "record",
                    &[
                        "id",
                        "fields",
                        "hiddenSensitive",
                        "needsReview",
                        "links",
                        "deleted",
                    ],
                ),
            },
            Action::Finance { action, .. } => match action {
                crate::finance::Command::List(_) => (
                    "list",
                    &[
                        "id",
                        "date",
                        "revision",
                        "deleted",
                        "needsReview",
                        "heads",
                        "value",
                        "hiddenSensitive",
                    ],
                ),
                crate::finance::Command::Balance { .. } => (
                    "record",
                    &["account", "balance", "hiddenSensitive", "currency", "scale"],
                ),
                crate::finance::Command::Enable | crate::finance::Command::Disable => {
                    ("record", &["enabled"])
                }
                _ => (
                    "record",
                    &[
                        "id",
                        "revision",
                        "date",
                        "header",
                        "value",
                        "agreedVersion",
                        "heads",
                        "hiddenSensitive",
                        "needsReview",
                    ],
                ),
            },
            Action::Search { .. } => ("record", &["ids"]),
            Action::Status => (
                "status",
                &[
                    "status",
                    "recoveryMissing",
                    "lastBackupAt",
                    "lastBackupId",
                    "migrationBackup",
                ],
            ),
            Action::Backup {
                action:
                    backup::Action::Info {
                        code_stdin: false, ..
                    },
            } => ("record", &["version", "size", "codeId"]),
            Action::Backup {
                action:
                    backup::Action::Info {
                        code_stdin: true, ..
                    }
                    | backup::Action::Worker {
                        operation: backup::Operation::Info,
                        ..
                    },
            } => (
                "record",
                &[
                    "version",
                    "size",
                    "codeId",
                    "createdAt",
                    "modules",
                    "documentCount",
                    "attachmentCount",
                    "omittedAttachmentCount",
                ],
            ),
            Action::Backup {
                action: backup::Action::Create { .. },
            } => ("record", &["backupId", "createdAt"]),
            Action::Backup {
                action:
                    backup::Action::Verify { .. }
                    | backup::Action::Worker {
                        operation: backup::Operation::Verify,
                        ..
                    },
            } => ("record", backup::VERIFY_FIELDS),
            Action::Restore { .. }
            | Action::Backup {
                action:
                    backup::Action::Worker {
                        operation: backup::Operation::Preview | backup::Operation::Restore,
                        ..
                    },
            } => ("record", backup::RESTORE_FIELDS),
            _ => ("result", &["result"]),
        };
        if args.fields.iter().any(|f| !allowed.contains(&f.as_str())) {
            return Err("E_USAGE");
        }
        Ok(Self {
            json: args.json,
            kind,
            fields: args.fields.clone(),
        })
    }
    fn project(&self, row: &mut serde_json::Value) {
        if !self.fields.is_empty()
            && let Some(object) = row.as_object_mut()
        {
            object.retain(|k, _| self.fields.contains(k));
        }
    }
    fn emit(&self, r: Reply, newline: bool) -> Result<()> {
        check(&r)?;
        if self.json {
            use serde_json::{Value, json};
            let mut value = match self.kind {
                "list" | "trash" | "record" => serde_json::from_str(&r.body).safe("E_PROTOCOL")?,
                "write" => json!({"id":r.body,"saved":"local"}),
                "status" => serde_json::from_str(&r.body).safe("E_PROTOCOL")?,
                _ => {
                    let result = if r.body.starts_with(['{', '[']) {
                        serde_json::from_str(&r.body).safe("E_PROTOCOL")?
                    } else {
                        Value::String(r.body.clone())
                    };
                    json!({"result":result})
                }
            };
            if matches!(self.kind, "list" | "trash") {
                for row in value["items"].as_array_mut().ok_or("E_PROTOCOL")? {
                    self.project(row);
                }
            } else {
                self.project(&mut value);
            }
            return output(&format!("{value}\n"));
        }
        if matches!(self.kind, "list" | "trash") && std::io::stdout().is_terminal() {
            let page: serde_json::Value = serde_json::from_str(&r.body).safe("E_PROTOCOL")?;
            for row in page["items"].as_array().ok_or("E_PROTOCOL")? {
                let deadline = row["purgeEligibleAt"]
                    .as_u64()
                    .filter(|_| self.kind == "trash")
                    .map_or_else(String::new, |time| {
                        format!("  Purge eligible at Unix time {time}")
                    });
                let indent = "  ".repeat(row["depth"].as_u64().unwrap_or(0).min(63) as usize);
                let state = match row["parentState"].as_str() {
                    Some("trashed") => "  [parent in trash]",
                    Some("unknown") => "  [unknown parent]",
                    _ => "",
                };
                let details = ["fields", "value", "heads"]
                    .iter()
                    .filter_map(|key| row.get(key))
                    .map(|value| format!("  {value}"))
                    .collect::<String>();
                output(&format!(
                    "{indent}{}  {}{}{state}{details}\n",
                    row["date"].as_str().ok_or("E_PROTOCOL")?,
                    row["id"].as_str().ok_or("E_PROTOCOL")?,
                    deadline,
                ))?;
            }
            if let Some(cursor) = page["nextCursor"].as_str() {
                output(&format!("Next page with --cursor {cursor}\n"))?;
            }
            return Ok(());
        }
        if self.kind == "write" && std::io::stdout().is_terminal() {
            output("Saved on this device. ")?;
        }
        output(&r.body)?;
        if newline {
            output("\n")?;
        }
        Ok(())
    }
}

pub fn diagnostic(code: &str) -> (i32, Option<&'static str>) {
    match code {
        "E_FORMAT_OUTDATED" => (
            1,
            Some(
                "Update PrivaTale to write or synchronize this account. Local list and show remain available.",
            ),
        ),
        "E_FORMAT_RECORD" => (
            1,
            Some("Check the account format record and trusted keys before synchronizing."),
        ),
        "E_BACKUP_RECEIPT" => (
            1,
            Some("The archive was published. Check status to confirm the last backup receipt."),
        ),
        "E_BACKUP_PUBLICATION" => (
            1,
            Some("Publication could not be confirmed. Check the output file before trying again."),
        ),
        "E_RESTORE_PUBLICATION" => (
            1,
            Some(
                "Profile publication could not be confirmed. Check the new profile before trying again.",
            ),
        ),
        "E_MIGRATION_BACKUP" => (
            1,
            Some("Check free space and the private migration copy before retrying."),
        ),
        "E_QUERY" => (2, None),
        "E_USAGE" => (2, Some("privatale --help")),
        "E_LOCKED" => (3, Some("privatale unlock")),
        "E_SYNC_UNAVAILABLE" => (4, Some("Check the connection and try again.")),
        "E_TRASH_REVIEW_REQUIRED" => (1, Some("privatale resolve-sync-review --help")),
        "E_TRASH_ENTRY_REVIEW_REQUIRED" => (
            1,
            Some(
                "A concurrent deletion or edit needs review. Use `privatale resolve-sync-review` when `privatale sync-reviews` lists the entry.",
            ),
        ),
        "E_ACCOUNT_CONFLICT" | "E_STALE_REVISION" | "E_CONFLICT" => {
            (5, Some("Read the current state before retrying."))
        }
        "E_RESTORE_SAME_ACCOUNT" => (
            5,
            Some("Use a different account to link a restored profile."),
        ),
        "E_SYNC_QUOTA" => (6, Some("Check the account quota.")),
        _ => (1, None),
    }
}
fn output(s: &str) -> Result<()> {
    std::io::stdout().write_all(s.as_bytes()).safe("E_OUTPUT")
}
fn start(p: &Paths, timeout: u64) -> Result<()> {
    if !(1..=86400).contains(&timeout) {
        return Err("E_TIMEOUT");
    }
    if agent::call(p, &Request::new("status")).is_ok() {
        return Ok(());
    }
    // The agent inherits this limit and refuses below it; say why here.
    if let Err(code) = secure::memlock_budget() {
        eprintln!(
            "The agent needs a memlock limit of at least 64 MiB to lock its memory. See the README section on memlock."
        );
        return Err(code);
    }
    // argv contains public selectors only. AMK, password and diary never appear.
    let mut child = Command::new(std::env::current_exe().safe("E_AGENT")?)
        .arg("--data-dir")
        .arg(&p.data)
        .arg("--key-dir")
        .arg(&p.vault)
        .arg("--runtime-dir")
        .arg(&p.runtime)
        .arg("--profile")
        .arg(&p.profile)
        .args(["agent", "run", "--timeout-seconds", &timeout.to_string()])
        .process_group(0)
        .env("RUST_MIN_STACK", "262144")
        .env_remove("RUST_BACKTRACE")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .safe("E_AGENT")?;
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(5) {
        if agent::call(p, &Request::new("status")).is_ok() {
            return Ok(());
        }
        if child.try_wait().safe("E_AGENT")?.is_some() {
            return Err("E_AGENT");
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    let _ = child.kill();
    let _ = child.wait();
    Err("E_AGENT")
}
fn input() -> Result<Zeroizing<String>> {
    let mut b = Zeroizing::new(Vec::new());
    std::io::stdin()
        .take((profile::BUDGET.text_bytes + 1) as u64)
        .read_to_end(&mut b)
        .safe("E_INPUT")?;
    if b.len() > profile::BUDGET.text_bytes {
        return Err("E_LIMIT");
    }
    let s = std::str::from_utf8(&b).safe("E_UTF8")?;
    Ok(Zeroizing::new(s.to_owned()))
}
struct Echo {
    fd: libc::c_int,
    old: libc::termios,
}
impl Drop for Echo {
    fn drop(&mut self) {
        unsafe {
            libc::tcsetattr(self.fd, libc::TCSAFLUSH, &self.old);
        }
    }
}
/// Same policy as `profile init`: headless needs a password (twice on a TTY).
fn new_password(headless: bool, from_stdin: bool) -> Result<Zeroizing<String>> {
    if !headless {
        if from_stdin {
            return Err("E_BACKEND");
        }
        return Ok(Zeroizing::new(String::new()));
    }
    let pass = password(from_stdin)?;
    if !from_stdin && *password(false)? != *pass {
        return Err("E_PASSWORD_MISMATCH");
    }
    Ok(pass)
}
fn restore_password(from_stdin: bool) -> Result<Zeroizing<String>> {
    if from_stdin {
        use std::os::fd::AsFd;
        // std::io::Stdin buffers past the line boundary. Only read the
        // password here. The next line is read after pinning memory.
        let fd = std::io::stdin()
            .as_fd()
            .try_clone_to_owned()
            .safe("E_INPUT")?;
        return read_secret(&mut File::from(fd));
    }
    new_password(true, false)
}
/// Server URL and CA are public; the token is read from an owner-only file.
fn account_request(
    op: &str,
    server: &str,
    ca: &std::path::Path,
    token: &std::path::Path,
) -> Result<Request> {
    let ca_pem = std::fs::read(ca).safe("E_CA")?;
    if ca_pem.len() > 64 * 1024 {
        return Err("E_CA");
    }
    let token = secure::read(token).map_err(|_| "E_TOKEN_FILE")?;
    let token = std::str::from_utf8(&token).safe("E_TOKEN_FILE")?.trim();
    if token.is_empty() || token.len() > 4096 || token.bytes().any(|b| !b.is_ascii_graphic()) {
        return Err("E_TOKEN_FILE");
    }
    let mut r = Request::new(op);
    r.server = server.into();
    r.ca = String::from_utf8(ca_pem).safe("E_CA")?;
    r.token = token.into();
    Ok(r)
}
fn recovery_sink(fd: Option<i32>) -> Result<File> {
    let Some(fd) = fd else {
        return OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
            .open("/dev/tty")
            .safe("E_RECOVERY_OUTPUT");
    };
    if fd < 3 {
        return Err("E_RECOVERY_OUTPUT");
    };
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || flags & libc::O_ACCMODE == libc::O_RDONLY {
        return Err("E_RECOVERY_OUTPUT");
    };
    let dup = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) };
    if dup < 0 {
        return Err("E_RECOVERY_OUTPUT");
    };
    let file = unsafe { File::from_raw_fd(dup) };
    // An inherited pipe writer in the background agent would prevent EOF.
    if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
        return Err("E_RECOVERY_OUTPUT");
    };
    Ok(file)
}
fn password(from_stdin: bool) -> Result<Zeroizing<String>> {
    secret(from_stdin, "Password: ")
}
fn secret(from_stdin: bool, prompt: &str) -> Result<Zeroizing<String>> {
    let mut tty;
    let mut stdin = std::io::stdin();
    let mut echo = None;
    let reader: &mut dyn Read = if from_stdin {
        &mut stdin
    } else {
        tty = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open("/dev/tty")
            .safe("E_TTY")?;
        let mut old: libc::termios = unsafe { std::mem::zeroed() };
        if unsafe { libc::tcgetattr(tty.as_raw_fd(), &mut old) } != 0 {
            return Err("E_TTY");
        }
        let mut new = old;
        new.c_lflag &= !libc::ECHO;
        if unsafe { libc::tcsetattr(tty.as_raw_fd(), libc::TCSAFLUSH, &new) } != 0 {
            return Err("E_TTY");
        }
        echo = Some(Echo {
            fd: tty.as_raw_fd(),
            old,
        });
        tty.write_all(prompt.as_bytes()).safe("E_TTY")?;
        &mut tty
    };
    let value = read_secret(reader);
    drop(echo);
    value
}
fn read_secret(reader: &mut dyn Read) -> Result<Zeroizing<String>> {
    let mut b = Zeroizing::new(Vec::new());
    loop {
        let mut one = [0; 1];
        let n = reader.read(&mut one).safe("E_INPUT")?;
        if n == 0 || one[0] == b'\n' {
            break;
        }
        b.push(one[0]);
        one.zeroize();
        if b.len() > 1024 {
            return Err("E_LIMIT");
        }
    }
    if b.last() == Some(&b'\r') {
        b.pop();
    }
    Ok(Zeroizing::new(
        std::str::from_utf8(&b).safe("E_UTF8")?.to_owned(),
    ))
}
fn today() -> Result<String> {
    let seconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .safe("E_CLOCK")?
        .as_secs();
    let t: libc::time_t = seconds.try_into().safe("E_CLOCK")?;
    let mut tm = std::mem::MaybeUninit::<libc::tm>::uninit();
    if unsafe { libc::gmtime_r(&t, tm.as_mut_ptr()) }.is_null() {
        return Err("E_CLOCK");
    }
    let tm = unsafe { tm.assume_init() };
    Ok(format!(
        "{:04}-{:02}-{:02}",
        tm.tm_year + 1900,
        tm.tm_mon + 1,
        tm.tm_mday
    ))
}
fn editor(p: &Paths, body: &str) -> Result<Zeroizing<String>> {
    secure::tmpfs(&p.runtime)?;
    let editor = std::env::var("VISUAL")
        .or_else(|_| std::env::var("EDITOR"))
        .map_err(|_| "E_EDITOR_REQUIRED")?;
    let args = shlex::split(&editor).ok_or("E_EDITOR")?;
    if args.is_empty() {
        return Err("E_EDITOR");
    }
    // Linux O_TMPFILE: no directory entry exists, even SIGKILL leaves no temp
    // plaintext file. The trusted editor must save this descriptor in-place.
    use std::os::unix::ffi::OsStrExt;
    let path = std::ffi::CString::new(p.runtime.as_os_str().as_bytes()).safe("E_PATH")?;
    let fd = unsafe { libc::open(path.as_ptr(), libc::O_TMPFILE | libc::O_RDWR, 0o600) };
    if fd < 0 {
        return Err("E_EDITOR_TMP");
    }
    let mut f = unsafe { File::from_raw_fd(fd) };
    f.write_all(body.as_bytes()).safe("E_EDITOR_TMP")?;
    f.flush().safe("E_EDITOR_TMP")?;
    let mut child = Command::new(&args[0])
        .args(&args[1..])
        .arg(format!("/proc/self/fd/{fd}"))
        .spawn()
        .safe("E_EDITOR")?;
    loop {
        if agent::stopping() {
            let _ = child.kill();
            let _ = child.wait();
            return Err("E_INTERRUPTED");
        }
        if let Some(status) = child.try_wait().safe("E_EDITOR")? {
            if !status.success() {
                return Err("E_EDITOR");
            }
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    if f.metadata().safe("E_EDITOR_TMP")?.len() > profile::BUDGET.text_bytes as u64 {
        return Err("E_LIMIT");
    }
    use std::io::{Seek, SeekFrom};
    f.seek(SeekFrom::Start(0)).safe("E_EDITOR_TMP")?;
    let mut b = Zeroizing::new(Vec::new());
    f.take((profile::BUDGET.text_bytes + 1) as u64)
        .read_to_end(&mut b)
        .safe("E_EDITOR_TMP")?;
    if b.len() > profile::BUDGET.text_bytes {
        return Err("E_LIMIT");
    }
    Ok(Zeroizing::new(
        std::str::from_utf8(&b).safe("E_UTF8")?.to_owned(),
    ))
}

fn terminal_text(text: &str) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::new());
    for c in text.chars() {
        if c.is_control() && c != '\n' && c != '\t' {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    out
}
#[cfg(test)]
mod tests {
    #[test]
    fn outcomes_have_distinct_exit_statuses_and_actionable_hints() {
        for (code, expected) in [
            ("E_USAGE", 2),
            ("E_LOCKED", 3),
            ("E_SYNC_UNAVAILABLE", 4),
            ("E_STALE_REVISION", 5),
            ("E_ACCOUNT_CONFLICT", 5),
            ("E_SYNC_QUOTA", 6),
        ] {
            let (status, hint) = super::diagnostic(code);
            assert_eq!(status, expected);
            assert!(hint.is_some_and(|h| !h.is_empty()));
        }
        assert_eq!(super::diagnostic("E_INTERNAL"), (1, None));
    }
    #[test]
    fn export_agent_errors_reach_cli() {
        for code in ["E_OUTPUT", "E_EXPORT_UNRESOLVED_TAG"] {
            assert_eq!(super::check(&super::Reply::failure(code)), Err(code));
        }
    }
    #[test]
    fn waiting_limit_is_reported_to_the_caller() {
        assert_eq!(
            super::check(&super::Reply::failure("E_WAITING_LIMIT")),
            Err("E_WAITING_LIMIT")
        );
    }
    #[test]
    fn journal_copy_fields_are_selectable_without_changing_the_other_fields() {
        use super::{Args, Format, Parser};
        use serde_json::json;
        for command in [&["list"][..], &["list", "--tree"], &["show", "id"]] {
            let args = Args::try_parse_from(
                [
                    "privatale",
                    "--json",
                    "--fields",
                    "date,revision,copyOf,copyOfRevision",
                ]
                .into_iter()
                .chain(command.iter().copied()),
            )
            .unwrap();
            let mut row = json!({"id":"copy", "date":"2026-11-12", "revision":1,
                                  "deleted":false, "needsReview":false, "copyOf":"journal/source", "copyOfRevision":7});
            Format::new(&args).unwrap().project(&mut row);
            assert_eq!(
                row,
                json!({"date":"2026-11-12","revision":1,"copyOf":"journal/source","copyOfRevision":7})
            );
        }
    }

    #[test]
    fn sync_review_cli_demands_an_explicit_choice_and_bound_selection() {
        use super::{Action, Args, Parser, SyncReviewChoice};
        assert!(Args::try_parse_from(["privatale", "resolve-sync-review", "id"]).is_err());
        let base = [
            "privatale",
            "resolve-sync-review",
            "id",
            "--sequence",
            "7",
            "--revision",
            "4",
            "--choice",
        ];
        for (value, expected) in [
            ("accept-remote", SyncReviewChoice::AcceptRemote),
            ("keep-copy", SyncReviewChoice::KeepCopy),
            (
                "keep-copy-without-unreadable",
                SyncReviewChoice::KeepCopyWithoutUnreadable,
            ),
        ] {
            let args = Args::try_parse_from(base.into_iter().chain([value, "--yes"])).unwrap();
            let Action::ResolveSyncReview {
                sequence: 7,
                revision: 4,
                choice,
                yes: true,
                ..
            } = args.command
            else {
                panic!("unexpected command");
            };
            assert_eq!(choice, expected);
        }
        assert!(Args::try_parse_from(base.into_iter().chain(["unknown", "--yes"])).is_err());
    }

    #[test]
    fn terminal_controls_are_inert_but_stored_markdown_is_not_normalized() {
        let input = "hello\u{1b}]52;c;evil\u{7}\n🦀\r";
        let result = super::terminal_text(input);
        assert!(!result.contains('\u{1b}') && !result.contains('\u{7}') && !result.contains('\r'));
        assert!(result.contains("\n🦀"));
    }
}
