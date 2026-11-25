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
    about = "Експериментален Linux CLI; sync само към изрично подаден тестов сървър, без Google вход."
)]
struct Args {
    #[arg(long, default_value = "default", global = true)]
    profile: String,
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
    /// Контакти и преглед на конкурентни редакции.
    Contacts {
        #[command(subcommand)]
        action: crate::agent::contacts::Command,
    },
    /// Сметки, преводи и преглед на конкурентни поправки.
    Finance {
        #[command(subcommand)]
        action: crate::finance::Command,
        #[arg(long)]
        date: Option<String>,
        #[arg(long)]
        tag: Option<String>,
    },
    /// Създаване или изрично възстановяване на локален профил.
    Profile {
        #[command(subcommand)]
        action: ProfileAction,
    },
    Agent {
        #[command(subcommand)]
        action: AgentAction,
    },
    Unlock {
        #[arg(long)]
        password_stdin: bool,
    },
    Lock,
    Status,
    /// Offline profile checks. Logging is opt-in for this invocation.
    Doctor {
        #[arg(long, conflicts_with_all=["preview","export"])]
        log: bool,
        #[arg(long, conflicts_with = "export")]
        preview: bool,
        #[arg(long, requires = "confirm")]
        export: Option<PathBuf>,
        #[arg(long, requires = "export")]
        confirm: Option<String>,
    },
    /// Добавяне на Markdown от stdin (не от аргумент).
    Add {
        #[arg(long)]
        date: Option<String>,
        #[arg(long)]
        tag: Option<String>,
    },
    /// Създаване чрез доверения $VISUAL/$EDITOR.
    New {
        #[arg(long)]
        date: Option<String>,
        #[arg(long)]
        tag: Option<String>,
    },
    /// Търсене на фраза от stdin в отключения локален дневник.
    Search,
    List(crate::calendar::Calendar),
    Show {
        id: String,
    },
    Edit {
        id: String,
    },
    Rm {
        id: String,
    },
    /// „Забрави историята“ (CONF-08): нова епоха без старата история на записа.
    /// С акаунт става при следващия sync, след като устройството изтегли
    /// всичко ново (`forget-pending`); дотогава записът е непроменен.
    Forget {
        id: String,
    },
    /// Обобщени локални броячи на чакащите записи и причини.
    SyncWaiting,
    /// Изрично пропусни чакащите промени на един запис, без да махаш преходите.
    AbandonWaiting {
        id: String,
        #[arg(long)]
        yes: bool,
    },
    /// Окончателно изтриване на вече изтрит запис (CONF-06); необратимо, изисква --yes.
    Purge {
        #[arg(long)]
        discard_unapplied: bool,
        id: String,
        #[arg(long)]
        yes: bool,
    },
    /// Известия от синхронизацията (конфликтни копия, изтрити записи).
    Notices,
    /// Списък на преходите, които чакат решение (запис, seq и ревизия).
    SyncReviews,
    /// Изрично решение на един преглед. Копието синхронизира целия видим
    /// локален текст, включително текст, забравен на друго устройство.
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
    /// Свързване на профила с акаунт на sync сървър (код за възстановяване).
    Account {
        #[command(subcommand)]
        action: AccountAction,
    },
    /// Един sync кръг: изпращане, изтегляне и прилагане (агентът трябва да е отключен).
    Sync {
        /// Timer invocation: wait for the next tick if locked or stopped.
        #[arg(long)]
        scheduled: bool,
    },
    /// Спри обмена на дневника в този профил.
    JournalDisable,
    /// Възобнови обмена на дневника.
    JournalEnable,
    /// Създай локален тестов запис за проверка на модулната синхронизация.
    #[command(hide = true)]
    TestRecordOpenContact {
        id: String,
        #[arg(long)]
        enable: bool,
    },
    TestRecordAdd {
        #[arg(long)]
        contact: Option<String>,
        #[arg(long, default_value = "test-record")]
        module: String,
        date: String,
        #[arg(long)]
        with_file: bool,
    },
    /// Спри синхронизацията на test-record в този профил.
    TestRecordDisable {
        #[arg(long, default_value = "test-record")]
        module: String,
    },
    /// Провери дали изключеният test-record е готов за освобождаване.
    TestRecordCheckRelease,
    /// Маркирай модула за освобождаване. Агентът ще го освободи при следващото отключване.
    TestRecordBeginRelease,
    /// Запиши разписката и освободи локалните файлове на изключения test-record.
    TestRecordRelease,
    /// Покажи изключените модули. С имена или --all освободи избраните, които са готови.
    ModulesRelease {
        #[arg(long, conflicts_with = "modules")]
        all: bool,
        #[arg(long,conflicts_with_all=["all","sizes"],requires="modules")]
        sync: bool,
        #[arg(long,conflicts_with_all=["all","modules"])]
        sizes: bool,
        modules: Vec<String>,
    },
    /// Включи test-record. След освобождаване възстанови записите и файловете от сървъра.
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
    /// Устройствата на акаунта; неизползваните 180 дни са отбелязани (SYNC-12).
    Devices,
    /// Премахване на друго устройство и ротация на AMK (CONF-14, KEY-07); изисква --yes.
    Revoke {
        device: String,
        #[arg(long)]
        yes: bool,
    },
    /// Нова версия на AMK за всички активни устройства (KEY-07, CONF-13).
    RotateKey,
    /// Прикачени файлове на запис (CONF-12): криптират се локално, качват се при sync.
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
    /// Запазва копие и отчита липсващите и повредените прикачени файлове, които пропуска.
    KeepCopyWithoutUnreadable,
}

#[derive(Subcommand)]
enum AttachmentAction {
    /// Прикачване на файл (до 5 GB) към запис; извежда id на прикачения файл.
    Add {
        record: String,
        file: PathBuf,
        /// MIME тип; по подразбиране application/octet-stream.
        #[arg(long)]
        mime: Option<String>,
    },
    /// Прикачените файлове на запис като JSON.
    List { record: String },
    /// Нов надпис от stdin (не от аргумент).
    Caption { record: String, attachment: String },
    /// Махане; файлът остава, докато записът не бъде окончателно изтрит.
    Remove { record: String, attachment: String },
    /// Връщане на махнат файл.
    Restore { record: String, attachment: String },
    /// Решение при едновременно махане и смяна на надписа (CONF-12/CONF-05).
    Review {
        record: String,
        attachment: String,
        #[arg(long, conflicts_with = "restore", required_unless_present = "restore")]
        keep_deleted: bool,
        #[arg(long)]
        restore: bool,
    },
    /// Дешифриране на файла в нов файл --out (не презаписва съществуващ).
    Get {
        record: String,
        attachment: String,
        #[arg(long)]
        out: PathBuf,
    },
}
#[derive(Subcommand)]
enum AccountAction {
    /// Подготви свързване на съществуващия офлайн профил. За настроен акаунт въведи неговия recovery код.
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
    /// Потвърди recovery кода, провери копието и превключи профила. Избери потоците след отключване.
    LinkConfirm {
        #[arg(long)]
        password_stdin: bool,
        #[arg(long)]
        code_stdin: bool,
    },
    Takeover {
        #[arg(long)]
        token_file: PathBuf,
    },
    /// Първи профил на акаунта: нов AMK и еднократен код за възстановяване.
    Create {
        #[arg(long)]
        server: String,
        #[arg(long)]
        ca: PathBuf,
        /// Файл (само за собственика) с native access token; никога в аргумент.
        #[arg(long)]
        token_file: PathBuf,
        #[arg(long)]
        headless: bool,
        #[arg(long)]
        password_stdin: bool,
    },
    /// KEY-05: активиране след повторно въвеждане на кода.
    Confirm {
        #[arg(long)]
        code_stdin: bool,
    },
    /// Нов профил в съществуващ акаунт чрез кода за възстановяване.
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
enum ProfileAction {
    Init {
        #[arg(long)]
        headless: bool,
        #[arg(long)]
        password_stdin: bool,
    },
    /// Отказва при отключен агент; създава нов device/peer и OS marker.
    Restore {
        #[arg(long)]
        password_stdin: bool,
    },
}
#[derive(Subcommand)]
enum AgentAction {
    Start {
        #[arg(long, default_value_t = 900)]
        timeout_seconds: u64,
    },
    #[command(hide = true)]
    Run {
        #[arg(long, default_value_t = 900)]
        timeout_seconds: u64,
    },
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
            .unwrap_or(home()?.join(".local/share"))
            .join("privatale")
    };
    let vault = if let Some(p) = &a.key_dir {
        p.clone()
    } else {
        std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .unwrap_or(home()?.join(".config"))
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
        profile: a.profile.clone(),
    };
    if matches!(
        a.command,
        Action::Doctor { .. } | Action::Sync { scheduled: true }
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
    let a = match parsed {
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
    let fmt = Format::new(&a)?;
    secure::harden()?;
    agent::signals()?;
    let p = paths(&a)?;
    match a.command {
        Action::Profile {
            action:
                ProfileAction::Init {
                    headless,
                    password_stdin,
                },
        } => {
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
            fmt.emit(request(&p, r)?, true)
        }
        Action::Profile {
            action: ProfileAction::Restore { password_stdin },
        } => {
            let c = Config::read(&p)?;
            let pass = if c.headless {
                password(password_stdin)?
            } else {
                if password_stdin {
                    return Err("E_BACKEND");
                }
                Zeroizing::new(String::new())
            };
            start(&p, 900)?;
            let mut r = Request::new("restore");
            r.password = pass.to_string();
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
            let c = Config::read(&p)?;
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
            if crate::profile::Config::read(&p)?.headless {
                r.password = secret(password_stdin, "Парола: ")?.to_string();
            }
            if existing {
                r.code = secret(code_stdin, "Код за възстановяване: ")?.to_string();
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
            if crate::profile::Config::read(&p)?.headless {
                r.password = secret(password_stdin, "Парола: ")?.to_string();
            }
            r.code = secret(code_stdin, "Код за възстановяване: ")?.to_string();
            start(&p, 900)?;
            fmt.emit(request(&p, r)?, true)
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
                "Код за възстановяване: запишете го сега, показва се само веднъж. Без него и без устройства данните се губят. Акаунтът се активира с `privatale account confirm`."
            );
            fmt.emit(reply, true)
        }
        Action::Account {
            action: AccountAction::Confirm { code_stdin },
        } => {
            let mut r = Request::new("account-confirm");
            r.code = secret(code_stdin, "Код за възстановяване: ")?.to_string();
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
            r.code = secret(code_stdin, "Код за възстановяване: ")?.to_string();
            start(&p, 900)?;
            fmt.emit(request(&p, r)?, true)
        }
        Action::Contacts { action } => {
            use crate::agent::contacts::Command;
            let mut r = Request::new("contacts");
            if matches!(&action, Command::Create | Command::Set { .. }) {
                r.body = input()?.trim_end_matches(['\r', '\n']).to_owned();
            }
            if !matches!(&action, Command::Show { .. } | Command::List(_)) {
                warn_test_record("contacts");
            }
            r.date = today()?;
            r.choice = serde_json::to_string(&action).safe("E_PROTOCOL")?;
            fmt.emit(request(&p, r)?, true)
        }
        Action::Finance { action, date, tag } => {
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
            log,
            preview,
            export,
            confirm,
        } => {
            use privatale_sync::secure::existing_directory;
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
            report["profile"] = existing_directory(&p.root())
                .and_then(|_| privatale_sync::secure::inspect_file(&p.config()))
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
            let mut hints = std::collections::BTreeSet::new();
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
        Action::Status => fmt.emit(request(&p, Request::new("status"))?, true),
        Action::Search => {
            let mut r = Request::new("search");
            r.body = input()?.trim().to_owned();
            if r.body.is_empty() || r.body.len() > 1024 || r.body.chars().any(char::is_control) {
                return Err("E_USAGE");
            }
            fmt.emit(request(&p, r)?, true)
        }
        Action::List(mut query) => {
            let legacy = query.since.is_none()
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
        Action::Show { id } => {
            crate::id(&id)?;
            if fmt.json {
                let mut r = Request::new("show-json");
                r.id = id;
                r.choice = if fmt.fields.iter().any(|f| f == "text") {
                    "text".into()
                } else {
                    String::new()
                };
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
        Action::Add { date, tag } => {
            let body = input()?;
            add(&fmt, &p, &body, date, tag)
        }
        Action::New { date, tag } => {
            let state = request(&p, Request::new("status"))?;
            check(&state)?;
            if state.body != "unlocked" {
                return Err("E_LOCKED");
            }
            let body = editor(&p, "")?;
            add(&fmt, &p, &body, date, tag)
        }
        Action::Edit { id } => {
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
        Action::Rm { id } => revised(&fmt, &p, "rm", id),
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
    use std::os::{fd::AsFd, unix::ffi::OsStrExt};
    if std::fs::symlink_metadata(out).is_ok() {
        return Err("E_EXISTS");
    }
    let parent = match out.parent() {
        Some(d) if !d.as_os_str().is_empty() => d,
        _ => std::path::Path::new("."),
    };
    let dir = std::ffi::CString::new(parent.as_os_str().as_bytes()).safe("E_PATH")?;
    // SAFETY: a valid C string; the returned descriptor is owned by `tmp`.
    let fd = unsafe {
        libc::open(
            dir.as_ptr(),
            libc::O_TMPFILE | libc::O_WRONLY | libc::O_CLOEXEC,
            0o600,
        )
    };
    if fd < 0 {
        return Err("E_OUTPUT");
    }
    let tmp = unsafe { File::from_raw_fd(fd) };
    let mut r = Request::new("attachment-get");
    r.module = module.into();
    r.id = record;
    r.attachment = attachment;
    check(&agent::call_with_fd(p, &r, tmp.as_fd())?)?;
    let from = std::ffi::CString::new(format!("/proc/self/fd/{fd}")).safe("E_OUTPUT")?;
    let to = std::ffi::CString::new(out.as_os_str().as_bytes()).safe("E_PATH")?;
    // SAFETY: valid C strings; links the descriptor's inode, never a path.
    if unsafe {
        libc::linkat(
            libc::AT_FDCWD,
            from.as_ptr(),
            libc::AT_FDCWD,
            to.as_ptr(),
            libc::AT_SYMLINK_FOLLOW,
        )
    } != 0
    {
        return Err(
            if std::io::Error::last_os_error().raw_os_error() == Some(libc::EEXIST) {
                "E_EXISTS"
            } else {
                "E_OUTPUT"
            },
        );
    }
    File::open(parent)
        .safe("E_OUTPUT")?
        .sync_all()
        .safe("E_OUTPUT")?;
    fmt.emit(Reply::success("saved".into()), true)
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
    let mut show = Request::new(if module.is_empty() {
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
) -> Result<()> {
    let mut r = Request::new("add");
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
        "E_DELETED" => "E_DELETED",
        "E_NOT_FOUND" => "E_NOT_FOUND",
        "E_ENCRYPTED_ONLY" => "E_ENCRYPTED_ONLY",
        "E_MLOCK" => "E_MLOCK",
        "E_DOCUMENT" => "E_DOCUMENT",
        "E_ACCOUNT_EXISTS" => "E_ACCOUNT_EXISTS",
        "E_RECOVERY_CODE" => "E_RECOVERY_CODE",
        "E_CONFLICT" => "E_CONFLICT",
        "E_ACCOUNT_CONFLICT" => "E_ACCOUNT_CONFLICT",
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
                "Сървърът е приел по-нов запис от същото устройство след освобождаването. Потокът остава изключен."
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
        "E_SYNC_PROTOCOL" => "E_SYNC_PROTOCOL",
        "E_SERVER" => "E_SERVER",
        "E_ACCOUNT" => "E_ACCOUNT",
        "E_CRYPTO" => "E_CRYPTO",
        "E_NOT_DELETED" => "E_NOT_DELETED",
        "E_STORE" => "E_STORE",
        "E_KEY_MISSING" => "E_KEY_MISSING",
        "E_KEY_WRAP" => "E_KEY_WRAP",
        "E_RECOVERY_KEY" => "E_RECOVERY_KEY",
        "E_DEVICE_ID" => "E_DEVICE_ID",
        "E_REVOKE_SELF" => "E_REVOKE_SELF",
        "E_ATTACHMENT" => "E_ATTACHMENT",
        "E_MEDIA" => "E_MEDIA",
        "E_MEDIA_MISSING" => "E_MEDIA_MISSING",
        "E_REVIEW" => "E_REVIEW",
        "E_REVIEW_REQUIRED" => "E_REVIEW_REQUIRED",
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
        "Преди запис или синхронизация обновете всички устройства, които използват {module}. След първия типизиран запис по-стар клиент може да спре да прилага промените в този поток."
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
            Action::List(_) => (
                "list",
                &["id", "date", "revision", "deleted", "needsReview"],
            ),
            Action::Show { .. } => (
                "record",
                &["id", "date", "revision", "deleted", "needsReview", "text"],
            ),
            Action::Contacts { action } => match action {
                crate::agent::contacts::Command::List(_) => (
                    "list",
                    &["id", "date", "revision", "needsReview", "deleted"],
                ),
                crate::agent::contacts::Command::Enable
                | crate::agent::contacts::Command::Disable => ("record", &["enabled"]),
                _ => (
                    "record",
                    &["id", "fields", "needsReview", "links", "deleted"],
                ),
            },
            Action::Finance { action, .. } => match action {
                crate::finance::Command::List(_) => (
                    "list",
                    &["id", "date", "revision", "deleted", "needsReview"],
                ),
                crate::finance::Command::Balance { .. } => {
                    ("record", &["account", "balance", "currency", "scale"])
                }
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
                        "needsReview",
                    ],
                ),
            },
            Action::Search => ("record", &["ids"]),
            Action::Status => ("status", &["status"]),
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
                "list" | "record" => serde_json::from_str(&r.body).safe("E_PROTOCOL")?,
                "write" => json!({"id":r.body,"saved":"local"}),
                "status" => json!({"status":r.body}),
                _ => {
                    let result = if r.body.starts_with(['{', '[']) {
                        serde_json::from_str(&r.body).safe("E_PROTOCOL")?
                    } else {
                        Value::String(r.body.clone())
                    };
                    json!({"result":result})
                }
            };
            if self.kind == "list" {
                for row in value["items"].as_array_mut().ok_or("E_PROTOCOL")? {
                    self.project(row);
                }
            } else {
                self.project(&mut value);
            }
            return output(&format!("{value}\n"));
        }
        if self.kind == "list" && std::io::stdout().is_terminal() {
            let page: serde_json::Value = serde_json::from_str(&r.body).safe("E_PROTOCOL")?;
            for row in page["items"].as_array().ok_or("E_PROTOCOL")? {
                output(&format!(
                    "{}  {}\n",
                    row["date"].as_str().ok_or("E_PROTOCOL")?,
                    row["id"].as_str().ok_or("E_PROTOCOL")?
                ))?;
            }
            if let Some(cursor) = page["nextCursor"].as_str() {
                output(&format!("Следваща страница с --cursor {cursor}\n"))?;
            }
            return Ok(());
        }
        if self.kind == "write" && std::io::stdout().is_terminal() {
            output("Запазено на това устройство. ")?;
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
        "E_USAGE" => (2, Some("privatale --help")),
        "E_LOCKED" => (3, Some("privatale unlock")),
        "E_SYNC_UNAVAILABLE" => (4, Some("Проверете връзката и повторете.")),
        "E_ACCOUNT_CONFLICT" | "E_STALE_REVISION" | "E_CONFLICT" => {
            (5, Some("Прочетете актуалното състояние преди повторение."))
        }
        "E_SYNC_QUOTA" => (6, Some("Проверете квотата на акаунта.")),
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
            "Агентът заключва паметта си: нужен е memlock лимит поне 64 MiB (виж README, „memlock“)."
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
fn password(from_stdin: bool) -> Result<Zeroizing<String>> {
    secret(from_stdin, "Парола: ")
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
    drop(echo);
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
    fn waiting_limit_is_reported_to_the_caller() {
        assert_eq!(
            super::check(&super::Reply::failure("E_WAITING_LIMIT")),
            Err("E_WAITING_LIMIT")
        );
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
