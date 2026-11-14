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
    #[command(subcommand)]
    command: Action,
}
#[derive(Subcommand)]
enum Action {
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
    /// Добавяне на Markdown от stdin (не от аргумент).
    Add {
        #[arg(long)]
        date: Option<String>,
    },
    /// Създаване чрез доверения $VISUAL/$EDITOR.
    New {
        #[arg(long)]
        date: Option<String>,
    },
    List,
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
    Forget {
        id: String,
    },
    /// Окончателно изтриване на вече изтрит запис (CONF-06); необратимо, изисква --yes.
    Purge {
        id: String,
        #[arg(long)]
        yes: bool,
    },
    /// Известия от синхронизацията (конфликтни копия, изтрити записи).
    Notices,
    /// Свързване на профила с акаунт на sync сървър (код за възстановяване).
    Account {
        #[command(subcommand)]
        action: AccountAction,
    },
    /// Един sync кръг: изпращане, изтегляне и прилагане (агентът трябва да е отключен).
    Sync,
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
}
#[derive(Subcommand)]
enum AccountAction {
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
    p.prepare()?;
    Ok(p)
}
pub fn run() -> Result<()> {
    let a = match Args::try_parse() {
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
            emit(request(&p, r)?, true)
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
            emit(request(&p, r)?, true)
        }
        Action::Agent {
            action: AgentAction::Run { timeout_seconds },
        } => agent::serve(&p, Duration::from_secs(timeout_seconds)),
        Action::Agent {
            action: AgentAction::Start { timeout_seconds },
        } => {
            start(&p, timeout_seconds)?;
            output("running\n")
        }
        Action::Agent {
            action: AgentAction::Stop,
        } => emit(request(&p, Request::new("stop"))?, true),
        Action::Unlock { password_stdin } => {
            let c = Config::read(&p)?;
            start(&p, 900)?;
            let mut r = Request::new("unlock");
            if c.headless {
                r.password = password(password_stdin)?.to_string();
            } else if password_stdin {
                return Err("E_BACKEND");
            }
            emit(request(&p, r)?, true)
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
            output(&reply.body)?;
            output("\n")
        }
        Action::Account {
            action: AccountAction::Confirm { code_stdin },
        } => {
            let mut r = Request::new("account-confirm");
            r.code = secret(code_stdin, "Код за възстановяване: ")?.to_string();
            emit(request(&p, r)?, true)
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
            emit(request(&p, r)?, true)
        }
        Action::Sync => emit(request(&p, Request::new("sync"))?, true),
        Action::Lock => emit(request(&p, Request::new("lock"))?, true),
        Action::Status => emit(request(&p, Request::new("status"))?, true),
        Action::List => emit(request(&p, Request::new("list"))?, true),
        Action::Show { id } => {
            crate::id(&id)?;
            let terminal = std::io::stdout().is_terminal();
            let mut r = Request::new(if terminal { "view" } else { "show" });
            r.id = id;
            let reply = request(&p, r)?;
            check(&reply)?;
            if terminal {
                output(&terminal_text(&reply.body))
            } else {
                emit(reply, false)
            }
        }
        Action::Add { date } => {
            let body = input()?;
            add(&p, &body, date)
        }
        Action::New { date } => {
            let state = request(&p, Request::new("status"))?;
            check(&state)?;
            if state.body != "unlocked" {
                return Err("E_LOCKED");
            }
            let body = editor(&p, "")?;
            add(&p, &body, date)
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
            emit(request(&p, update)?, true)
        }
        Action::Rm { id } => revised(&p, "rm", id),
        Action::Forget { id } => revised(&p, "forget", id),
        Action::Purge { id, yes } => {
            if !yes {
                return Err("E_CONFIRM_REQUIRED");
            }
            revised(&p, "purge", id)
        }
        Action::Notices => emit(request(&p, Request::new("notices"))?, true),
        Action::Devices => emit(request(&p, Request::new("devices"))?, true),
        Action::Revoke { device, yes } => {
            if !yes {
                return Err("E_CONFIRM_REQUIRED");
            }
            crate::sync_v1::wire::parse_uuid(&device).map_err(|_| "E_DEVICE_ID")?;
            let mut r = Request::new("revoke");
            r.id = device;
            emit(request(&p, r)?, true)
        }
        Action::RotateKey => emit(request(&p, Request::new("rotate"))?, true),
    }
}
/// An operation bound to the record's current revision (stale writes are refused).
fn revised(p: &Paths, op: &str, id: String) -> Result<()> {
    crate::id(&id)?;
    let mut show = Request::new("revision");
    show.id = id.clone();
    let current = request(p, show)?;
    check(&current)?;
    let mut r = Request::new(op);
    r.id = id;
    r.revision = current.revision;
    emit(request(p, r)?, true)
}
fn add(p: &Paths, body: &str, date: Option<String>) -> Result<()> {
    let mut r = Request::new("add");
    r.body = body.to_owned();
    r.date = match date {
        Some(d) => d,
        None => today()?,
    };
    emit(request(p, r)?, true)
}
fn request(p: &Paths, r: Request) -> Result<Reply> {
    agent::call(p, &r)
}
fn check(r: &Reply) -> Result<()> {
    if r.ok {
        return Ok(());
    }
    Err(match r.code.as_str() {
        "E_WEAK_PASSWORD" => "E_WEAK_PASSWORD",
        "E_EXISTS" => "E_EXISTS",
        "E_BUSY" => "E_BUSY",
        "E_LOCKED" => "E_LOCKED",
        "E_UNLOCK" => "E_UNLOCK",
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
        "E_NO_ACCOUNT" => "E_NO_ACCOUNT",
        "E_NOT_CONFIRMED" => "E_NOT_CONFIRMED",
        "E_ALREADY_CONFIRMED" => "E_ALREADY_CONFIRMED",
        "E_SYNC_AUTH" => "E_SYNC_AUTH",
        "E_SYNC_DEVICE" => "E_SYNC_DEVICE",
        "E_SYNC_QUOTA" => "E_SYNC_QUOTA",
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
        _ => "E_AGENT",
    })
}
fn emit(r: Reply, newline: bool) -> Result<()> {
    check(&r)?;
    output(&r.body)?;
    if newline {
        output("\n")?;
    }
    Ok(())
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
    fn terminal_controls_are_inert_but_stored_markdown_is_not_normalized() {
        let input = "hello\u{1b}]52;c;evil\u{7}\n🦀\r";
        let result = super::terminal_text(input);
        assert!(!result.contains('\u{1b}') && !result.contains('\u{7}') && !result.contains('\r'));
        assert!(result.contains("\n🦀"));
    }
}
