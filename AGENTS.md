# Linux CLI and synthetic profiles

Build with `cargo build --release --locked -p privatale-cli`. Use a fresh,
private test directory and tmpfs runtime. The agent needs a 64 MiB hard
memlock limit as described in [the Linux startup instructions](README.md#agent-memory-limit-memlock).

In Bash, this example creates an offline journal, searches it and checks
the lock boundary. The password belongs only to this disposable example.

```bash
set -eu
umask 077
sample=$(mktemp -d)
runtime=$(mktemp -d /dev/shm/privatale-example.XXXXXX)
pv() { target/release/privatale --profile synthetic --data-dir "$sample/data" --key-dir "$sample/keys" --runtime-dir "$runtime" "$@"; }
pv doctor
pv agent start
trap 'pv agent stop' EXIT
recovery=$(printf 'Synthetic-example-2026!\n' | pv profile init --headless --password-stdin --recovery-code-fd 3 3>&1 >/dev/null)
printf 'Synthetic-example-2026!\n' | pv unlock --password-stdin
printf '%s\n' "$recovery" | pv profile confirm --code-stdin
unset recovery
printf 'Blue paper kite' | pv add --date 2026-11-25
printf 'paper kite' | pv --json search
pv doctor --log
pv doctor --preview
pv lock
pv doctor
pv sync --scheduled
```

The preview prints the bounded diagnostic followed by its digest. To export
that reviewed version, pass a new output filename and its digest with
`doctor --export FILE --confirm DIGEST`. The encrypted diagnostic contains
phase, elapsed milliseconds and a result code.

For account fixtures, run `bash scripts/check-b32-host.sh --integration` to
exercise module selection and opening a task's linked contact across devices.
The [module guide](docs/architecture/adding-a-module.md) describes the interfaces.
Run the two-agent timer example with `bash scripts/check-b32-host.sh --schedule`.
A change to what a command prints must update the recorded transcripts:
`cargo test -p privatale-cli --test cli offline_command_output` and
`bash scripts/check-b32-host.sh --outputs` compare them, and the last section
of [core operations v1](docs/architecture/core-operations-v1.md) says how to
record them again.
For an installed profile, copy the two `config/systemd/privatale-sync@.*`
files into the user unit directory and reload it. Explicitly enable the
schedule with `systemctl --user enable --now privatale-sync@demo.timer`.
Stop it with `systemctl --user disable --now privatale-sync@demo.timer`.
The timer waits for an unlocked account profile. Manual exchange is `privatale
--profile demo sync`; a simultaneous invocation reports `running`.
