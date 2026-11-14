# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 NC Software Engineering
#
# This file is part of privatale-cli.
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as published
# by the Free Software Foundation, version 3.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
# GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with this program. If not, see <https://www.gnu.org/licenses/>.
#
# PRD §11.10-style CLI end-to-end scenario against a REAL /sync/v1 server with
# a test harness (the private server runs it inside its isolated test network).
# Needs: PRIVATALE_BIN (privatale), PRIVATALE_MINT (sync-v1-conformance, with the
# harness environment it documents), PRIVATALE_SYNC_URL, PRIVATALE_SYNC_CA and
# PRIVATALE_E2E_OWNER/PRIVATALE_E2E_OTHER (harness owner slots with empty logs).
# Synthetic data only. Prints one JSON summary; never prints tokens, codes,
# passwords or journal text.
set -euo pipefail
: "${PRIVATALE_BIN:?}" "${PRIVATALE_MINT:?}" "${PRIVATALE_SYNC_URL:?}" "${PRIVATALE_SYNC_CA:?}"
: "${PRIVATALE_E2E_OWNER:?}" "${PRIVATALE_E2E_OTHER:?}"
umask 077
W=$(mktemp -d)
trap 'for p in a b c x; do pv "$p" agent stop >/dev/null 2>&1 || true; done; rm -rf "$W"' EXIT
LOG="$W/log"
PASS='synthetic-e2e-passphrase-4821'
checks=0
fail() { printf '{"status":"FAIL","check":"%s","passed":%d}\n' "$1" "$checks"; exit 1; }
ok() { checks=$((checks + 1)); }
pv() {
  local name=$1; shift
  mkdir -p "$W/$name/data" "$W/$name/keys" "$W/$name/run"
  "$PRIVATALE_BIN" --profile "$name" --data-dir "$W/$name/data" --key-dir "$W/$name/keys" \
    --runtime-dir "$W/$name/run" "$@" 2>>"$LOG"
}
expect_fail() { # code, then command
  local code=$1; shift
  : >"$W/err"
  if "$@" 2>"$W/err" >/dev/null; then fail "unexpected-success-$code"; fi
  grep -qx "$code" "$W/err" || fail "expected-$code-got-$(tr -cd 'A-Z_\n' <"$W/err" | tail -1)"
  ok
}
pverr() { local name=$1; shift; "$PRIVATALE_BIN" --profile "$name" --data-dir "$W/$name/data" --key-dir "$W/$name/keys" --runtime-dir "$W/$name/run" "$@"; }
server=(--server "$PRIVATALE_SYNC_URL" --ca "$PRIVATALE_SYNC_CA")
for p in a b c x; do "$PRIVATALE_MINT" --mint "$([ "$p" = x ] && echo "$PRIVATALE_E2E_OTHER" || echo "$PRIVATALE_E2E_OWNER")" "$W/$p.token"; done
first_id() { sed -n 's/.*"id":"\([0-9a-f]\{32\}\)".*/\1/p' | head -1; }
count() { grep -o '"id":"' | wc -l; }
field() { sed -n "s/.*\"$1\":\([0-9]*\).*/\1/p"; }

# Account creation, KEY-05 confirmation and join with the recovery code (KEY-06).
pv a account create --headless --password-stdin "${server[@]}" --token-file "$W/a.token" <<<"$PASS" >"$W/code"
grep -Eqx '([0-9a-f]{4}-){15}[0-9a-f]{4}' "$W/code" || fail "recovery-code-format"; ok
CODE=$(cat "$W/code")
WRONG="$([ "${CODE:0:1}" = f ] && echo e || echo f)${CODE:1}"
pv a unlock --password-stdin <<<"$PASS" >/dev/null
expect_fail E_NOT_CONFIRMED pverr a sync
expect_fail E_RECOVERY_CODE pverr b account join --headless --password-stdin --code-stdin "${server[@]}" --token-file "$W/b.token" <<<"$PASS"$'\n'"$WRONG"
expect_fail E_RECOVERY_CODE pverr a account confirm --code-stdin <<<"$WRONG"
pv a account confirm --code-stdin <<<"$CODE" >/dev/null; ok
expect_fail E_ALREADY_CONFIRMED pverr a account confirm --code-stdin <<<"$CODE"
expect_fail E_ACCOUNT_EXISTS pverr c account create --headless --password-stdin "${server[@]}" --token-file "$W/c.token" <<<"$PASS"
expect_fail E_RECOVERY_CODE pverr b account join --headless --password-stdin --code-stdin "${server[@]}" --token-file "$W/b.token" <<<"$PASS"$'\n'"$WRONG"
pv b account join --headless --password-stdin --code-stdin "${server[@]}" --token-file "$W/b.token" <<<"$PASS"$'\n'"$CODE" >/dev/null; ok
# Another account cannot open this account's recovery envelope.
expect_fail E_RECOVERY_CODE pverr x account join --headless --password-stdin --code-stdin "${server[@]}" --token-file "$W/x.token" <<<"$PASS"$'\n'"$CODE"

# Offline create -> encrypted store -> sync to the second profile.
ID=$(printf 'A: first line\n' | pv a add --date 2026-11-14)
[ "${#ID}" = 32 ] || fail "add"; ok
pv a sync >"$W/s"; [ "$(field pushed <"$W/s")" -ge 1 ] || fail "push"; ok
pv b unlock --password-stdin <<<"$PASS" >/dev/null
pv b sync >"$W/s"; [ "$(field applied <"$W/s")" -ge 1 ] || fail "pull-apply"; ok
[ "$(pv a show "$ID" | sha256sum)" = "$(pv b show "$ID" | sha256sum)" ] || fail "replicated-text"; ok

# Concurrent offline edits converge with both changes kept (CONF-01).
printf 'printf "A: offline edit\\n" >>"$1"\n' >"$W/edit-a.sh"
printf 'printf "B: offline edit\\n" >>"$1"\n' >"$W/edit-b.sh"
VISUAL="sh $W/edit-a.sh" pv a edit "$ID" >/dev/null
VISUAL="sh $W/edit-b.sh" pv b edit "$ID" >/dev/null
# Two records for the same day stay separate (CONF-07).
printf 'A: same day\n' | pv a add --date 2026-11-15 >/dev/null
printf 'B: same day\n' | pv b add --date 2026-11-15 >/dev/null
pv a sync >/dev/null; pv b sync >/dev/null; pv a sync >/dev/null
A=$(pv a show "$ID" | sha256sum); B=$(pv b show "$ID" | sha256sum)
[ "$A" = "$B" ] || fail "concurrent-convergence"; ok
pv a show "$ID" | grep -q 'A: offline edit' && pv a show "$ID" | grep -q 'B: offline edit' || fail "both-edits-kept"; ok
[ "$(pv a list | count)" = 3 ] && [ "$(pv b list | count)" = 3 ] || fail "same-day-records"; ok

# A third replica joins late and converges (2/3 devices).
pv c account join --headless --password-stdin --code-stdin "${server[@]}" --token-file "$W/c.token" <<<"$PASS"$'\n'"$CODE" >/dev/null
pv c unlock --password-stdin <<<"$PASS" >/dev/null
pv c sync >/dev/null
[ "$(pv c show "$ID" | sha256sum)" = "$A" ] && [ "$(pv c list | count)" = 3 ] || fail "third-replica"; ok
# A repeated round is idempotent: nothing new is applied or pushed.
pv c sync >"$W/s"; [ "$(field applied <"$W/s")" = 0 ] && [ "$(field pushed <"$W/s")" = 0 ] || fail "idempotent-round"; ok

# Lock and restore access: a locked agent refuses sync; unlock resumes it.
pv a lock >/dev/null
expect_fail E_LOCKED pverr a sync
expect_fail E_UNLOCK pverr a unlock --password-stdin <<<"wrong-synthetic-passphrase"
pv a unlock --password-stdin <<<"$PASS" >/dev/null
pv a sync >/dev/null; ok

# No secret leaks into diagnostics or plaintext profile files.
for p in a b c x; do
  t=$(cat "$W/$p.token")
  ! grep -qF "$t" "$LOG" || fail "token-in-log"
  ! grep -rqF "$t" "$W/$p" || fail "token-plaintext-at-rest"
done
! grep -qF "$PASS" "$LOG" || fail "password-in-log"
! grep -qF "$CODE" "$LOG" || fail "code-in-log"
! grep -rqF "$CODE" "$W/a" "$W/b" "$W/c" || fail "code-plaintext-at-rest"
! grep -rqF 'offline edit' "$W/a" "$W/b" "$W/c" || fail "journal-plaintext-at-rest"
ok
printf '{"status":"PASS","checks":%d}\n' "$checks"
