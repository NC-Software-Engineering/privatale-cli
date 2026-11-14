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
trap 'for p in a b c d x y z; do pv "$p" agent stop >/dev/null 2>&1 || true; done; rm -rf "$W"' EXIT
LOG="$W/log"
PASS='synthetic-e2e-passphrase-4821'
checks=0
# fd 3 keeps the result line visible even when a failing command's stdout is redirected.
exec 3>&1
fail() { printf '{"status":"FAIL","check":"%s","passed":%d}\n' "$1" "$checks" >&3; exit 1; }
# Any unexpected command failure reports its line only (never output or secrets).
set -E
trap 'fail "line-$LINENO"' ERR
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
for p in a b c d x y z; do "$PRIVATALE_MINT" --mint "$(case $p in [xyz]) echo "$PRIVATALE_E2E_OTHER";; *) echo "$PRIVATALE_E2E_OWNER";; esac)" "$W/$p.token"; done
first_id() { sed -n 's/.*"id":"\([0-9a-f]\{32\}\)".*/\1/p' | head -1; }
count() { grep -o '"id":"' | wc -l; }
field() { sed -n "s/.*\"$1\":\([0-9]*\).*/\1/p"; }
total() { grep -o "\"$1\":[0-9]*" | cut -d: -f2 | awk '{s += $1} END {print s + 0}'; }
copy_of() { grep -o '"copy":"[0-9a-f]\{32\}"[^}]*"source":"'"$1"'"' | head -1 | cut -d'"' -f4; }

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

# CONF-06: purge on A; B's unsent edit of that record becomes a new record + notice.
P=$(printf 'Purge candidate\n' | pv a add --date 2026-11-16)
pv a sync >/dev/null; pv b sync >/dev/null
VISUAL="sh $W/edit-b.sh" pv b edit "$P" >/dev/null
expect_fail E_CONFIRM_REQUIRED pverr a purge "$P"
expect_fail E_NOT_DELETED pverr a purge "$P" --yes
pv a rm "$P" >/dev/null; pv a purge "$P" --yes >/dev/null
expect_fail E_NOT_FOUND pverr a show "$P"
pv a sync >/dev/null
pv b sync >"$W/s"; [ "$(field rejected <"$W/s")" -ge 1 ] && [ "$(field notices <"$W/s")" -ge 1 ] || fail "purge-conflict-notice"; ok
! pv b list | grep -q "$P" || fail "purged-record-resurrected"; ok
PC=$(pv b notices | copy_of "$P"); [ "${#PC}" = 32 ] || fail "purge-copy"
pv b show "$PC" | grep -q 'B: offline edit' || fail "purge-copy-text"; ok
pv a sync >/dev/null; pv c sync >/dev/null
pv a show "$PC" | grep -q 'B: offline edit' && pv c show "$PC" | grep -q 'B: offline edit' || fail "purge-copy-replicated"; ok
expect_fail E_NOT_FOUND pverr c show "$P"

# CONF-08: A redacts and forgets the history; B's offline edit of the old epoch
# is rebased or kept as a copy, and the old text is gone everywhere.
F=$(printf 'Line with SECRET-OLD-4821\n' | pv a add --date 2026-11-17)
pv a sync >/dev/null; pv b sync >/dev/null; pv c sync >/dev/null
VISUAL="sh $W/edit-b.sh" pv b edit "$F" >/dev/null
# The trusted-editor check refuses a replaced file (sed -i renames): rewrite in place.
printf 't=$(sed "s/SECRET-OLD-4821/[removed]/" "$1"); printf "%%s\\n" "$t" >"$1"\n' >"$W/redact.sh"
VISUAL="sh $W/redact.sh" pv a edit "$F" >/dev/null
pv a forget "$F" >/dev/null
pv a sync >/dev/null
pv b sync >"$W/s"; [ "$(field rejected <"$W/s")" -ge 1 ] || fail "stale-epoch-refused"; ok
pv a sync >/dev/null; pv c sync >/dev/null; pv b sync >/dev/null
for p in a b c; do
  pv "$p" show "$F" | grep -q '\[removed\]' || fail "forget-new-epoch-$p"
  ! pv "$p" show "$F" | grep -q 'SECRET-OLD' || fail "forget-old-text-$p"
done; ok
FC=$(pv b notices | copy_of "$F")
if [ -n "$FC" ]; then
  pv b show "$FC" | grep -q 'B: offline edit' && ! pv b show "$FC" | grep -q 'SECRET-OLD' || fail "forget-copy"
else
  pv b show "$F" | grep -q 'B: offline edit' || fail "forget-rebased"
fi; ok

# SYNC-08: after 91 idle days the server answers cursor_expired; a full sync
# keeps local state and converges.
"$PRIVATALE_MINT" --advance-days 91
printf 'A: after the break\n' | pv a add --date 2026-11-18 >/dev/null
pv a sync >/dev/null
pv b sync >"$W/s"; [ "$(field resets <"$W/s")" -ge 1 ] || fail "inactive-reset"; ok
[ "$(pv a list | count)" = "$(pv b list | count)" ] && [ "$(pv a show "$ID" | sha256sum)" = "$(pv b show "$ID" | sha256sum)" ] || fail "inactive-converged"; ok

# STO-06: a record above the 1 MiB inline limit travels as a blob.
head -c 900000 /dev/urandom | base64 -w 76 >"$W/big.txt"
BIGLINE=$(sed -n 2p "$W/big.txt")
G=$(pv a add --date 2026-11-20 <"$W/big.txt")
pv a sync >"$W/s"; [ "$(field pushed <"$W/s")" -ge 1 ] || fail "large-push"; ok
pv b sync >/dev/null; pv c sync >/dev/null
GH=$(pv a show "$G" | sha256sum)
[ "$(pv b show "$G" | sha256sum)" = "$GH" ] && [ "$(pv c show "$G" | sha256sum)" = "$GH" ] || fail "large-replicated"
[ "$(pv b show "$G" | wc -c)" -gt 1100000 ] || fail "large-size"; ok

# SYNC-12/CONF-14/KEY-07/CONF-13: devices, revoke with AMK rotation, an
# offline device that still sends with the previous key version.
dev_id() { pv "$1" devices | tr '}' '\n' | grep '"this":true' | grep -o '"id":"[0-9a-f-]\{36\}"' | cut -d'"' -f4; }
pv a devices >"$W/devs"
[ "$(grep -o '"key":true' "$W/devs" | wc -l)" -ge 3 ] && grep -q '"this":true' "$W/devs" || fail "devices-listed"; ok
CDEV=$(dev_id c); ADEV=$(dev_id a)
[ "${#CDEV}" = 36 ] && [ "${#ADEV}" = 36 ] || fail "device-ids"
printf 'printf "B: before rotation\\n" >>"$1"\n' >"$W/edit-b2.sh"
VISUAL="sh $W/edit-b2.sh" pv b edit "$ID" >/dev/null
expect_fail E_CONFIRM_REQUIRED pverr a revoke "$CDEV"
expect_fail E_REVOKE_SELF pverr a revoke "$ADEV" --yes
pv a revoke "$CDEV" --yes >"$W/rot"
[ "$(field keyVersion <"$W/rot")" = 2 ] && [ "$(field devices <"$W/rot")" = 2 ] && grep -q '"won":true' "$W/rot" || fail "revoke-rotates"; ok
printf 'printf "A: after rotation\\n" >>"$1"\n' >"$W/edit-a2.sh"
VISUAL="sh $W/edit-a2.sh" pv a edit "$ID" >/dev/null
pv a sync >/dev/null
pv b sync >"$W/s"; [ "$(field pushed <"$W/s")" -ge 1 ] && [ "$(field applied <"$W/s")" -ge 1 ] || fail "old-key-push-and-new-key-pull"; ok
pv a sync >/dev/null
for p in a b; do
  pv "$p" show "$ID" | grep -q 'B: before rotation' && pv "$p" show "$ID" | grep -q 'A: after rotation' || fail "rotation-merge-$p"
done
[ "$(pv a show "$ID" | sha256sum)" = "$(pv b show "$ID" | sha256sum)" ] || fail "rotation-converged"; ok
expect_fail E_SYNC_DEVICE pverr c sync
pv a devices | tr '}' '\n' | grep "\"id\":\"$CDEV\"" | grep -q '"status":"revoked"' || fail "revoked-listed"; ok
# A device joining with the recovery code after the rotation opens version 2.
pv d account join --headless --password-stdin --code-stdin "${server[@]}" --token-file "$W/d.token" <<<"$PASS"$'\n'"$CODE" >/dev/null
pv d unlock --password-stdin <<<"$PASS" >/dev/null
pv d sync >/dev/null
[ "$(pv d show "$ID" | sha256sum)" = "$(pv a show "$ID" | sha256sum)" ] && [ "$(pv d show "$G" | sha256sum)" = "$GH" ] || fail "recovery-join-after-rotation"; ok
# A second rotation reaches every active device through its device envelope.
pv b rotate-key >"$W/rot"
[ "$(field keyVersion <"$W/rot")" = 3 ] && [ "$(field devices <"$W/rot")" = 3 ] || fail "rotate-key"; ok
printf 'printf "B: version three\\n" >>"$1"\n' >"$W/edit-b3.sh"
printf 'printf "D: version three\\n" >>"$1"\n' >"$W/edit-d.sh"
VISUAL="sh $W/edit-b3.sh" pv b edit "$ID" >/dev/null
pv b sync >/dev/null
pv d sync >"$W/s"; [ "$(field applied <"$W/s")" -ge 1 ] || fail "v3-item-applied"
pv d show "$ID" | grep -q 'B: version three' || fail "v3-reached-d"
VISUAL="sh $W/edit-d.sh" pv d edit "$ID" >/dev/null
pv d sync >/dev/null; pv a sync >/dev/null; pv b sync >/dev/null
for p in a b; do pv "$p" show "$ID" | grep -q 'D: version three' || fail "v3-reached-$p"; done
[ "$(pv a show "$ID" | sha256sum)" = "$(pv d show "$ID" | sha256sum)" ] || fail "v3-converged"; ok

# Second account: STO-05 compaction and CONF-09 (cursor older than the compaction).
pv x account create --headless --password-stdin "${server[@]}" --token-file "$W/x.token" <<<"$PASS" >"$W/code2"
CODE2=$(cat "$W/code2")
pv x unlock --password-stdin <<<"$PASS" >/dev/null
pv x account confirm --code-stdin <<<"$CODE2" >/dev/null
L=$(printf 'Long log\n' | pv x add --date 2026-11-19)
pv x sync >/dev/null
pv y account join --headless --password-stdin --code-stdin "${server[@]}" --token-file "$W/y.token" <<<"$PASS"$'\n'"$CODE2" >/dev/null
pv y unlock --password-stdin <<<"$PASS" >/dev/null
pv y sync >/dev/null
printf 'printf "Y: unsent while offline\\n" >>"$1"\n' >"$W/edit-y.sh"
VISUAL="sh $W/edit-y.sh" pv y edit "$L" >/dev/null
printf 'printf "n\\n" >>"$1"\n' >"$W/edit-n.sh"
: >"$W/sx"
for i in $(seq 1 230); do
  VISUAL="sh $W/edit-n.sh" pv x edit "$L" >/dev/null
  if [ $((i % 46)) = 0 ]; then pv x sync >>"$W/sx"; echo >>"$W/sx"; fi
done
pv x sync >>"$W/sx"; echo >>"$W/sx"
[ "$(total compacted <"$W/sx")" -ge 1 ] || fail "compaction-uploaded"; ok
pv y sync >"$W/s"; [ "$(field resets <"$W/s")" -ge 1 ] && [ "$(field pushed <"$W/s")" -ge 1 ] || fail "expired-cursor-reset"; ok
pv x sync >/dev/null; pv y sync >/dev/null
[ "$(pv x show "$L" | sha256sum)" = "$(pv y show "$L" | sha256sum)" ] || fail "reset-convergence"
pv x show "$L" | grep -q 'Y: unsent while offline' || fail "unsent-edit-kept"
[ "$(pv x show "$L" | grep -c '^n$')" = 230 ] || fail "all-edits-kept"; ok
pv z account join --headless --password-stdin --code-stdin "${server[@]}" --token-file "$W/z.token" <<<"$PASS"$'\n'"$CODE2" >/dev/null
pv z unlock --password-stdin <<<"$PASS" >/dev/null
pv z sync >"$W/s"
[ "$(pv z show "$L" | sha256sum)" = "$(pv x show "$L" | sha256sum)" ] || fail "fresh-replica-after-compaction"
[ "$(field received <"$W/s")" -lt 100 ] || fail "log-not-compacted-$(field received <"$W/s")"; ok

# No secret leaks into diagnostics or plaintext profile files.
for p in a b c d x y z; do
  t=$(cat "$W/$p.token")
  ! grep -qF "$t" "$LOG" || fail "token-in-log"
  ! grep -rqF "$t" "$W/$p" || fail "token-plaintext-at-rest"
done
! grep -qF "$PASS" "$LOG" || fail "password-in-log"
for k in "$CODE" "$CODE2"; do
  ! grep -qF "$k" "$LOG" || fail "code-in-log"
  ! grep -rqF "$k" "$W/a" "$W/b" "$W/c" "$W/d" "$W/x" "$W/y" "$W/z" || fail "code-plaintext-at-rest"
done
for t in 'offline edit' 'SECRET-OLD-4821' 'unsent while offline' 'after rotation' "$BIGLINE"; do
  ! grep -rqF "$t" "$W/a" "$W/b" "$W/c" "$W/d" "$W/x" "$W/y" "$W/z" || fail "journal-plaintext-at-rest"
done
! grep -qF "$BIGLINE" "$LOG" || fail "journal-in-log"
rm -f "$W/big.txt"
ok
printf '{"status":"PASS","checks":%d}\n' "$checks" >&3
