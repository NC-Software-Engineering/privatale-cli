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
trap 'for p in a b c d m w x y z; do pv "$p" agent stop >/dev/null 2>&1 || true; done; rm -rf "$W"' EXIT
LOG="$W/log"
PASS='synthetic-e2e-passphrase-4821'
checks=0
# fd 3 keeps the result line visible even when a failing command's stdout is redirected.
exec 3>&1
# The last fixed error code (E_...) the CLI printed is reported too; never other output.
fail() {
  local code
  code=$(grep -Ex 'E_[A-Z_]+' "$LOG" 2>/dev/null | tail -1)
  printf '{"status":"FAIL","check":"%s","passed":%d,"lastCode":"%s"}\n' "$1" "$checks" "$code" >&3
  exit 1
}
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
  # Failure output is scanned for leaks with everything else at the end.
  cat "$W/err" >>"$LOG"
  grep -qx "$code" "$W/err" || fail "expected-$code-got-$(tr -cd 'A-Z_\n' <"$W/err" | tail -1)"
  ok
}
# Same text of record $3 on profiles $1 and $2; a failing `show` never counts
# as equal (two empty outputs would).
same() {
  local x y
  x=$(pv "$1" show "$3" | sha256sum) || return 1
  y=$(pv "$2" show "$3" | sha256sum) || return 1
  [ "$x" = "$y" ]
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
# The code stays in a shell variable: it reaches this script through a pipe and
# is never written to a file.
CODE=$(pv a account create --headless --password-stdin "${server[@]}" --token-file "$W/a.token" <<<"$PASS")
[[ $CODE =~ ^([0-9a-f]{4}-){15}[0-9a-f]{4}$ ]] || fail "recovery-code-format"; ok
WRONG="$([ "${CODE:0:1}" = f ] && echo e || echo f)${CODE:1}"
pv a unlock --password-stdin <<<"$PASS" >/dev/null
expect_fail E_NOT_CONFIRMED pverr a sync
expect_fail E_RECOVERY_CODE pverr b account join --headless --password-stdin --code-stdin "${server[@]}" --token-file "$W/b.token" <<<"$PASS"$'\n'"$WRONG"
expect_fail E_RECOVERY_CODE pverr a account confirm --code-stdin <<<"$WRONG"
# A crash after the server committed the envelope can leave this exact sealed
# pending state on disk. Restore it while locked and repeat with the same code.
cp "$W/a/data/a/account.pte" "$W/a.pending.pte"
pv a account confirm --code-stdin <<<"$CODE" >/dev/null; ok
pv a lock >/dev/null
cp "$W/a.pending.pte" "$W/a/data/a/account.pte"
pv a unlock --password-stdin <<<"$PASS" >/dev/null
pv a account confirm --code-stdin <<<"$CODE" >/dev/null; ok
expect_fail E_ALREADY_CONFIRMED pverr a account confirm --code-stdin <<<"$CODE"
expect_fail E_ACCOUNT_EXISTS pverr c account create --headless --password-stdin "${server[@]}" --token-file "$W/c.token" <<<"$PASS"
expect_fail E_RECOVERY_CODE pverr b account join --headless --password-stdin --code-stdin "${server[@]}" --token-file "$W/b.token" <<<"$PASS"$'\n'"$WRONG"
pv b account join --headless --password-stdin --code-stdin "${server[@]}" --token-file "$W/b.token" <<<"$PASS"$'\n'"$CODE" >/dev/null; ok
# A certificate the configured CA did not issue is a TLS error, not "unavailable".
cat >"$W/unrelated-ca.pem" <<'PEM'
-----BEGIN CERTIFICATE-----
MIIBnzCCAUWgAwIBAgIURdo9oPossfRC9HYSEClK9Xb4DlEwCgYIKoZIzj0EAwIw
JTEjMCEGA1UEAwwacHJpdmF0YWxlLWUyZS11bnJlbGF0ZWQtY2EwHhcNMjYxMTE0
MjA0ODMyWhcNMzYxMTExMjA0ODMyWjAlMSMwIQYDVQQDDBpwcml2YXRhbGUtZTJl
LXVucmVsYXRlZC1jYTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABM+zXPVrksqn
qi5uG55YhjkDUqd3zHLbb+nNkEpEJof0H6NuQpNBg1q1vI5P3qFaiJhchhHu/mrr
PVqALfWGnG6jUzBRMB0GA1UdDgQWBBQjGPyOCyThh6DMegvPb8pBuG/iIjAfBgNV
HSMEGDAWgBQjGPyOCyThh6DMegvPb8pBuG/iIjAPBgNVHRMBAf8EBTADAQH/MAoG
CCqGSM49BAMCA0gAMEUCIQDnFW2ogScYEuR2Bzdh+PRIFQQU0d8fW/k7yiEK14WY
RwIgYQSUld26cFa/UiskXbyka+iEjciEP+61auLb6akgvaU=
-----END CERTIFICATE-----
PEM
expect_fail E_SYNC_TLS pverr w account join --headless --password-stdin --code-stdin --server "$PRIVATALE_SYNC_URL" --ca "$W/unrelated-ca.pem" --token-file "$W/b.token" <<<"$PASS"$'\n'"$CODE"
# The agent locks all its memory: below a 64 MiB memlock limit it refuses to
# start instead of aborting halfway through a large write.
low() { (ulimit -l 8192 && pverr "$@"); }
expect_fail E_MEMLOCK_LIMIT low m profile init --headless --password-stdin --recovery-code-fd 3 3>/dev/null <<<"$PASS"
# Another account cannot open this account's recovery envelope.
expect_fail E_RECOVERY_CODE pverr x account join --headless --password-stdin --code-stdin "${server[@]}" --token-file "$W/x.token" <<<"$PASS"$'\n'"$CODE"

# Offline create -> encrypted store -> sync to the second profile.
ID=$(printf 'A: first line\n' | pv a add --date 2026-11-14)
[ "${#ID}" = 32 ] || fail "add"; ok
pv a sync >"$W/s"; [ "$(field pushed <"$W/s")" -ge 1 ] || fail "push"; ok
pv b unlock --password-stdin <<<"$PASS" >/dev/null
pv b sync >"$W/s"; [ "$(field applied <"$W/s")" -ge 1 ] || fail "pull-apply"; ok
same a b "$ID" || fail "replicated-text"; ok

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
CH=$(pv c show "$ID" | sha256sum)
[ "$CH" = "$A" ] && [ "$(pv c list | count)" = 3 ] || fail "third-replica"; ok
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
# Only the record itself: the copy made from B's edit names it in "copyOf".
! pv b list | grep -q "\"id\":\"$P\"" || fail "purged-record-resurrected"; ok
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

# CONF-08 (sync-v1 §5.7): an edit B stored that A had not pulled survives A's
# forget on every device; with an account the forget is made by the next sync.
H=$(printf 'Record before the forget\n' | pv a add --date 2026-11-17)
pv a sync >/dev/null; pv b sync >/dev/null; pv c sync >/dev/null
printf 'printf "B: stored before the forget\\n" >>"$1"\n' >"$W/edit-b-stored.sh"
VISUAL="sh $W/edit-b-stored.sh" pv b edit "$H" >/dev/null
pv b sync >/dev/null
[ "$(pv a forget "$H")" = "forget-pending" ] || fail "forget-pending"
pv a sync >"$W/s"; [ "$(field forgets <"$W/s")" = 1 ] && [ "$(field held <"$W/s")" = 0 ] || fail "forget-after-pull"; ok
pv b sync >/dev/null; pv c sync >/dev/null
for p in a b c; do
  pv "$p" show "$H" | grep -q 'B: stored before the forget' || fail "forget-kept-unseen-edit-$p"
done
same a b "$H" && same a c "$H" || fail "forget-converged"; ok

# SYNC-08: after 91 idle days the server answers cursor_expired; a full sync
# keeps local state and converges.
"$PRIVATALE_MINT" --advance-days 91
printf 'A: after the break\n' | pv a add --date 2026-11-18 >/dev/null
pv a sync >/dev/null
pv b sync >"$W/s"; [ "$(field resets <"$W/s")" -ge 1 ] || fail "inactive-reset"; ok
[ "$(pv a list | count)" = "$(pv b list | count)" ] && same a b "$ID" || fail "inactive-converged"; ok

# STO-06: a record above the 1 MiB inline limit travels as a blob.
head -c 900000 /dev/urandom | base64 -w 76 >"$W/big.txt"
BIGLINE=$(sed -n 2p "$W/big.txt")
G=$(pv a add --date 2026-11-20 <"$W/big.txt")
pv a sync >"$W/s"; [ "$(field pushed <"$W/s")" -ge 1 ] || fail "large-push"; ok
pv b sync >/dev/null; pv c sync >/dev/null
GH=$(pv a show "$G" | sha256sum)
same a b "$G" && same a c "$G" || fail "large-replicated"
[ "$(pv b show "$G" | wc -c)" -gt 1100000 ] || fail "large-size"; ok

# CONF-12: an attachment's file is uploaded (as a media blob) before the change
# that adds it; another device downloads and verifies it.
head -c 9437201 /dev/urandom >"$W/file.bin" # three 4 MiB upload chunks
printf 'MEDIA-PLAINTEXT-MARKER-4821' >>"$W/file.bin"
FSUM=$(sha256sum <"$W/file.bin")
M=$(printf 'Record with a file\n' | pv a add --date 2026-11-21)
AT=$(pv a attachment add "$M" "$W/file.bin" --mime application/octet-stream)
[ "${#AT}" = 32 ] || fail "attach"; ok
pv a sync >"$W/s"; [ "$(field mediaUploaded <"$W/s")" = 1 ] || fail "media-uploaded"; ok
pv b sync >/dev/null; pv c sync >/dev/null
pv b attachment list "$M" | grep -q "\"id\":\"$AT\"" || fail "attachment-listed"
pv b attachment get "$M" "$AT" --out "$W/b-file.bin" >/dev/null
[ "$(sha256sum <"$W/b-file.bin")" = "$FSUM" ] || fail "attachment-bytes"; ok
expect_fail E_EXISTS pverr b attachment get "$M" "$AT" --out "$W/b-file.bin"
rm -f "$W/b-file.bin"
# A removes the file while C renames it, both offline: a review on both, as
# for CONF-05. C restores it, and the file is still there for everyone.
pv a attachment remove "$M" "$AT" >/dev/null
printf 'caption from C' | pv c attachment caption "$M" "$AT" >/dev/null
pv a sync >/dev/null; pv c sync >/dev/null; pv a sync >/dev/null
for p in a c; do pv "$p" attachment list "$M" | grep -q '"review":true' || fail "attachment-review-$p"; done; ok
expect_fail E_DELETED pverr c attachment get "$M" "$AT" --out "$W/c-file.bin"
expect_fail E_REVIEW_REQUIRED pverr a attachment restore "$M" "$AT"
pv c attachment review "$M" "$AT" --restore >/dev/null
pv c sync >/dev/null; pv a sync >/dev/null; pv b sync >/dev/null
for p in a b c; do
  pv "$p" attachment list "$M" >"$W/al"
  grep -q '"caption":"caption from C"' "$W/al" && grep -q '"deleted":false' "$W/al" && grep -q '"review":false' "$W/al" || fail "attachment-restored-$p"
done
pv c attachment get "$M" "$AT" --out "$W/c-file.bin" >/dev/null
[ "$(sha256sum <"$W/c-file.bin")" = "$FSUM" ] || fail "restored-file"; ok
rm -f "$W/c-file.bin" "$W/al"
# Purging the record deletes its file on the server and on every device.
pv a rm "$M" >/dev/null; pv a purge "$M" --yes >/dev/null
pv a sync >"$W/s"; [ "$(field mediaReleased <"$W/s")" = 1 ] || fail "media-released"; ok
pv b sync >/dev/null; pv c sync >/dev/null
for p in a b c; do
  [ -z "$(find "$W/$p/data" -path '*/media/*' -type f)" ] || fail "media-left-$p"
done; ok
expect_fail E_NOT_FOUND pverr b attachment list "$M"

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
same a b "$ID" || fail "rotation-converged"; ok
expect_fail E_SYNC_DEVICE pverr c sync
pv a devices | tr '}' '\n' | grep "\"id\":\"$CDEV\"" | grep -q '"status":"revoked"' || fail "revoked-listed"; ok
# A device joining with the recovery code after the rotation opens version 2.
pv d account join --headless --password-stdin --code-stdin "${server[@]}" --token-file "$W/d.token" <<<"$PASS"$'\n'"$CODE" >/dev/null
pv d unlock --password-stdin <<<"$PASS" >/dev/null
pv d sync >/dev/null
same d a "$ID" && same d a "$G" || fail "recovery-join-after-rotation"; ok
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
same a d "$ID" || fail "v3-converged"; ok

# CONF-10: B's database is rolled back in place (same files, older contents),
# which the local binding cannot see; the server's pushedSeq can. Restoring
# gives the store a new peer, and the device catches up with its own edit.
pv b sync >/dev/null
SB=$(dirname "$(find "$W/b/data" -name state.db | head -1)")
pv b agent stop >/dev/null
mkdir "$W/b-backup"
for f in "$SB"/*; do if [ -f "$f" ]; then cp -p "$f" "$W/b-backup/"; fi; done
pv b unlock --password-stdin <<<"$PASS" >/dev/null
printf 'printf "B: after the backup\\n" >>"$1"\n' >"$W/edit-b4.sh"
VISUAL="sh $W/edit-b4.sh" pv b edit "$ID" >/dev/null
pv b sync >/dev/null
pv b agent stop >/dev/null
for f in "$W/b-backup"/*; do cat "$f" >"$SB/$(basename "$f")"; done
rm -rf "$W/b-backup"
pv b unlock --password-stdin <<<"$PASS" >/dev/null
! pv b show "$ID" | grep -q 'B: after the backup' || fail "rollback-not-applied"
expect_fail E_RESTORE_REQUIRED pverr b sync
pv b agent stop >/dev/null
pv b profile restore --password-stdin <<<"$PASS" >/dev/null
pv b unlock --password-stdin <<<"$PASS" >/dev/null
pv b sync >/dev/null; pv b sync >/dev/null
pv b show "$ID" | grep -q 'B: after the backup' || fail "restored-device-catches-up"
pv a sync >/dev/null; pv b sync >/dev/null
same a b "$ID" || fail "restored-device-converges"; ok

# Second account: STO-05 compaction and CONF-09 (cursor older than the compaction).
CODE2=$(pv x account create --headless --password-stdin "${server[@]}" --token-file "$W/x.token" <<<"$PASS")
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
same x y "$L" || fail "reset-convergence"
pv x show "$L" | grep -q 'Y: unsent while offline' || fail "unsent-edit-kept"
[ "$(pv x show "$L" | grep -c '^n$')" = 230 ] || fail "all-edits-kept"; ok
pv z account join --headless --password-stdin --code-stdin "${server[@]}" --token-file "$W/z.token" <<<"$PASS"$'\n'"$CODE2" >/dev/null
pv z unlock --password-stdin <<<"$PASS" >/dev/null
pv z sync >"$W/s"
same z x "$L" || fail "fresh-replica-after-compaction"
[ "$(field received <"$W/s")" -lt 100 ] || fail "log-not-compacted-$(field received <"$W/s")"; ok

# No secret leaks into diagnostics or plaintext profile files.
for p in a b c d x y z; do
  t=$(cat "$W/$p.token")
  ! grep -qF "$t" "$LOG" || fail "token-in-log"
  ! grep -rqF "$t" "$W/$p" || fail "token-plaintext-at-rest"
done
! grep -qF "$PASS" "$LOG" || fail "password-in-log"
! grep -rqF "$PASS" "$W/a" "$W/b" "$W/c" "$W/d" "$W/x" "$W/y" "$W/z" || fail "password-at-rest"
# Encoded forms of a secret too: base64 at every alignment (the stable middle)
# and hex. Compressed plaintext cannot be found this way; the stores are
# encrypted, so no form of the text belongs in them.
encodings() {
  local s=$1 pre
  for pre in '' 'x' 'xx'; do printf '%s%s' "$pre" "$s" | base64 -w0 | cut -c5- | sed 's/.\{4\}$//'; echo; done
  printf '%s' "$s" | od -An -tx1 | tr -d ' \n'; echo
}
for k in "$CODE" "$CODE2"; do
  ! grep -qF "$k" "$LOG" || fail "code-in-log"
  # The whole work directory: profiles, tokens and this script's own files.
  ! grep -rqF "$k" "$W" || fail "code-plaintext-at-rest"
done
for t in 'offline edit' 'SECRET-OLD-4821' 'unsent while offline' 'after rotation' 'after the backup' "$BIGLINE" 'MEDIA-PLAINTEXT-MARKER-4821' 'caption from C' 'stored before the forget'; do
  ! grep -rqF "$t" "$W/a" "$W/b" "$W/c" "$W/d" "$W/x" "$W/y" "$W/z" || fail "journal-plaintext-at-rest"
  ! grep -qF "$t" "$LOG" || fail "journal-in-log"
done
for t in 'B: offline edit' 'SECRET-OLD-4821' 'Y: unsent while offline' 'MEDIA-PLAINTEXT-MARKER-4821' "$PASS" "$CODE"; do
  while IFS= read -r e; do
    [ -n "$e" ] || continue
    ! grep -rqF "$e" "$W/a" "$W/b" "$W/c" "$W/d" "$W/x" "$W/y" "$W/z" "$LOG" || fail "encoded-secret-at-rest"
  done < <(encodings "$t")
done
! grep -qF "$BIGLINE" "$LOG" || fail "journal-in-log"
# Two independent devices can see an empty owner before either confirms.
if [[ -n ${PRIVATALE_ENROLLMENT_TEST_OWNER:-} ]]; then
  declare -A race_code
  for p in left right; do
    "$PRIVATALE_MINT" --mint "$PRIVATALE_ENROLLMENT_TEST_OWNER" "$W/$p.token"
    race_code[$p]=$(pv "$p" account create --headless --password-stdin "${server[@]}" --token-file "$W/$p.token" <<<"$PASS")
    pv "$p" unlock --password-stdin <<<"$PASS" >/dev/null
    pv "$p" add --date 2026-11-25 <<<"local $p" >"$W/$p.doc"
  done
  pids=()
  for p in left right; do
    (if pverr "$p" account confirm --code-stdin <<<"${race_code[$p]}" >/dev/null 2>"$W/$p.err"; then
       echo won >"$W/$p.result"
     else
       grep -qx E_ACCOUNT_CONFLICT "$W/$p.err" && echo refused >"$W/$p.result"
     fi) &
    pids+=("$!")
  done
  for pid in "${pids[@]}"; do wait "$pid"; done
  [[ $(sort "$W/left.result" "$W/right.result") == $'refused\nwon' ]] || fail "registration-race"
  for p in left right; do
    pv "$p" show "$(cat "$W/$p.doc")" | grep -Fq "local $p"
    if grep -qx refused "$W/$p.result"; then
      expect_fail E_NOT_CONFIRMED pverr "$p" sync
    else
      pv "$p" sync >/dev/null
    fi
  done
  ok
fi
rm -f "$W/big.txt" "$W/file.bin"
ok
printf '{"status":"PASS","checks":%d}\n' "$checks" >&3
