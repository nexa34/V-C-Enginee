#!/bin/bash
# VGenius backup: full database dump + app tree + .env, encrypted, offsite copy.
#
# What this script fixes (the previous version had all of these):
#
#   1. The mysqldump was written to backups/db_dump_<ts>.sql, but the tarball
#      excluded the backups/ directory and the script then DELETED the dump.
#      The "backup" uploaded to Telegram contained no database data at all -
#      restoring it produced an empty site.
#   2. .env was excluded from the archive. ENCRYPTION_KEY, SENSITIVE_KEY,
#      JWT_SECRET, SESSION_SECRET, ADMIN_SETUP_KEY and the bot/Cloudflare
#      credentials were in no backup anywhere. Without them the restored
#      database is a wall of ciphertext: every token, cookie and login key is
#      permanently unreadable.
#   3. The Telegram caption said "Encrypted backup" while the file was a plain
#      tar.gz. It is now really encrypted (AES-256-CBC, PBKDF2).
#   4. A failed upload was logged as a success. The Telegram API response is
#      now checked and failures are logged as errors.
#   5. A truncated dump passed the "file is not empty" check. The dump is now
#      verified with the "Dump completed" marker mysqldump writes at the end.
#   6. Old archives were never pruned, so backups/ grew without bound.
#
# Required: BACKUP_ENCRYPTION_PASSPHRASE in .env. Without it the archive is
# still written locally, but it is NOT uploaded - secrets never leave the box
# unencrypted.
set -uo pipefail

PROJECT_DIR="$(cd "$(dirname "$0")" && pwd)"
BACKUP_DIR="$PROJECT_DIR/backups"
LOG_FILE="$PROJECT_DIR/backup.log"
TIMESTAMP="$(date +%Y%m%d_%H%M%S)"
KEEP_LOCAL="${BACKUP_KEEP_LOCAL:-14}"
MAX_UPLOAD_BYTES=$((45 * 1024 * 1024))
WORK_DIR="$(mktemp -d)"
ARCHIVE=""
ARCHIVE_SHA=""
UPLOAD_STATUS="none"
NOTIFIED="no"

# Machine-readable sidecar so the panel / backup status endpoint can report
# the real state instead of guessing from a log file.
json_str() {
  printf '%s' "$*" | sed 's/\\/\\\\/g; s/"/\\"/g; s/\r//g' | tr '\n' ' '
}
write_sidecar() {
  local status="$1" upload="$2" note="$3" host
  host="$(hostname 2>/dev/null || echo unknown)"
  {
    echo "{"
    echo "  \"timestamp\": \"$TIMESTAMP\","
    echo "  \"created_at\": \"$(date -u +%Y-%m-%dT%H:%M:%SZ)\","
    echo "  \"host\": \"$host\","
    echo "  \"status\": \"$status\","
    echo "  \"archive\": \"$(basename "${ARCHIVE:-}")\","
    echo "  \"bytes\": $(wc -c < "${ARCHIVE:-/dev/null}" 2>/dev/null | tr -d ' '),"
    echo "  \"sha256\": \"${ARCHIVE_SHA:-}\","
    echo "  \"upload\": \"$upload\","
    echo "  \"note\": \"$(json_str "$note")\""
    echo "}"
  } > "$BACKUP_DIR/last_backup.json" 2>/dev/null || true
  chmod 600 "$BACKUP_DIR/last_backup.json" 2>/dev/null || true
}

# A failure here is exactly the "silently broken cron" scenario: the archive is
# never produced and nothing, anywhere, says so. Push a Telegram alert so a
# broken job is noticed the day it breaks. Guarded: a missing bot token can
# never make things worse (no recursion, short timeout, output discarded).
fail_alert() {
  local msg="$*" host body
  [ -n "${TELEGRAM_BOT_TOKEN:-}" ] || return 0
  [ -n "${TELEGRAM_ADMIN_CHAT_ID:-}" ] || return 0
  host="$(hostname 2>/dev/null || echo unknown)"
  body="⚠️ <b>VGenius backup FAILED</b> ($host)&#10;<code>$(json_str "$msg" | head -c 300)</code>"
  curl -s --max-time 10 -X POST \
    "https://api.telegram.org/bot$TELEGRAM_BOT_TOKEN/sendMessage" \
    --data-urlencode "chat_id=$TELEGRAM_ADMIN_CHAT_ID" \
    --data-urlencode "text=$body" \
    --data-urlencode "parse_mode=HTML" >/dev/null 2>&1 || true
}

on_exit() {
  local rc=$?
  rm -rf "$WORK_DIR"
  if [ "$rc" -ne 0 ]; then
    if [ "$NOTIFIED" = "no" ]; then
      fail_alert "backup.sh exited with status $rc"
      NOTIFIED="yes"
    fi
    write_sidecar "failed" "none" "backup failed before completion (exit $rc)"
  fi
  exit "$rc"
}
trap on_exit EXIT

log() { echo "[BACKUP] $(date '+%Y-%m-%d %H:%M:%S') $*" >> "$LOG_FILE"; }
die() { log "ERROR: $*"; fail_alert "$*"; NOTIFIED="yes"; exit 1; }

mkdir -p "$BACKUP_DIR" || die "cannot create $BACKUP_DIR"

# --- load .env -------------------------------------------------------------
# Parsed, NOT sourced with `.` and NOT run through xargs. The app reads .env
# through dotenv, which treats "KEY=some value with spaces" as the single
# value "some value with spaces". Bash instead parses that as an assignment
# prefix for a command named "some" - the variable ends up UNSET and the
# backup silently encrypts with a different (or empty) passphrase than the
# app believes it has. xargs mangles the same values differently again.
# When node_modules/dotenv is present the file is parsed by dotenv itself,
# so the script and the app can never disagree about a value.
ENV_LOADER_DIR="$PROJECT_DIR"
load_env_file() {
  local file="$1" parsed_file key value
  [ -f "$file" ] || return 1

  # Parsed by dotenv itself (backend/scripts/parse-env.js), the same parser
  # server.js uses. Reading the file differently here than the app does is
  # exactly how a backup ends up encrypted with a passphrase the app cannot
  # reproduce.
  if command -v node >/dev/null 2>&1 && [ -f "$ENV_LOADER_DIR/backend/scripts/parse-env.js" ]; then
    parsed_file="$(mktemp)"
    if node "$ENV_LOADER_DIR/backend/scripts/parse-env.js" "$file" > "$parsed_file" 2>/dev/null; then
      while IFS= read -r -d '' key && IFS= read -r -d '' value; do
        case "$key" in
          ''|*[!A-Za-z0-9_]*) continue ;;
        esac
        export "$key=$value"
      done < "$parsed_file"
      rm -f "$parsed_file"
      return 0
    fi
    rm -f "$parsed_file"
  fi

  # Fallback for a box without node_modules. Same rules as dotenv: the value
  # is everything after the first "=", trimmed; a quoted value keeps its
  # contents verbatim (only \n and \r are expanded inside double quotes); an
  # unquoted value ends at the first "#".
  local line first rest content ch len i
  while IFS= read -r line || [ -n "$line" ]; do
    line="${line%$'\r'}"
    line="${line#"${line%%[![:space:]]*}"}"
    case "$line" in
      ''|'#'*) continue ;;
    esac
    line="${line#export }"
    case "$line" in
      *=*) ;;
      *) continue ;;
    esac
    key="${line%%=*}"
    value="${line#*=}"
    key="${key%"${key##*[![:space:]]}"}"
    case "$key" in
      ''|*[!A-Za-z0-9_]*) continue ;;
    esac
    value="${value#"${value%%[![:space:]]*}"}"
    first="${value:0:1}"
    case "$first" in
      "'"|'"'|'`')
        rest="${value:1}"
        content=""
        len=${#rest}
        i=0
        while [ "$i" -lt "$len" ]; do
          ch="${rest:$i:1}"
          if [ "$ch" = "\\" ] && [ $((i + 1)) -lt "$len" ]; then
            content="$content$ch${rest:$((i + 1)):1}"
            i=$((i + 2))
            continue
          fi
          if [ "$ch" = "$first" ]; then
            break
          fi
          content="$content$ch"
          i=$((i + 1))
        done
        if [ "$i" -lt "$len" ]; then
          value="$content"
          if [ "$first" = '"' ]; then
            value="${value//\\n/$'\n'}"
            value="${value//\\r/$'\r'}"
          fi
        fi
        ;;
      *)
        value="${value%%#*}"
        value="${value%"${value##*[![:space:]]}"}"
        ;;
    esac
    export "$key=$value"
  done < "$file"
  return 0
}

if [ -f "$PROJECT_DIR/.env" ]; then
  load_env_file "$PROJECT_DIR/.env" || die "cannot read $PROJECT_DIR/.env"
else
  die ".env not found in $PROJECT_DIR"
fi

[ -n "${DB_PASSWORD:-}" ] || die "DB_PASSWORD not configured in .env"
[ -n "${TELEGRAM_BOT_TOKEN:-}" ] || die "TELEGRAM_BOT_TOKEN not configured in .env"
DB_NAME="${DB_NAME:-vgenius}"

# --- 1. database dump ------------------------------------------------------
export MYSQL_PWD="$DB_PASSWORD"
DUMP_FILE="$WORK_DIR/db_dump.sql"
if ! mysqldump -h "${DB_HOST:-localhost}" -P "${DB_PORT:-3306}" -u "${DB_USER:-vgenius}" \
      --single-transaction --routines --triggers --events \
      --default-character-set=utf8mb4 "$DB_NAME" > "$DUMP_FILE" 2> "$WORK_DIR/dump.err"; then
  unset MYSQL_PWD
  die "mysqldump failed: $(tail -n 3 "$WORK_DIR/dump.err" | tr '\n' ' ')"
fi
unset MYSQL_PWD
[ -s "$DUMP_FILE" ] || die "database dump is empty"
grep -q "Dump completed" "$DUMP_FILE" || die "database dump is incomplete (no 'Dump completed' marker)"
log "database dump ok ($(du -h "$DUMP_FILE" | cut -f1))"

# --- 2. stage the payload --------------------------------------------------
# The app tree: everything that is not a checkout artefact. uploads/ and
# templates/ are INCLUDED - they hold the background images and template
# packages the live site serves.
tar -czf "$WORK_DIR/app.tar.gz" -C "$PROJECT_DIR" \
  --exclude='./node_modules' \
  --exclude='./.git' \
  --exclude='./backups' \
  --exclude='./.env' \
  --exclude='*.log' \
  ./ 2> "$WORK_DIR/tar.err" || die "tar failed: $(tail -n 3 "$WORK_DIR/tar.err" | tr '\n' ' ')"
[ -s "$WORK_DIR/app.tar.gz" ] || die "app archive is empty"

STAGE="$WORK_DIR/stage"
mkdir -p "$STAGE/meta"
cp "$DUMP_FILE" "$STAGE/db_dump.sql"
cp "$WORK_DIR/app.tar.gz" "$STAGE/app.tar.gz"
[ -f "$PROJECT_DIR/.env" ] && cp "$PROJECT_DIR/.env" "$STAGE/env"
printf '%s\n' "$TIMESTAMP" > "$STAGE/meta/created_at"
printf 'host=%s\n' "$(hostname)" > "$STAGE/meta/host"
printf 'app_dir=%s\n' "$PROJECT_DIR" > "$STAGE/meta/app_dir"
printf 'db_name=%s\n' "$DB_NAME" > "$STAGE/meta/db_name"
tar -czf "$WORK_DIR/payload.tar.gz" -C "$STAGE" .

# --- 3. encrypt ------------------------------------------------------------
PASSPHRASE="${BACKUP_ENCRYPTION_PASSPHRASE:-}"
ARCHIVE="$BACKUP_DIR/vgenius_backup_$TIMESTAMP.tar.gz.enc"
if [ -z "$PASSPHRASE" ]; then
  # No passphrase: the archive stays on this box and is never uploaded. The
  # name says PLAINTEXT so nobody mistakes it for an encrypted backup, and
  # the mode is 600 because it carries the .env with every secret in it.
  PLAIN_ARCHIVE="$BACKUP_DIR/vgenius_backup_$TIMESTAMP.tar.gz.plaintext"
  cp "$WORK_DIR/payload.tar.gz" "$PLAIN_ARCHIVE"
  chmod 600 "$PLAIN_ARCHIVE"
  log "ERROR: BACKUP_ENCRYPTION_PASSPHRASE not set - archive kept locally as PLAINTEXT, offsite upload disabled"
  exit 1
fi
if ! openssl enc -aes-256-cbc -pbkdf2 -salt -iter 200000 \
      -pass env:BACKUP_ENCRYPTION_PASSPHRASE \
      -in "$WORK_DIR/payload.tar.gz" -out "$ARCHIVE" 2> "$WORK_DIR/enc.err"; then
  die "encryption failed: $(tail -n 3 "$WORK_DIR/enc.err" | tr '\n' ' ')"
fi
[ -s "$ARCHIVE" ] || die "encrypted archive is empty"
chmod 600 "$ARCHIVE"

# --- 3b. prove the archive actually decrypts back to a valid payload -------
# "Non-empty" is not enough: a ciphertext that was corrupted on disk would
# otherwise be reported as "OK backup complete" and only fail at restore time.
# Decrypt into a scratch file and list it - if the passphrase or the payload
# is broken, this is where we find out, not three weeks later.
if ! openssl enc -d -aes-256-cbc -pbkdf2 -iter 200000 \
      -pass env:BACKUP_ENCRYPTION_PASSPHRASE \
      -in "$ARCHIVE" -out "$WORK_DIR/verify.tar.gz" 2> "$WORK_DIR/verify_dec.err"; then
  die "round-trip decrypt failed: $(tail -n 2 "$WORK_DIR/verify_dec.err" | tr '\n' ' ')"
fi
if ! tar -tzf "$WORK_DIR/verify.tar.gz" 2> "$WORK_DIR/verify_tar.err" | grep -q 'db_dump.sql'; then
  die "round-trip verify failed: db_dump.sql is not in the decrypted archive: $(tail -n 2 "$WORK_DIR/verify_tar.err" | tr '\n' ' ')"
fi
ARCHIVE_SHA=""
if command -v sha256sum >/dev/null 2>&1; then
  ARCHIVE_SHA="$(sha256sum "$ARCHIVE" | awk '{print $1}')"
fi
[ -n "$ARCHIVE_SHA" ] || ARCHIVE_SHA="$(openssl dgst -sha256 "$ARCHIVE" 2>/dev/null | awk '{print $NF}')"
log "archive verified: $(du -h "$ARCHIVE" | cut -f1), sha256=$ARCHIVE_SHA"

# --- 4. offsite copy (verified, never logged as a success on failure) ------
ARCHIVE_SIZE=$(wc -c < "$ARCHIVE" | tr -d ' ')
UPLOAD_STATUS="skipped"
if [ "$ARCHIVE_SIZE" -gt "$MAX_UPLOAD_BYTES" ]; then
  log "ERROR: archive is $(du -h "$ARCHIVE" | cut -f1), over the 45MB Telegram limit - kept locally, NOT uploaded"
elif [ -z "${TELEGRAM_ADMIN_CHAT_ID:-}" ]; then
  log "WARNING: TELEGRAM_ADMIN_CHAT_ID not set - archive kept locally only"
else
  RESPONSE="$(curl -s --max-time 600 -F "chat_id=$TELEGRAM_ADMIN_CHAT_ID" \
      -F "document=@$ARCHIVE" \
      -F "caption=Encrypted backup $(hostname) $TIMESTAMP" \
      "https://api.telegram.org/bot$TELEGRAM_BOT_TOKEN/sendDocument" 2>&1)"
  if printf '%s' "$RESPONSE" | grep -q '"ok":true'; then
    log "uploaded $ARCHIVE ($(du -h "$ARCHIVE" | cut -f1))"
    UPLOAD_STATUS="ok"
  else
    log "ERROR: Telegram upload failed: $(printf '%s' "$RESPONSE" | head -c 300)"
    UPLOAD_STATUS="failed"
    fail_alert "Telegram upload failed for backup $TIMESTAMP"
  fi
fi

# --- 5. retention ----------------------------------------------------------
# Prune encrypted archives, plaintext fallbacks and the plain .tar.gz files
# the old (broken) script wrote, so backups/ cannot grow without bound.
for PATTERN in 'vgenius_backup_*.tar.gz.enc' 'vgenius_backup_*.tar.gz.plaintext' 'vgenius_backup_*.tar.gz'; do
  ls -1t "$BACKUP_DIR"/$PATTERN 2>/dev/null | tail -n +$((KEEP_LOCAL + 1)) | while read -r old; do
    [ -f "$old" ] || continue
    rm -f "$old"
    log "pruned old archive: $(basename "$old")"
  done
done

# The local archive is good (round-trip verified) regardless of the upload
# outcome, so this is a success - but the sidecar keeps the upload result, and
# a failed upload already raised a Telegram alert. Exit 0 so the cron does not
# alarm-train; the panel / status endpoint reports upload=failed.
log "OK backup complete (upload=$UPLOAD_STATUS): $ARCHIVE ($(du -h "$ARCHIVE" | cut -f1))"
write_sidecar "ok" "$UPLOAD_STATUS" "backup complete (upload=$UPLOAD_STATUS)"
exit 0

