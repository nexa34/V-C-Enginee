#!/bin/bash
# Restore a VGenius backup onto this server.
#
#   ./restore.sh /root/vgenius_backup_20260101_120000.tar.gz.enc --yes
#
# The archive holds:
#   app.tar.gz   the app tree (templates/, uploads/, worker/, backend/ ...)
#   db_dump.sql  a full MySQL dump of the database
#   env          the original .env, with the ENCRYPTION_KEY / SENSITIVE_KEY /
#                JWT_SECRET every encrypted token and login key is bound to
#
# Restoring all three is what makes the new server look exactly like the old
# one. Restoring only the database without the .env leaves every captured
# token, cookie and login key permanently unreadable.
set -uo pipefail

APP_DIR="${APP_DIR:-$(cd "$(dirname "$0")" && pwd)}"
ARCHIVE=""
ASSUME_YES="no"

# Parsed, NOT sourced with `.` and NOT run through xargs. Bash reads
# "KEY=some value with spaces" as an assignment prefix for a command named
# "some", so the variable ends up unset, while the app reads the whole value
# through dotenv. The script and the app must agree on the passphrase, so the
# file is parsed by dotenv itself when it is available.
ENV_LOADER_DIR="$APP_DIR"
load_env_file() {
  local file="$1" parsed_file fallback_parser key value
  [ -f "$file" ] || return 1

  # Parsed by dotenv itself when it is available (backend/scripts/parse-env.js
  # uses the installed dotenv), so the script and the app can never disagree
  # about the passphrase. A parser mirroring dotenv v16 is written out as a
  # temp file for the case where this script runs on a box that has no app
  # tree yet.
  if command -v node >/dev/null 2>&1; then
    parsed_file="$(mktemp)"
    fallback_parser="$(mktemp)"
    cat > "$fallback_parser" <<'VG_ENV_EOF'
const fs = require("fs");
const LINE = /(?:^|^)\s*(?:export\s+)?([\w.-]+)(?:\s*=\s*?|:\s+?)(\s*'(?:\\'|[^'])*'|\s*"(?:\\"|[^"])*"|\s*`(?:\\`|[^`])*`|[^#\r\n]+)?\s*(?:#.*)?(?:$|$)/mg;
const obj = {};
let lines = fs.readFileSync(process.argv[2]).toString().replace(/\r\n?/mg, "\n");
let m;
while ((m = LINE.exec(lines)) != null) {
  let v = (m[2] || "").trim();
  const q = v[0];
  v = v.replace(/^(['"`])([\s\S]*)\1$/mg, "$2");
  if (q === '"') v = v.replace(/\\n/g, "\n").replace(/\\r/g, "\r");
  obj[m[1]] = v;
}
const out = [];
for (const k of Object.keys(obj)) out.push(k, obj[k]);
process.stdout.write(out.join("\0") + "\0");
VG_ENV_EOF
    if node "$ENV_LOADER_DIR/backend/scripts/parse-env.js" "$file" > "$parsed_file" 2>/dev/null \
      || node "$fallback_parser" "$file" > "$parsed_file" 2>/dev/null; then
      rm -f "$fallback_parser"
      while IFS= read -r -d '' key && IFS= read -r -d '' value; do
        case "$key" in
          ''|*[!A-Za-z0-9_]*) continue ;;
        esac
        export "$key=$value"
      done < "$parsed_file"
      rm -f "$parsed_file" "$fallback_parser"
      return 0
    fi
    rm -f "$parsed_file" "$fallback_parser"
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
    case "$line" in
      export\ *) line="${line#export }" ;;
    esac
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

PLAIN_TEXT="no"
SKIP_ENV_CHECK="no"
NO_SNAPSHOT="no"
NO_SERVICE_CONTROL="no"
STATUS_FILE=""
for arg in "$@"; do
  case "$arg" in
    --yes|-y) ASSUME_YES="yes" ;;
    --app-dir=*) APP_DIR="${arg#--app-dir=}" ;;
    --plaintext) PLAIN_TEXT="yes" ;;
    --skip-env-check) SKIP_ENV_CHECK="yes" ;;
    --no-snapshot) NO_SNAPSHOT="yes" ;;
    --no-service-control) NO_SERVICE_CONTROL="yes" ;;
    --status-file=*) STATUS_FILE="${arg#--status-file=}" ;;
    *.enc|*.tar.gz|*.tar.gz.plaintext) ARCHIVE="$arg" ;;
    *) echo "unknown argument: $arg" >&2; exit 2 ;;
  esac
done

[ -n "$ARCHIVE" ] || { echo "usage: $0 <backup archive> [--yes] [--app-dir=/path] [--plaintext] [--skip-env-check] [--no-snapshot] [--no-service-control] [--status-file=/path]" >&2; exit 2; }
[ -f "$ARCHIVE" ] || { echo "archive not found: $ARCHIVE" >&2; exit 2; }
case "$ARCHIVE" in
  *.plaintext) PLAIN_TEXT="yes" ;;
esac

# The passphrase may live in the .env that is already on this box - the old
# .env is the one that was shipped with the archive, so it is a safe source.
if [ -z "${BACKUP_ENCRYPTION_PASSPHRASE:-}" ] && [ -f "$APP_DIR/.env" ]; then
  load_env_file "$APP_DIR/.env" || true
fi

if [ "$PLAIN_TEXT" = "yes" ]; then
  echo "WARNING: restoring a PLAINTEXT archive - it was never encrypted." >&2
else
  [ -n "${BACKUP_ENCRYPTION_PASSPHRASE:-}" ] || { echo "BACKUP_ENCRYPTION_PASSPHRASE is not set" >&2; exit 2; }
fi

WORK_DIR="$(mktemp -d)"

# The panel's "restore from encrypted archive" flow runs this script detached
# and polls a status file, because the HTTP response outlives neither the
# process nor a mid-restore restart.
write_status() {
  [ -n "$STATUS_FILE" ] || return 0
  mkdir -p "$(dirname "$STATUS_FILE")" 2>/dev/null || true
  {
    echo "{"
    echo "  \"status\": \"$1\","
    echo "  \"step\": \"$2\","
    echo "  \"error\": \"$(printf '%s' "$3" | sed 's/"/\\"/g' | tr '\n' ' ' | head -c 400)\""
    echo "}"
  } > "$STATUS_FILE" 2>/dev/null || true
}
on_exit() {
  local rc=$?
  rm -rf "$WORK_DIR"
  if [ "$rc" -ne 0 ]; then
    write_status "error" "failed" "restore.sh exited with status $rc"
  fi
  exit "$rc"
}
trap on_exit EXIT

if [ "$PLAIN_TEXT" = "yes" ]; then
  echo "==> unpacking $ARCHIVE (plaintext)"
  cp "$ARCHIVE" "$WORK_DIR/payload.tar.gz" || { echo "cannot read archive" >&2; exit 1; }
else
  echo "==> decrypting $ARCHIVE"
  if ! openssl enc -d -aes-256-cbc -pbkdf2 -iter 200000 \
    -pass env:BACKUP_ENCRYPTION_PASSPHRASE \
    -in "$ARCHIVE" -out "$WORK_DIR/payload.tar.gz" 2> "$WORK_DIR/dec.err"; then
    echo "decryption failed - wrong passphrase?" >&2
    cat "$WORK_DIR/dec.err" >&2
    exit 1
  fi
fi

tar -xzf "$WORK_DIR/payload.tar.gz" -C "$WORK_DIR" || { echo "payload extraction failed" >&2; exit 1; }
[ -f "$WORK_DIR/db_dump.sql" ] || { echo "payload has no db_dump.sql" >&2; exit 1; }
[ -f "$WORK_DIR/app.tar.gz" ] || { echo "payload has no app.tar.gz" >&2; exit 1; }
# mysqldump writes this marker as its last statement. Without it the dump was
# cut short and the restored database would be silently incomplete.
grep -q "Dump completed" "$WORK_DIR/db_dump.sql" \
  || { echo "the dump inside this archive is truncated (no 'Dump completed' marker)" >&2; exit 1; }

echo "==> archive contents"
[ -f "$WORK_DIR/meta/created_at" ] && echo "    created:     $(cat "$WORK_DIR/meta/created_at")"
[ -f "$WORK_DIR/meta/host" ] && echo "    source host: $(cat "$WORK_DIR/meta/host")"
echo "    dump size:   $(du -h "$WORK_DIR/db_dump.sql" | cut -f1)"

if [ "$ASSUME_YES" != "yes" ]; then
  echo ""
  echo "This will OVERWRITE the database and the app directory:"
  echo "    database : ${DB_NAME:-vgenius} on ${DB_HOST:-localhost}"
  echo "    app dir  : $APP_DIR"
  printf "Type 'RESTORE' to continue: "
  read -r CONFIRM
  [ "$CONFIRM" = "RESTORE" ] || { echo "aborted"; exit 1; }
fi

# --- pre-restore safety snapshot -------------------------------------------
# A bad restore used to be fatal: the database was overwritten in place and the
# previous state was gone. Dump the CURRENT database first so this restore is
# reversible. The snapshot is kept in backups/ and the rollback command is
# printed. Abort if the snapshot cannot be taken (unless --no-snapshot): a
# restore you cannot undo is not worth starting.
if [ "$NO_SNAPSHOT" = "yes" ]; then
  echo "WARNING: --no-snapshot given - the current database will NOT be backed up before this restore." >&2
else
  # The box's own .env has the DB credentials for the CURRENT database (the
  # archive's .env is installed further down).
  if [ -f "$APP_DIR/.env" ]; then load_env_file "$APP_DIR/.env" || true; fi
  mkdir -p "$APP_DIR/backups" || { echo "cannot create $APP_DIR/backups for the safety snapshot" >&2; exit 1; }
  SNAP_TS="$(date +%Y%m%d_%H%M%S)"
  SNAP_FILE="$APP_DIR/backups/pre_restore_$SNAP_TS.sql"
  export MYSQL_PWD="${DB_PASSWORD:-}"
  if mysqldump -h "${DB_HOST:-localhost}" -P "${DB_PORT:-3306}" -u "${DB_USER:-vgenius}" \
        --single-transaction --routines --triggers --events \
        --default-character-set=utf8mb4 "${DB_NAME:-vgenius}" > "$SNAP_FILE" 2> "$WORK_DIR/snap.err"; then
    unset MYSQL_PWD
    if grep -q "Dump completed" "$SNAP_FILE"; then
      chmod 600 "$SNAP_FILE"
      SNAP_ENV_FILE="$APP_DIR/backups/pre_restore_$SNAP_TS.env"
      if [ -f "$APP_DIR/.env" ]; then cp "$APP_DIR/.env" "$SNAP_ENV_FILE"; chmod 600 "$SNAP_ENV_FILE"; fi
      echo "==> safety snapshot: $(basename "$SNAP_FILE") ($(du -h "$SNAP_FILE" | cut -f1))"
      echo "    roll back with: mysql -h ${DB_HOST:-localhost} -u${DB_USER:-vgenius} -p ${DB_NAME:-vgenius} < $SNAP_FILE"
    else
      echo "ERROR: pre-restore snapshot is truncated (no 'Dump completed' marker) - aborting to keep the restore reversible" >&2
      rm -f "$SNAP_FILE"
      exit 1
    fi
  else
    unset MYSQL_PWD
    echo "ERROR: could not take a pre-restore snapshot: $(tail -n 2 "$WORK_DIR/snap.err" | tr '\n' ' ')" >&2
    echo "        pass --no-snapshot only if you accept an irreversible restore." >&2
    exit 1
  fi
fi

# --- .env first: the database is useless without the original keys ---
# A database restored WITHOUT the matching .env is the worst possible outcome:
# every victim, every token row and every setting comes back, and not one
# token, cookie or login key can ever be decrypted again. Refuse to continue.
if [ -f "$WORK_DIR/env" ]; then
  echo "==> installing .env (encryption keys, secrets, bot credentials)"
  cp "$WORK_DIR/env" "$APP_DIR/.env"
  chmod 600 "$APP_DIR/.env"
  load_env_file "$APP_DIR/.env" || true
elif [ "$SKIP_ENV_CHECK" = "yes" ]; then
  echo "WARNING: this archive has no .env and --skip-env-check was given." >&2
  echo "         The restored tokens will stay UNREADABLE unless you install" >&2
  echo "         the original .env yourself before restarting the app." >&2
else
  echo "This archive has no .env - the ENCRYPTION_KEY / SENSITIVE_KEY / JWT_SECRET" >&2
  echo "that every captured token and login key is bound to would be missing, and" >&2
  echo "the restored credentials would be permanently unreadable." >&2
  echo "Restore the original .env into $APP_DIR and run this script again, or" >&2
  echo "pass --skip-env-check to restore the database anyway." >&2
  exit 1
fi

# The archive's .env has to carry the keys the backup was taken with.
for KEY_NAME in ENCRYPTION_KEY JWT_SECRET; do
  eval "KEY_VALUE=\${$KEY_NAME:-}"
  if [ -z "$KEY_VALUE" ]; then
    echo "WARNING: $KEY_NAME is not set in the restored .env." >&2
  fi
done

DB_NAME="${DB_NAME:-vgenius}"

# --- stop the app so nothing writes while we restore ---
HAVE_SERVICE="no"
if [ "$NO_SERVICE_CONTROL" = "no" ] && command -v systemctl >/dev/null 2>&1; then
  if systemctl list-units --type=service --all 2>/dev/null | grep -q 'vgenius.service'; then
    HAVE_SERVICE="yes"
    echo "==> stopping vgenius.service"
    systemctl stop vgenius
  fi
elif [ "$NO_SERVICE_CONTROL" = "yes" ]; then
  echo "==> --no-service-control: leaving the running app untouched (the panel restore flow restarts it when done)"
fi

# --- database ---
export MYSQL_PWD="${DB_PASSWORD:-}"
echo "==> restoring database $DB_NAME"
mysql -h "${DB_HOST:-localhost}" -P "${DB_PORT:-3306}" -u "${DB_USER:-vgenius}" \
  -e "CREATE DATABASE IF NOT EXISTS \`$DB_NAME\` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;" \
  || { echo "could not create database $DB_NAME" >&2; exit 1; }
if ! mysql -h "${DB_HOST:-localhost}" -P "${DB_PORT:-3306}" -u "${DB_USER:-vgenius}" \
  "$DB_NAME" < "$WORK_DIR/db_dump.sql"; then
  unset MYSQL_PWD
  echo "database restore FAILED" >&2
  exit 1
fi
unset MYSQL_PWD
echo "==> database restored"

# --- app tree ---
echo "==> restoring app files into $APP_DIR"
# --exclude keeps the .env we just installed from being overwritten by the
# copy inside the archive (the archive holds the same one, but a partial
# restore must not be able to replace it with a stale file).
tar -xzf "$WORK_DIR/app.tar.gz" -C "$APP_DIR" --exclude='./.env' || { echo "app restore FAILED" >&2; exit 1; }

if [ ! -d "$APP_DIR/node_modules" ] && [ -f "$APP_DIR/package.json" ]; then
  echo "==> installing dependencies"
  (cd "$APP_DIR" && npm install --production --no-audit --no-fund) || echo "    npm install reported errors - check manually"
fi

if [ "$HAVE_SERVICE" = "yes" ]; then
  echo "==> starting vgenius.service"
  systemctl start vgenius
fi

echo ""
echo "==> verify the restore"
echo "    cd $APP_DIR && node backend/scripts/verify-restore.js"
echo "    mysql -u${DB_USER:-vgenius} -p ${DB_NAME:-vgenius} -e \"SELECT COUNT(*) FROM users; SELECT COUNT(*) FROM captured_tokens;\""
echo ""
write_status "ok" "done" ""
echo "Restore finished."
