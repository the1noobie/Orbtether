#!/system/bin/sh
# Start OrbSecureTether host with persistent stdout/stderr logging.
# Stop any existing host process before running this script.

HOST="/data/securetether_orbic_host"
LOG_DIR="/data/securetether"
LOG_FILE="$LOG_DIR/host.log"

if [ ! -x "$HOST" ]; then
    echo "ERROR: host executable missing or not executable: $HOST" >&2
    exit 1
fi

if [ ! -f "$LOG_DIR/passphrase" ]; then
    echo "ERROR: passphrase file missing: $LOG_DIR/passphrase" >&2
    exit 1
fi

mkdir -p "$LOG_DIR" || exit 1
chmod 700 "$LOG_DIR"
touch "$LOG_FILE" || exit 1
chmod 600 "$LOG_FILE"

# Keep a bounded history while retaining the most recent diagnostics.
LOG_SIZE=$(wc -c < "$LOG_FILE" 2>/dev/null || echo 0)
if [ "$LOG_SIZE" -gt 4194304 ]; then
    tail -c 1048576 "$LOG_FILE" > "$LOG_FILE.tmp" || exit 1
    mv "$LOG_FILE.tmp" "$LOG_FILE" || exit 1
    chmod 600 "$LOG_FILE"
fi

echo "===== OrbSecureTether host starting: $(date) =====" >> "$LOG_FILE"
exec "$HOST" >> "$LOG_FILE" 2>&1
