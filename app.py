import hashlib
import os
import re
import sqlite3
import time

from flask import Flask, jsonify, request

app = Flask(__name__)

CODE_PATTERN = re.compile(r"^[ABCDEFGHJKLMNPQRSTUVWXYZ23456789]{4}-[ABCDEFGHJKLMNPQRSTUVWXYZ23456789]{4}-[ABCDEFGHJKLMNPQRSTUVWXYZ23456789]{4}$")

DATABASE_URL = os.environ.get("DATABASE_URL", "").strip()
SQLITE_PATH = os.environ.get("CODES_DB_PATH", "").strip()

# A single client may make this many attempts in the given window.
RATE_LIMIT_PER_MINUTE = 5
RATE_LIMIT_PER_HOUR = 20
ATTEMPT_RETENTION_SECONDS = 2 * 60 * 60


def normalize_code(raw):
    return (raw or "").strip().upper().replace(" ", "")


def is_valid_code(code):
    return bool(CODE_PATTERN.match(code))


def hash_code(code):
    return hashlib.sha256(normalize_code(code).encode("utf-8")).hexdigest()


def normalize_device_id(raw):
    return (raw or "").strip()


def is_valid_device_id(device_id):
    return (
        8 <= len(device_id) <= 128
        and all(ch.isalnum() or ch in "-_:" for ch in device_id)
    )


def hash_device(device_id):
    normalized = normalize_device_id(device_id)
    return hashlib.sha256(f"sto-engine-device:{normalized}".encode("utf-8")).hexdigest()


def storage_kind():
    if DATABASE_URL:
        return "postgres"
    if SQLITE_PATH:
        return "sqlite"
    raise RuntimeError("Set DATABASE_URL (Postgres) or CODES_DB_PATH (SQLite).")


def sql_placeholder():
    return "%s" if DATABASE_URL else "?"


def get_db():
    kind = storage_kind()
    if kind == "postgres":
        import psycopg

        return psycopg.connect(DATABASE_URL)
    os.makedirs(os.path.dirname(os.path.abspath(SQLITE_PATH)), exist_ok=True)
    conn = sqlite3.connect(SQLITE_PATH, timeout=15)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=15000")
    return conn


def init_db(conn):
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS activation_codes (
            code_hash TEXT PRIMARY KEY,
            used INTEGER NOT NULL DEFAULT 0,
            created_at DOUBLE PRECISION NOT NULL,
            used_at DOUBLE PRECISION
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS device_activations (
            device_hash TEXT PRIMARY KEY,
            code_hash TEXT NOT NULL UNIQUE,
            activated_at DOUBLE PRECISION NOT NULL,
            last_seen_at DOUBLE PRECISION NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_device_activations_code
        ON device_activations (code_hash)
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS verification_attempts (
            client_key TEXT NOT NULL,
            attempted_at DOUBLE PRECISION NOT NULL,
            success INTEGER NOT NULL DEFAULT 0
        )
        """
    )
    conn.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_attempts_client_time
        ON verification_attempts (client_key, attempted_at)
        """
    )
    conn.commit()


def insert_codes(conn, codes, now=None):
    """Insert plaintext codes as hashes. Existing hashes are left untouched."""
    created = time.time() if now is None else now
    placeholder = sql_placeholder()
    rows = [(hash_code(code), created) for code in codes]

    before = conn.execute("SELECT COUNT(*) FROM activation_codes").fetchone()[0]
    cursor = conn.cursor()
    cursor.executemany(
        f"""
        INSERT INTO activation_codes (code_hash, used, created_at)
        VALUES ({placeholder}, 0, {placeholder})
        ON CONFLICT (code_hash) DO NOTHING
        """,
        rows,
    )
    after = conn.execute("SELECT COUNT(*) FROM activation_codes").fetchone()[0]
    conn.commit()
    return after - before


def activate_code(conn, code, device_id, now=None):
    """Atomically consume a pre-issued code and bind it to a device.

    Returns "success", "already_used", or "invalid_code".
    """
    activated_at = time.time() if now is None else now
    placeholder = sql_placeholder()
    code_hash = hash_code(code)
    device_hash = hash_device(device_id)

    device_row = conn.execute(
        f"SELECT code_hash FROM device_activations WHERE device_hash = {placeholder}",
        (device_hash,),
    ).fetchone()
    if device_row:
        conn.execute(
            f"""
            UPDATE device_activations SET last_seen_at = {placeholder}
            WHERE device_hash = {placeholder}
            """,
            (activated_at, device_hash),
        )
        conn.commit()
        return "success"

    cursor = conn.execute(
        f"""
        UPDATE activation_codes
        SET used = 1, used_at = {placeholder}
        WHERE code_hash = {placeholder} AND used = 0
        """,
        (activated_at, code_hash),
    )
    if cursor.rowcount != 1:
        row = conn.execute(
            f"SELECT used FROM activation_codes WHERE code_hash = {placeholder}",
            (code_hash,),
        ).fetchone()
        conn.commit()
        return "already_used" if row else "invalid_code"

    try:
        conn.execute(
            f"""
            INSERT INTO device_activations
                (device_hash, code_hash, activated_at, last_seen_at)
            VALUES ({placeholder}, {placeholder}, {placeholder}, {placeholder})
            """,
            (device_hash, code_hash, activated_at, activated_at),
        )
        conn.commit()
        return "success"
    except Exception:
        conn.rollback()
        # A concurrent request may have bound this device or code first.
        device_row = conn.execute(
            f"SELECT code_hash FROM device_activations WHERE device_hash = {placeholder}",
            (device_hash,),
        ).fetchone()
        if device_row:
            return "success"
        code_row = conn.execute(
            f"SELECT used FROM activation_codes WHERE code_hash = {placeholder}",
            (code_hash,),
        ).fetchone()
        if code_row and code_row[0]:
            return "already_used"
        raise


def device_is_activated(conn, device_id, now=None):
    checked_at = time.time() if now is None else now
    placeholder = sql_placeholder()
    device_hash = hash_device(device_id)
    row = conn.execute(
        f"SELECT activated_at FROM device_activations WHERE device_hash = {placeholder}",
        (device_hash,),
    ).fetchone()
    if not row:
        return False
    conn.execute(
        f"""
        UPDATE device_activations SET last_seen_at = {placeholder}
        WHERE device_hash = {placeholder}
        """,
        (checked_at, device_hash),
    )
    conn.commit()
    return True


def client_key():
    forwarded = request.headers.get("X-Forwarded-For", "")
    ip = forwarded.split(",")[0].strip() if forwarded else (request.remote_addr or "unknown")
    return hashlib.sha256(ip.encode("utf-8")).hexdigest()


def is_rate_limited(conn, key, now):
    placeholder = sql_placeholder()
    minute_count = conn.execute(
        f"""
        SELECT COUNT(*) FROM verification_attempts
        WHERE client_key = {placeholder} AND attempted_at >= {placeholder}
        """,
        (key, now - 60),
    ).fetchone()[0]
    hour_count = conn.execute(
        f"""
        SELECT COUNT(*) FROM verification_attempts
        WHERE client_key = {placeholder} AND attempted_at >= {placeholder}
        """,
        (key, now - 3600),
    ).fetchone()[0]
    return minute_count >= RATE_LIMIT_PER_MINUTE or hour_count >= RATE_LIMIT_PER_HOUR


def record_attempt(conn, key, now, success):
    placeholder = sql_placeholder()
    conn.execute(
        f"""
        INSERT INTO verification_attempts (client_key, attempted_at, success)
        VALUES ({placeholder}, {placeholder}, {placeholder})
        """,
        (key, now, 1 if success else 0),
    )
    conn.execute(
        f"DELETE FROM verification_attempts WHERE attempted_at < {placeholder}",
        (now - ATTEMPT_RETENTION_SECONDS,),
    )
    conn.commit()


@app.route("/verify-code", methods=["POST"])
def verify_code():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "invalid_request"}), 400

    code = normalize_code(data.get("code", ""))
    if not is_valid_code(code):
        return jsonify({"error": "invalid_code"}), 400

    device_id = normalize_device_id(data.get("device_id", ""))
    if not is_valid_device_id(device_id):
        return jsonify({"error": "invalid_device"}), 400

    conn = None
    try:
        conn = get_db()
        init_db(conn)

        key = client_key() + ":code"
        now = time.time()
        if is_rate_limited(conn, key, now):
            return jsonify({"error": "rate_limited"}), 429

        outcome = activate_code(conn, code, device_id, now)
        record_attempt(conn, key, now, outcome == "success")

        if outcome == "success":
            return jsonify({"success": True})
        if outcome == "already_used":
            return jsonify({"error": "already_used"}), 409
        return jsonify({"error": "invalid_code"}), 404
    except RuntimeError as exc:
        app.logger.error("Code storage is not configured: %s", exc)
        return jsonify({"error": "server_error"}), 503
    except Exception:
        app.logger.exception("Code verification failed")
        return jsonify({"error": "server_error"}), 503
    finally:
        if conn is not None:
            conn.close()


@app.route("/device-status", methods=["POST"])
def device_status():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "invalid_request"}), 400

    device_id = normalize_device_id(data.get("device_id", ""))
    if not is_valid_device_id(device_id):
        return jsonify({"error": "invalid_device"}), 400

    conn = None
    try:
        conn = get_db()
        init_db(conn)

        key = client_key() + ":device"
        now = time.time()
        if is_rate_limited(conn, key, now):
            return jsonify({"error": "rate_limited"}), 429

        activated = device_is_activated(conn, device_id, now)
        record_attempt(conn, key, now, activated)
        return jsonify({"activated": activated})
    except RuntimeError as exc:
        app.logger.error("Code storage is not configured: %s", exc)
        return jsonify({"error": "server_error"}), 503
    except Exception:
        app.logger.exception("Device status check failed")
        return jsonify({"error": "server_error"}), 503
    finally:
        if conn is not None:
            conn.close()


@app.route("/health", methods=["GET"])
def health():
    conn = None
    try:
        conn = get_db()
        init_db(conn)
        return jsonify({"status": "ok", "storage": storage_kind()})
    except Exception as exc:
        app.logger.error("Health check failed: %s", exc)
        return jsonify({"status": "error"}), 503
    finally:
        if conn is not None:
            conn.close()


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
