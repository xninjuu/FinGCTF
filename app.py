import csv
import hashlib
import io
import ipaddress
import logging
import os
import socket
import sqlite3
from contextlib import closing
from datetime import datetime
from urllib import request, parse

from flask import Flask, Response, jsonify, redirect, render_template, request as flask_request, url_for


BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "investigation.db")
EXTERNAL_ACCESS_SECRET = os.environ.get("EXTERNAL_ACCESS_SECRET", "")

app = Flask(__name__)

logging.basicConfig(
    filename=os.path.join(BASE_DIR, "investigation.log"),
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
)


def db_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with closing(db_connection()) as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS investigations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target TEXT NOT NULL,
                target_type TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS ip_records (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                investigation_id INTEGER NOT NULL,
                ip_address TEXT NOT NULL,
                source_name TEXT NOT NULL,
                country TEXT,
                city TEXT,
                latitude REAL,
                longitude REAL,
                validation_status TEXT NOT NULL,
                FOREIGN KEY(investigation_id) REFERENCES investigations(id)
            );

            CREATE TABLE IF NOT EXISTS whois_records (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                investigation_id INTEGER NOT NULL,
                domain TEXT NOT NULL,
                registrar TEXT,
                created_date TEXT,
                expires_date TEXT,
                name_servers TEXT,
                raw_text TEXT,
                source_name TEXT NOT NULL,
                validation_status TEXT NOT NULL,
                FOREIGN KEY(investigation_id) REFERENCES investigations(id)
            );

            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                investigation_id INTEGER NOT NULL,
                scanner TEXT NOT NULL,
                started_at TEXT NOT NULL,
                finished_at TEXT,
                FOREIGN KEY(investigation_id) REFERENCES investigations(id)
            );

            CREATE TABLE IF NOT EXISTS scan_ports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER NOT NULL,
                port INTEGER NOT NULL,
                protocol TEXT NOT NULL,
                status TEXT NOT NULL,
                skip_reason TEXT,
                FOREIGN KEY(scan_id) REFERENCES scans(id)
            );

            CREATE TABLE IF NOT EXISTS logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                level TEXT NOT NULL,
                event TEXT NOT NULL,
                details TEXT,
                created_at TEXT NOT NULL
            );
            """
        )
        conn.commit()


def log_event(level: str, event: str, details: str = ""):
    timestamp = datetime.utcnow().isoformat()
    with closing(db_connection()) as conn:
        conn.execute(
            "INSERT INTO logs(level, event, details, created_at) VALUES(?, ?, ?, ?)",
            (level, event, details, timestamp),
        )
        conn.commit()
    getattr(logging, level.lower(), logging.info)("%s | %s", event, details)


def hash_secret(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


def check_external_access() -> bool:
    if not EXTERNAL_ACCESS_SECRET:
        return True
    supplied = flask_request.headers.get("X-Access-Hash", "")
    return supplied == hash_secret(EXTERNAL_ACCESS_SECRET)


def detect_target_type(value: str) -> str:
    try:
        ipaddress.ip_address(value)
        return "ip"
    except ValueError:
        return "domain"


def query_whois_raw(target: str) -> str:
    with socket.create_connection(("whois.iana.org", 43), timeout=10) as sock:
        sock.sendall((target + "\r\n").encode("utf-8"))
        data = b""
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            data += chunk
    return data.decode("utf-8", errors="ignore")


def parse_whois(raw_text: str):
    registrar = ""
    created_date = ""
    expires_date = ""
    name_servers = []
    for line in raw_text.splitlines():
        lower = line.lower()
        if lower.startswith("registrar:") and not registrar:
            registrar = line.split(":", 1)[1].strip()
        elif ("creation date:" in lower or "created:" in lower) and not created_date:
            created_date = line.split(":", 1)[1].strip()
        elif ("expiry date:" in lower or "expires:" in lower or "expiration date:" in lower) and not expires_date:
            expires_date = line.split(":", 1)[1].strip()
        elif lower.startswith("nserver:") or lower.startswith("name server:"):
            name_servers.append(line.split(":", 1)[1].strip())
    return {
        "registrar": registrar,
        "created_date": created_date,
        "expires_date": expires_date,
        "name_servers": ", ".join(name_servers),
    }


def geolocate_ip(ip_address: str):
    url = f"http://ip-api.com/json/{parse.quote(ip_address)}"
    with request.urlopen(url, timeout=8) as response:
        payload = response.read().decode("utf-8")
    import json

    result = json.loads(payload)
    if result.get("status") != "success":
        raise ValueError(result.get("message", "IP-Auflösung fehlgeschlagen"))
    return {
        "country": result.get("country", ""),
        "city": result.get("city", ""),
        "latitude": result.get("lat"),
        "longitude": result.get("lon"),
    }


def calculate_validation(investigation_id: int):
    with closing(db_connection()) as conn:
        rows = conn.execute(
            "SELECT ip_address, COUNT(DISTINCT source_name) as c FROM ip_records WHERE investigation_id = ? GROUP BY ip_address",
            (investigation_id,),
        ).fetchall()
        for row in rows:
            status = "bestätigt" if row["c"] > 1 else "einzelquelle"
            conn.execute(
                "UPDATE ip_records SET validation_status = ? WHERE investigation_id = ? AND ip_address = ?",
                (status, investigation_id, row["ip_address"]),
            )

        whois_rows = conn.execute(
            "SELECT domain, COUNT(DISTINCT source_name) as c FROM whois_records WHERE investigation_id = ? GROUP BY domain",
            (investigation_id,),
        ).fetchall()
        for row in whois_rows:
            status = "bestätigt" if row["c"] > 1 else "einzelquelle"
            conn.execute(
                "UPDATE whois_records SET validation_status = ? WHERE investigation_id = ? AND domain = ?",
                (status, investigation_id, row["domain"]),
            )
        conn.commit()


@app.route("/")
def index():
    with closing(db_connection()) as conn:
        investigations = conn.execute(
            "SELECT * FROM investigations ORDER BY id DESC LIMIT 50"
        ).fetchall()
    return render_template("index.html", investigations=investigations)


@app.route("/investigation", methods=["POST"])
def create_investigation():
    target = flask_request.form.get("target", "").strip()
    source_name = flask_request.form.get("source_name", "manuell").strip() or "manuell"
    if not target:
        return redirect(url_for("index"))

    target_type = detect_target_type(target)
    created_at = datetime.utcnow().isoformat()

    with closing(db_connection()) as conn:
        cursor = conn.execute(
            "INSERT INTO investigations(target, target_type, created_at) VALUES (?, ?, ?)",
            (target, target_type, created_at),
        )
        investigation_id = cursor.lastrowid

        if target_type == "domain":
            raw = query_whois_raw(target)
            parsed = parse_whois(raw)
            conn.execute(
                """
                INSERT INTO whois_records(
                    investigation_id, domain, registrar, created_date, expires_date, name_servers,
                    raw_text, source_name, validation_status
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    investigation_id,
                    target,
                    parsed["registrar"],
                    parsed["created_date"],
                    parsed["expires_date"],
                    parsed["name_servers"],
                    raw,
                    source_name,
                    "einzelquelle",
                ),
            )

            try:
                resolved_ip = socket.gethostbyname(target)
                geo = geolocate_ip(resolved_ip)
                conn.execute(
                    """
                    INSERT INTO ip_records(
                        investigation_id, ip_address, source_name, country, city, latitude, longitude, validation_status
                    ) VALUES(?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        investigation_id,
                        resolved_ip,
                        source_name,
                        geo["country"],
                        geo["city"],
                        geo["latitude"],
                        geo["longitude"],
                        "einzelquelle",
                    ),
                )
            except Exception as exc:
                log_event("WARNING", "GEOLOCATION_FAILED", f"{target}: {exc}")
        else:
            geo = geolocate_ip(target)
            conn.execute(
                """
                INSERT INTO ip_records(
                    investigation_id, ip_address, source_name, country, city, latitude, longitude, validation_status
                ) VALUES(?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    investigation_id,
                    target,
                    source_name,
                    geo["country"],
                    geo["city"],
                    geo["latitude"],
                    geo["longitude"],
                    "einzelquelle",
                ),
            )

        conn.commit()

    calculate_validation(investigation_id)
    log_event("INFO", "INVESTIGATION_CREATED", f"target={target}|source={source_name}")
    return redirect(url_for("detail", investigation_id=investigation_id))


@app.route("/investigation/<int:investigation_id>")
def detail(investigation_id: int):
    with closing(db_connection()) as conn:
        investigation = conn.execute(
            "SELECT * FROM investigations WHERE id = ?", (investigation_id,)
        ).fetchone()
        if not investigation:
            return redirect(url_for("index"))

        ip_records = conn.execute(
            "SELECT * FROM ip_records WHERE investigation_id = ? ORDER BY id DESC",
            (investigation_id,),
        ).fetchall()
        whois_records = conn.execute(
            "SELECT * FROM whois_records WHERE investigation_id = ? ORDER BY id DESC",
            (investigation_id,),
        ).fetchall()
        scans = conn.execute(
            "SELECT * FROM scans WHERE investigation_id = ? ORDER BY id DESC",
            (investigation_id,),
        ).fetchall()
        logs = conn.execute(
            "SELECT * FROM logs ORDER BY id DESC LIMIT 100",
        ).fetchall()

    return render_template(
        "detail.html",
        investigation=investigation,
        ip_records=ip_records,
        whois_records=whois_records,
        scans=scans,
        logs=logs,
    )


@app.route("/scan/<int:investigation_id>", methods=["POST"])
def add_scan(investigation_id: int):
    scanner = flask_request.form.get("scanner", "nmap")
    ports = flask_request.form.get("ports", "")
    skipped_ports = flask_request.form.get("skipped_ports", "")

    started_at = datetime.utcnow().isoformat()
    with closing(db_connection()) as conn:
        cursor = conn.execute(
            "INSERT INTO scans(investigation_id, scanner, started_at, finished_at) VALUES (?, ?, ?, ?)",
            (investigation_id, scanner, started_at, datetime.utcnow().isoformat()),
        )
        scan_id = cursor.lastrowid

        for p in [p.strip() for p in ports.split(",") if p.strip()]:
            conn.execute(
                "INSERT INTO scan_ports(scan_id, port, protocol, status, skip_reason) VALUES (?, ?, ?, ?, ?)",
                (scan_id, int(p), "tcp", "offen", None),
            )

        for p in [p.strip() for p in skipped_ports.split(",") if p.strip()]:
            conn.execute(
                "INSERT INTO scan_ports(scan_id, port, protocol, status, skip_reason) VALUES (?, ?, ?, ?, ?)",
                (scan_id, int(p), "tcp", "übersprungen", "manuell übersprungen"),
            )

        conn.commit()

    log_event("INFO", "SCAN_IMPORTED", f"investigation_id={investigation_id}|scan_id={scan_id}")
    return redirect(url_for("detail", investigation_id=investigation_id))


@app.route("/scan/<int:scan_id>/ports")
def scan_ports(scan_id: int):
    with closing(db_connection()) as conn:
        rows = conn.execute(
            "SELECT * FROM scan_ports WHERE scan_id = ? ORDER BY port ASC", (scan_id,)
        ).fetchall()
    return jsonify([dict(row) for row in rows])


@app.route("/export/<int:investigation_id>")
def export_data(investigation_id: int):
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["type", "target", "source", "validation", "country", "city", "details"])
    with closing(db_connection()) as conn:
        for row in conn.execute(
            "SELECT * FROM ip_records WHERE investigation_id = ?", (investigation_id,)
        ):
            writer.writerow(
                [
                    "ip",
                    row["ip_address"],
                    row["source_name"],
                    row["validation_status"],
                    row["country"],
                    row["city"],
                    "",
                ]
            )

        for row in conn.execute(
            "SELECT * FROM whois_records WHERE investigation_id = ?", (investigation_id,)
        ):
            writer.writerow(
                [
                    "whois",
                    row["domain"],
                    row["source_name"],
                    row["validation_status"],
                    "",
                    "",
                    row["registrar"],
                ]
            )

    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={
            "Content-Disposition": f"attachment; filename=investigation_{investigation_id}.csv"
        },
    )


@app.route("/api/investigation/<int:investigation_id>")
def api_investigation(investigation_id: int):
    if not check_external_access():
        log_event("WARNING", "EXTERNAL_ACCESS_DENIED", f"investigation_id={investigation_id}")
        return jsonify({"error": "unauthorized"}), 401

    with closing(db_connection()) as conn:
        investigation = conn.execute(
            "SELECT * FROM investigations WHERE id = ?", (investigation_id,)
        ).fetchone()
        ip_rows = conn.execute(
            "SELECT * FROM ip_records WHERE investigation_id = ?", (investigation_id,)
        ).fetchall()
        whois_rows = conn.execute(
            "SELECT * FROM whois_records WHERE investigation_id = ?", (investigation_id,)
        ).fetchall()

    return jsonify(
        {
            "investigation": dict(investigation) if investigation else None,
            "ip_records": [dict(row) for row in ip_rows],
            "whois_records": [dict(row) for row in whois_rows],
        }
    )


if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", port=5000)
