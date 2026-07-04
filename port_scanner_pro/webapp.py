import hashlib
import hmac
import html
import ipaddress
import json
import os
import secrets
import sqlite3
import smtplib
from datetime import datetime, timedelta
from email.message import EmailMessage
from functools import wraps
from pathlib import Path
from queue import Empty, Queue
from threading import Event, Lock, Thread
from urllib.parse import parse_qs, urlsplit

from flask import Flask, Response, current_app, flash, g, redirect, render_template, request, send_file, session, stream_with_context, url_for

from port_scanner_pro.config.settings import ScannerConfig, load_mail_config
from port_scanner_pro.core.exceptions import PortScannerException
from port_scanner_pro.reports.generator import ReportGenerator
from port_scanner_pro.scanner.port_scanner import PortScanner
from port_scanner_pro.services.ai_summaries import add_friendly_summaries
from port_scanner_pro.services.vulnerabilities import enrich_services_with_cves
from port_scanner_pro.utils.validators import InputValidator


BASE_DIR = Path(__file__).resolve().parent
DATABASE_PATH = BASE_DIR / "port_scanner.db"
FULL_SCAN_THREADS = 500
FULL_SCAN_TIMEOUT = 0.15
VERIFICATION_CODE_TTL_MINUTES = 10
SCAN_CANCEL_EVENTS = {}
SCAN_CANCEL_LOCK = Lock()
CONTACT_EMAIL = "clara.securityscanner@gmail.com"
CONTACT_PHONE = "+91 98765 43210"
DEFAULT_RESTRICTED_TARGETS = (
    ("suffix", ".gov", "Government domain suffix"),
    ("suffix", ".gov.in", "Indian government domain suffix"),
    ("suffix", ".nic.in", "Indian National Informatics Centre domain suffix"),
    ("suffix", ".mil", "Military domain suffix"),
    ("suffix", ".mil.in", "Indian military domain suffix"),
    ("suffix", ".defence.gov.in", "Defence government domain suffix"),
    ("keyword", "defence", "Defence-related target keyword"),
    ("keyword", "defense", "Defence-related target keyword"),
    ("keyword", "army", "Army-related target keyword"),
    ("keyword", "navy", "Navy-related target keyword"),
    ("keyword", "airforce", "Air force-related target keyword"),
    ("keyword", "air-force", "Air force-related target keyword"),
    ("keyword", "drdo", "Defence research target keyword"),
    ("keyword", "police", "Law-enforcement target keyword"),
    ("keyword", "hospital", "Healthcare target keyword"),
    ("keyword", "healthcare", "Healthcare target keyword"),
    ("keyword", "bank", "Financial target keyword"),
    ("keyword", "stockexchange", "Financial-market target keyword"),
)


def create_app() -> Flask:
    app = Flask(__name__, template_folder="templates", static_folder="static")
    mail_config = load_mail_config()
    app.config["SECRET_KEY"] = os.environ.get("PORT_SCANNER_SECRET", "change-this-secret-key")
    app.config["DATABASE"] = str(DATABASE_PATH)
    app.config["MAIL_CONFIG"] = mail_config

    register_database_hooks(app)
    register_routes(app)

    with app.app_context():
        init_db()

    return app

def register_database_hooks(app: Flask) -> None:
    @app.before_request
    def load_current_user():
        g.user = None
        user_id = session.get("user_id")
        if user_id:
            g.user = get_user_by_id(user_id)

    @app.teardown_appcontext
    def close_db(_error):
        db = g.pop("db", None)
        if db is not None:
            db.close()

    @app.after_request
    def prevent_stale_authenticated_pages(response):
        if session.get("user_id"):
            response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
            response.headers["Pragma"] = "no-cache"
            response.headers["Expires"] = "0"
        return response


def get_db() -> sqlite3.Connection:
    if "db" not in g:
        g.db = sqlite3.connect(current_app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
    return g.db


def init_db() -> None:
    db = get_db()
    db.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            full_name TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'user',
            status TEXT NOT NULL DEFAULT 'pending',
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            target TEXT NOT NULL,
            start_port INTEGER NOT NULL,
            end_port INTEGER NOT NULL,
            total_ports_scanned INTEGER NOT NULL,
            total_open_ports INTEGER NOT NULL,
            duration_seconds REAL NOT NULL,
            open_ports_json TEXT NOT NULL,
            services_json TEXT NOT NULL DEFAULT '[]',
            cve_findings_json TEXT NOT NULL DEFAULT '[]',
            created_at TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users (id)
        );

        CREATE TABLE IF NOT EXISTS restricted_targets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            rule_type TEXT NOT NULL,
            rule_value TEXT NOT NULL,
            reason TEXT NOT NULL,
            created_at TEXT NOT NULL,
            UNIQUE (rule_type, rule_value)
        );

        CREATE TABLE IF NOT EXISTS security_incidents (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            user_name TEXT NOT NULL,
            user_email TEXT NOT NULL,
            target TEXT NOT NULL,
            target_host TEXT NOT NULL,
            start_port INTEGER NOT NULL,
            end_port INTEGER NOT NULL,
            matched_rule TEXT NOT NULL,
            reason TEXT NOT NULL,
            source_ip TEXT,
            user_agent TEXT,
            action_taken TEXT NOT NULL,
            admin_alert_sent INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users (id)
        );
        """
    )
    ensure_users_schema()
    ensure_scans_schema()
    seed_default_restricted_targets()
    db.commit()
    ensure_default_admin()
    if os.environ.get("PORT_SCANNER_CREATE_DEMO_USERS", "false").strip().lower() == "true":
        ensure_demo_accounts()


def ensure_users_schema() -> None:
    db = get_db()
    columns = {row["name"] for row in db.execute("PRAGMA table_info(users)").fetchall()}
    if "email_verified_at" not in columns:
        db.execute("ALTER TABLE users ADD COLUMN email_verified_at TEXT")
    if "verification_code_hash" not in columns:
        db.execute("ALTER TABLE users ADD COLUMN verification_code_hash TEXT")
    if "verification_code_expires_at" not in columns:
        db.execute("ALTER TABLE users ADD COLUMN verification_code_expires_at TEXT")
    db.execute(
        """
        UPDATE users
        SET status = 'pending_verification'
        WHERE status = 'pending'
        """
    )
    db.commit()


def ensure_scans_schema() -> None:
    db = get_db()
    columns = {row["name"] for row in db.execute("PRAGMA table_info(scans)").fetchall()}
    if "services_json" not in columns:
        db.execute("ALTER TABLE scans ADD COLUMN services_json TEXT NOT NULL DEFAULT '[]'")
    if "cve_findings_json" not in columns:
        db.execute("ALTER TABLE scans ADD COLUMN cve_findings_json TEXT NOT NULL DEFAULT '[]'")
    db.commit()


def seed_default_restricted_targets() -> None:
    db = get_db()
    db.executemany(
        """
        INSERT OR IGNORE INTO restricted_targets (rule_type, rule_value, reason, created_at)
        VALUES (?, ?, ?, ?)
        """,
        [
            (rule_type, rule_value, reason, datetime.utcnow().isoformat())
            for rule_type, rule_value, reason in DEFAULT_RESTRICTED_TARGETS
        ],
    )
    db.commit()


def ensure_default_admin() -> None:
    admin_email = os.environ.get("PORT_SCANNER_ADMIN_EMAIL", "admin@portscanner.local").strip().lower()
    admin_password = os.environ.get("PORT_SCANNER_ADMIN_PASSWORD", "admin123")
    db = get_db()
    db.execute(
        """
        INSERT OR IGNORE INTO users (full_name, email, password_hash, role, status, created_at)
        VALUES (?, ?, ?, 'admin', 'approved', ?)
        """,
        (
            "System Administrator",
            admin_email,
            hash_password(admin_password),
            datetime.utcnow().isoformat(),
        ),
    )
    db.commit()


def ensure_demo_accounts() -> None:
    db = get_db()
    demo_accounts = [
        {
            "full_name": "Demo Administrator",
            "email": "demo.admin@portscanner.local",
            "password": "DemoAdmin123",
            "role": "admin",
            "status": "approved",
        },
        {
            "full_name": "Demo User",
            "email": "demo.user@portscanner.local",
            "password": "DemoUser123",
            "role": "user",
            "status": "approved",
        },
    ]

    for account in demo_accounts:
        db.execute(
            """
            INSERT OR IGNORE INTO users (full_name, email, password_hash, role, status, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                account["full_name"],
                account["email"],
                hash_password(account["password"]),
                account["role"],
                account["status"],
                datetime.utcnow().isoformat(),
            ),
        )
    db.commit()


def hash_password(password: str) -> str:
    salt = os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 100000)
    return f"{salt.hex()}${digest.hex()}"


def verify_password(password: str, stored_value: str) -> bool:
    salt_hex, digest_hex = stored_value.split("$", 1)
    salt = bytes.fromhex(salt_hex)
    expected = bytes.fromhex(digest_hex)
    actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 100000)
    return hmac.compare_digest(actual, expected)


def generate_verification_code() -> str:
    return f"{secrets.randbelow(10000):04d}"


def hash_verification_code(code: str) -> str:
    secret = current_app.config["SECRET_KEY"].encode("utf-8")
    return hmac.new(secret, code.encode("utf-8"), hashlib.sha256).hexdigest()


def store_verification_code(user_id: int, code: str) -> None:
    expires_at = datetime.utcnow() + timedelta(minutes=VERIFICATION_CODE_TTL_MINUTES)
    get_db().execute(
        """
        UPDATE users
        SET verification_code_hash = ?, verification_code_expires_at = ?
        WHERE id = ?
        """,
        (hash_verification_code(code), expires_at.isoformat(), user_id),
    )
    get_db().commit()


def is_valid_verification_code(user, code: str) -> bool:
    if not user["verification_code_hash"] or not user["verification_code_expires_at"]:
        return False

    try:
        expires_at = datetime.fromisoformat(user["verification_code_expires_at"])
    except ValueError:
        return False

    if datetime.utcnow() > expires_at:
        return False

    return hmac.compare_digest(user["verification_code_hash"], hash_verification_code(code))


def send_verification_email(full_name: str, email: str, code: str) -> bool:
    mail_config = current_app.config["MAIL_CONFIG"]
    if not mail_config.is_configured:
        return False
    safe_full_name = html.escape(full_name)

    message = EmailMessage()
    message["Subject"] = "Verify your CSS-ClaraSecurityScanner account"
    message["From"] = mail_config.mail_from
    message["To"] = email
    plain_text = "\n".join(
        [
            f"Hello {full_name},",
            "",
            "Thanks for registering with CSS-ClaraSecurityScanner.",
            "Enter this 4 digit verification code on the website:",
            code,
            "",
            f"This code expires in {VERIFICATION_CODE_TTL_MINUTES} minutes.",
        ]
    )
    html_body = f"""
    <html>
      <body style="margin:0;padding:24px;background:#f4f7fb;font-family:Arial,sans-serif;color:#111827;">
        <div style="max-width:520px;margin:0 auto;background:#ffffff;border:1px solid #dbe4ef;border-radius:12px;padding:24px;">
          <h2 style="margin:0 0 12px;font-size:22px;color:#0f172a;">Verify your account</h2>
          <p style="margin:0 0 16px;font-size:15px;line-height:1.5;">Hello {safe_full_name},</p>
          <p style="margin:0 0 18px;font-size:15px;line-height:1.5;">Enter this 4 digit verification code on the website:</p>
          <div style="font-size:38px;line-height:1;font-weight:800;letter-spacing:8px;color:#0f172a;background:#eef6ff;border:1px solid #bfdbfe;border-radius:10px;padding:18px 20px;text-align:center;">
            {code}
          </div>
          <p style="margin:18px 0 0;font-size:14px;color:#475569;">This code expires in {VERIFICATION_CODE_TTL_MINUTES} minutes.</p>
        </div>
      </body>
    </html>
    """
    message.set_content(plain_text)
    message.add_alternative(html_body, subtype="html")

    smtp_client = smtplib.SMTP_SSL if mail_config.smtp_use_ssl else smtplib.SMTP
    with smtp_client(mail_config.smtp_host, mail_config.smtp_port, timeout=20) as server:
        if mail_config.smtp_use_tls and not mail_config.smtp_use_ssl:
            server.starttls()
        if mail_config.smtp_username:
            server.login(mail_config.smtp_username, mail_config.smtp_password)
        server.send_message(message)

    return True


def send_password_reset_email(full_name: str, email: str, code: str) -> bool:
    mail_config = current_app.config["MAIL_CONFIG"]
    if not mail_config.is_configured:
        return False
    safe_full_name = html.escape(full_name)

    message = EmailMessage()
    message["Subject"] = "Reset your CSS-ClaraSecurityScanner password"
    message["From"] = mail_config.mail_from
    message["To"] = email
    plain_text = "\n".join(
        [
            f"Hello {full_name},",
            "",
            "We received a request to reset your CSS-ClaraSecurityScanner password.",
            "Enter this 4 digit reset code on the website:",
            code,
            "",
            f"This code expires in {VERIFICATION_CODE_TTL_MINUTES} minutes.",
            "If you did not request this, you can ignore this email.",
        ]
    )
    html_body = f"""
    <html>
      <body style="margin:0;padding:24px;background:#f4f7fb;font-family:Arial,sans-serif;color:#111827;">
        <div style="max-width:520px;margin:0 auto;background:#ffffff;border:1px solid #dbe4ef;border-radius:12px;padding:24px;">
          <h2 style="margin:0 0 12px;font-size:22px;color:#0f172a;">Reset your password</h2>
          <p style="margin:0 0 16px;font-size:15px;line-height:1.5;">Hello {safe_full_name},</p>
          <p style="margin:0 0 18px;font-size:15px;line-height:1.5;">Enter this 4 digit reset code on the website:</p>
          <div style="font-size:38px;line-height:1;font-weight:800;letter-spacing:8px;color:#0f172a;background:#eef6ff;border:1px solid #bfdbfe;border-radius:10px;padding:18px 20px;text-align:center;">
            {code}
          </div>
          <p style="margin:18px 0 0;font-size:14px;color:#475569;">This code expires in {VERIFICATION_CODE_TTL_MINUTES} minutes.</p>
          <p style="margin:10px 0 0;font-size:13px;color:#64748b;">If you did not request this, you can ignore this email.</p>
        </div>
      </body>
    </html>
    """
    message.set_content(plain_text)
    message.add_alternative(html_body, subtype="html")

    smtp_client = smtplib.SMTP_SSL if mail_config.smtp_use_ssl else smtplib.SMTP
    with smtp_client(mail_config.smtp_host, mail_config.smtp_port, timeout=20) as server:
        if mail_config.smtp_use_tls and not mail_config.smtp_use_ssl:
            server.starttls()
        if mail_config.smtp_username:
            server.login(mail_config.smtp_username, mail_config.smtp_password)
        server.send_message(message)

    return True


def get_admin_alert_email() -> str:
    mail_config = current_app.config["MAIL_CONFIG"]
    return (
        os.environ.get("ADMIN_ALERT_EMAIL", "").strip()
        or mail_config.smtp_username
        or mail_config.mail_from
        or os.environ.get("PORT_SCANNER_ADMIN_EMAIL", "").strip()
    )


def send_security_incident_email(incident) -> bool:
    mail_config = current_app.config["MAIL_CONFIG"]
    admin_email = get_admin_alert_email()
    if not mail_config.is_configured or not admin_email:
        return False

    message = EmailMessage()
    message["Subject"] = f"Restricted scan attempt blocked | Incident #{incident['id']}"
    message["From"] = mail_config.mail_from
    message["To"] = admin_email
    lines = [
        "CSS-ClaraSecurityScanner blocked a restricted target scan attempt.",
        "",
        f"Incident ID: {incident['id']}",
        f"User: {incident['user_name']} ({incident['user_email']})",
        f"User ID: {incident['user_id']}",
        f"Target entered: {incident['target']}",
        f"Normalized target: {incident['target_host']}",
        f"Attempted port range: {incident['start_port']}-{incident['end_port']}",
        f"Matched restriction: {incident['matched_rule']}",
        f"Reason: {incident['reason']}",
        f"Action taken: {incident['action_taken']}",
        f"Source IP: {incident['source_ip'] or 'Not available'}",
        f"User agent: {incident['user_agent'] or 'Not available'}",
        f"Timestamp UTC: {incident['created_at']}",
        "",
        "Review the incident in the admin dashboard before unblocking the user.",
    ]
    message.set_content("\n".join(lines))
    message.add_alternative(
        f"""
        <html>
          <body style="margin:0;padding:24px;background:#f4f7fb;font-family:Arial,sans-serif;color:#111827;">
            <div style="max-width:680px;margin:0 auto;background:#fff;border:1px solid #dbe4ef;border-radius:12px;padding:24px;">
              <h2 style="margin-top:0;color:#991b1b;">Restricted scan attempt blocked</h2>
              <p>A restricted target scan attempt was blocked and the user account was marked blocked.</p>
              <table style="width:100%;border-collapse:collapse;">
                <tr><td style="padding:8px;border:1px solid #dbe4ef;"><strong>Incident</strong></td><td style="padding:8px;border:1px solid #dbe4ef;">#{incident['id']}</td></tr>
                <tr><td style="padding:8px;border:1px solid #dbe4ef;"><strong>User</strong></td><td style="padding:8px;border:1px solid #dbe4ef;">{html.escape(incident['user_name'])} ({html.escape(incident['user_email'])})</td></tr>
                <tr><td style="padding:8px;border:1px solid #dbe4ef;"><strong>Target</strong></td><td style="padding:8px;border:1px solid #dbe4ef;">{html.escape(incident['target'])}</td></tr>
                <tr><td style="padding:8px;border:1px solid #dbe4ef;"><strong>Port Range</strong></td><td style="padding:8px;border:1px solid #dbe4ef;">{incident['start_port']}-{incident['end_port']}</td></tr>
                <tr><td style="padding:8px;border:1px solid #dbe4ef;"><strong>Restriction</strong></td><td style="padding:8px;border:1px solid #dbe4ef;">{html.escape(incident['matched_rule'])}</td></tr>
                <tr><td style="padding:8px;border:1px solid #dbe4ef;"><strong>Source IP</strong></td><td style="padding:8px;border:1px solid #dbe4ef;">{html.escape(incident['source_ip'] or 'Not available')}</td></tr>
                <tr><td style="padding:8px;border:1px solid #dbe4ef;"><strong>Timestamp UTC</strong></td><td style="padding:8px;border:1px solid #dbe4ef;">{html.escape(incident['created_at'])}</td></tr>
              </table>
            </div>
          </body>
        </html>
        """,
        subtype="html",
    )

    smtp_client = smtplib.SMTP_SSL if mail_config.smtp_use_ssl else smtplib.SMTP
    with smtp_client(mail_config.smtp_host, mail_config.smtp_port, timeout=20) as server:
        if mail_config.smtp_use_tls and not mail_config.smtp_use_ssl:
            server.starttls()
        if mail_config.smtp_username:
            server.login(mail_config.smtp_username, mail_config.smtp_password)
        server.send_message(message)

    return True


def send_scan_completed_email(user, scan: dict, risk_score: int, report_path: str) -> bool:
    mail_config = current_app.config["MAIL_CONFIG"]
    if not mail_config.is_configured:
        return False

    report_file = Path(report_path)
    contact_url = f"{mail_config.app_base_url}/#contact"
    risk_message = ""
    if risk_score >= 6:
        risk_message = (
            "Your scan risk score is high. If you want to close or review the risky open ports, "
            f"please contact us at {CONTACT_EMAIL}, {CONTACT_PHONE}, or use {contact_url}."
        )

    message = EmailMessage()
    message["Subject"] = f"Scan completed for {scan['target']} | CSS-ClaraSecurityScanner"
    message["From"] = mail_config.mail_from
    message["To"] = user["email"]

    lines = [
        f"Hello {user['full_name']},",
        "",
        "Your scan has completed successfully.",
        "",
        f"Target: {scan['target']}",
        f"Total Ports Scanned: {scan['total_ports_scanned']}",
        f"Open Ports Found: {scan['total_open_ports']}",
        f"Risk Score: {risk_score}/10",
        "",
    ]
    if risk_message:
        lines.extend([risk_message, ""])
    lines.extend(
        [
            "Your PDF security report is attached.",
            "",
            "Contact CSS-ClaraSecurityScanner:",
            f"Email: {CONTACT_EMAIL}",
            f"Phone: {CONTACT_PHONE}",
            f"Contact Page: {contact_url}",
        ]
    )
    message.set_content("\n".join(lines))

    html_warning = ""
    if risk_message:
        html_warning = f"""
        <div style="margin:18px 0;padding:14px;border-radius:10px;background:#fff3cd;border:1px solid #facc15;color:#713f12;">
          <strong>High risk notice:</strong> {html.escape(risk_message)}
        </div>
        """
    html_body = f"""
    <html>
      <body style="margin:0;padding:24px;background:#f4f7fb;font-family:Arial,sans-serif;color:#111827;">
        <div style="max-width:640px;margin:0 auto;background:#ffffff;border:1px solid #dbe4ef;border-radius:12px;padding:24px;">
          <h2 style="margin:0 0 12px;color:#0f172a;">Your scan is completed</h2>
          <p>Hello {html.escape(user['full_name'])},</p>
          <p>Your CSS-ClaraSecurityScanner scan has completed successfully. The PDF report is attached.</p>
          <table style="width:100%;border-collapse:collapse;margin-top:14px;">
            <tr><td style="padding:8px;border:1px solid #dbe4ef;"><strong>Target</strong></td><td style="padding:8px;border:1px solid #dbe4ef;">{html.escape(scan['target'])}</td></tr>
            <tr><td style="padding:8px;border:1px solid #dbe4ef;"><strong>Total Ports Scanned</strong></td><td style="padding:8px;border:1px solid #dbe4ef;">{scan['total_ports_scanned']}</td></tr>
            <tr><td style="padding:8px;border:1px solid #dbe4ef;"><strong>Open Ports Found</strong></td><td style="padding:8px;border:1px solid #dbe4ef;">{scan['total_open_ports']}</td></tr>
            <tr><td style="padding:8px;border:1px solid #dbe4ef;"><strong>Risk Score</strong></td><td style="padding:8px;border:1px solid #dbe4ef;">{risk_score}/10</td></tr>
          </table>
          {html_warning}
          <p style="margin-top:18px;"><strong>Contact:</strong> {CONTACT_EMAIL} | {CONTACT_PHONE}</p>
          <p><a href="{contact_url}">Open Contact Us page</a></p>
        </div>
      </body>
    </html>
    """
    message.add_alternative(html_body, subtype="html")
    message.add_attachment(
        report_file.read_bytes(),
        maintype="application",
        subtype="pdf",
        filename=report_file.name,
    )

    smtp_client = smtplib.SMTP_SSL if mail_config.smtp_use_ssl else smtplib.SMTP
    with smtp_client(mail_config.smtp_host, mail_config.smtp_port, timeout=20) as server:
        if mail_config.smtp_use_tls and not mail_config.smtp_use_ssl:
            server.starttls()
        if mail_config.smtp_username:
            server.login(mail_config.smtp_username, mail_config.smtp_password)
        server.send_message(message)

    return True


def get_user_by_id(user_id: int):
    return get_db().execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()


def get_user_by_email(email: str):
    normalized = email.strip().lower()
    return get_db().execute("SELECT * FROM users WHERE email = ?", (normalized,)).fetchone()


def delete_user_completely(user_id: int) -> None:
    db = get_db()
    db.execute("DELETE FROM scans WHERE user_id = ?", (user_id,))
    db.execute("DELETE FROM security_incidents WHERE user_id = ?", (user_id,))
    db.execute("DELETE FROM users WHERE id = ?", (user_id,))
    db.commit()


def normalize_target_host(target: str) -> str:
    target = target.strip().lower()
    parsed = urlsplit(target if "://" in target else f"//{target}")
    host = parsed.hostname or target.split("/", 1)[0]
    return host.strip().strip(".").lower()


def find_restricted_target_match(target: str):
    host = normalize_target_host(target)
    if not host:
        return None

    rules = get_db().execute(
        "SELECT rule_type, rule_value, reason FROM restricted_targets ORDER BY id"
    ).fetchall()
    for rule in rules:
        rule_type = rule["rule_type"]
        value = rule["rule_value"].strip().lower()
        matched = False
        if rule_type == "exact":
            matched = host == value
        elif rule_type == "suffix":
            suffix = value if value.startswith(".") else f".{value}"
            matched = host.endswith(suffix) or host == suffix[1:]
        elif rule_type == "keyword":
            matched = value in host
        elif rule_type == "cidr":
            try:
                matched = ipaddress.ip_address(host) in ipaddress.ip_network(value, strict=False)
            except ValueError:
                matched = False
        if matched:
            return {
                "host": host,
                "rule": f"{rule_type}:{rule['rule_value']}",
                "reason": rule["reason"],
            }
    return None


def create_restricted_scan_incident(user, form_data: dict, restriction: dict) -> int:
    try:
        start_port = int(form_data.get("start_port", 1))
        end_port = int(form_data.get("end_port", 65535))
    except ValueError:
        start_port, end_port = 1, 65535

    db = get_db()
    db.execute("UPDATE users SET status = 'blocked' WHERE id = ? AND role != 'admin'", (user["id"],))
    cursor = db.execute(
        """
        INSERT INTO security_incidents (
            user_id, user_name, user_email, target, target_host,
            start_port, end_port, matched_rule, reason, source_ip,
            user_agent, action_taken, created_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            user["id"],
            user["full_name"],
            user["email"],
            form_data["target"],
            restriction["host"],
            start_port,
            end_port,
            restriction["rule"],
            restriction["reason"],
            request.remote_addr,
            request.user_agent.string[:500],
            "Scan blocked; user account blocked for admin review.",
            datetime.utcnow().isoformat(),
        ),
    )
    db.commit()
    return cursor.lastrowid


def get_security_incident(incident_id: int):
    return get_db().execute("SELECT * FROM security_incidents WHERE id = ?", (incident_id,)).fetchone()


def mark_incident_alert_sent(incident_id: int) -> None:
    get_db().execute(
        "UPDATE security_incidents SET admin_alert_sent = 1 WHERE id = ?",
        (incident_id,),
    )
    get_db().commit()


def login_required(view):
    @wraps(view)
    def wrapped_view(**kwargs):
        if g.user is None:
            flash("Please log in to continue.", "warning")
            return redirect(url_for("login"))
        if g.user["status"] == "blocked":
            session.clear()
            flash("Your account is blocked for admin review.", "danger")
            return redirect(url_for("login"))
        return view(**kwargs)

    return wrapped_view


def admin_required(view):
    @wraps(view)
    @login_required
    def wrapped_view(**kwargs):
        if g.user["role"] != "admin":
            flash("Admin access is required for that page.", "danger")
            return redirect(url_for("user_dashboard"))
        return view(**kwargs)

    return wrapped_view


def register_routes(app: Flask) -> None:
    @app.route("/")
    def landing():
        return render_template("landing.html", stats=get_dashboard_counts())

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if request.method == "POST":
            full_name = request.form.get("full_name", "").strip()
            email = request.form.get("email", "").strip().lower()
            password = request.form.get("password", "")

            if not full_name or not email or not password:
                flash("All registration fields are required.", "danger")
                return render_template("register.html")

            existing_user = get_user_by_email(email)
            if existing_user:
                if existing_user["status"] == "blocked":
                    flash("This account is blocked for admin review.", "danger")
                    return render_template("register.html")

                if existing_user["status"] != "approved":
                    code = generate_verification_code()
                    store_verification_code(existing_user["id"], code)
                    try:
                        email_sent = send_verification_email(existing_user["full_name"], existing_user["email"], code)
                    except Exception:
                        email_sent = False

                    if email_sent:
                        flash("This email is already pending verification. A new 4 digit code has been sent.", "success")
                    else:
                        flash("This email is pending verification, but the email could not be sent. Please contact the admin.", "warning")
                    session["pending_verification_email"] = existing_user["email"]
                    return redirect(url_for("verify_code", email=existing_user["email"]))

                flash("An account with that email already exists.", "danger")
                return render_template("register.html")

            db = get_db()
            db.execute(
                """
                INSERT INTO users (full_name, email, password_hash, role, status, created_at)
                VALUES (?, ?, ?, 'user', 'pending_verification', ?)
                """,
                (full_name, email, hash_password(password), datetime.utcnow().isoformat()),
            )
            db.commit()

            user = get_user_by_email(email)
            code = generate_verification_code()
            store_verification_code(user["id"], code)

            try:
                email_sent = send_verification_email(full_name, email, code)
            except Exception:
                email_sent = False

            if email_sent:
                flash("Verification code sent. Enter the 4 digit code to activate your account.", "success")
            else:
                flash("Account created, but the verification email could not be sent. Please contact the admin.", "warning")
            session["pending_verification_email"] = email
            return redirect(url_for("verify_code"))

        return render_template("register.html")

    @app.route("/verify-code", methods=["GET", "POST"])
    def verify_code():
        email = request.values.get("email", "").strip().lower() or session.get("pending_verification_email", "")
        if not email:
            flash("Please log in or register before entering a verification code.", "warning")
            return redirect(url_for("login"))

        user = get_user_by_email(email)
        if user is None:
            flash("Account not found for that verification code.", "danger")
            return redirect(url_for("register"))

        if user["status"] == "blocked":
            session.clear()
            flash("This account is blocked for admin review.", "danger")
            return redirect(url_for("login"))

        if user["status"] == "approved":
            session.clear()
            session["user_id"] = user["id"]
            return redirect(url_for("admin_dashboard" if user["role"] == "admin" else "user_dashboard"))

        if request.method == "GET":
            return render_template("verify_code.html", email=email)

        code = request.form.get("code", "").strip()
        if not (code.isdigit() and len(code) == 4):
            flash("Enter the 4 digit code from your email.", "danger")
            return render_template("verify_code.html", email=email)

        if not is_valid_verification_code(user, code):
            flash("Invalid or expired verification code.", "danger")
            return render_template("verify_code.html", email=email)

        db = get_db()
        db.execute(
            """
            UPDATE users
            SET status = 'approved',
                email_verified_at = ?,
                verification_code_hash = NULL,
                verification_code_expires_at = NULL
            WHERE id = ?
            """,
            (datetime.utcnow().isoformat(), user["id"]),
        )
        db.commit()

        session.clear()
        session["user_id"] = user["id"]
        flash("Email verified successfully. You are now logged in.", "success")
        return redirect(url_for("admin_dashboard" if user["role"] == "admin" else "user_dashboard"))

    @app.route("/resend-code", methods=["POST"])
    def resend_code():
        email = request.form.get("email", "").strip().lower()
        user = get_user_by_email(email)
        if user is None:
            flash("Account not found.", "danger")
            return redirect(url_for("register"))

        if user["status"] == "blocked":
            flash("This account is blocked for admin review.", "danger")
            return redirect(url_for("login"))

        if user["status"] == "approved":
            flash("This account is already verified.", "success")
            return redirect(url_for("login"))

        code = generate_verification_code()
        store_verification_code(user["id"], code)
        try:
            email_sent = send_verification_email(user["full_name"], user["email"], code)
        except Exception:
            email_sent = False

        if email_sent:
            flash("A new verification code has been sent.", "success")
        else:
            flash("The verification email could not be sent. Please contact the admin.", "warning")
        session["pending_verification_email"] = email
        return redirect(url_for("verify_code", email=email))

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            email = request.form.get("email", "").strip().lower()
            password = request.form.get("password", "")
            user = get_user_by_email(email)

            if user is None or not verify_password(password, user["password_hash"]):
                flash("Invalid email or password.", "danger")
                return render_template("login.html")

            if user["status"] == "blocked":
                flash("This account is blocked for admin review.", "danger")
                return render_template("login.html")

            if user["status"] != "approved":
                session["pending_verification_email"] = user["email"]
                flash("Please enter the 4 digit code sent to your email before logging in.", "warning")
                return redirect(url_for("verify_code", email=user["email"]))

            session.clear()
            session["user_id"] = user["id"]
            flash("Welcome back.", "success")
            return redirect(url_for("admin_dashboard" if user["role"] == "admin" else "user_dashboard"))

        return render_template("login.html")

    @app.route("/forgot-password", methods=["GET", "POST"])
    def forgot_password():
        if request.method == "POST":
            email = request.form.get("email", "").strip().lower()
            user = get_user_by_email(email)

            if user is None:
                flash("No account found with that email address.", "danger")
                return render_template("forgot_password.html")

            if user["status"] == "blocked":
                flash("This account is blocked for admin review.", "danger")
                return render_template("forgot_password.html")

            if user["status"] != "approved":
                flash("Please verify your email before resetting your password.", "warning")
                session["pending_verification_email"] = user["email"]
                return redirect(url_for("verify_code", email=user["email"]))

            code = generate_verification_code()
            store_verification_code(user["id"], code)
            try:
                email_sent = send_password_reset_email(user["full_name"], user["email"], code)
            except Exception:
                email_sent = False

            if not email_sent:
                flash("Password reset email could not be sent. Please contact the admin.", "warning")
                return render_template("forgot_password.html")

            session["password_reset_email"] = user["email"]
            flash("Password reset code sent. Enter the 4 digit code from your email.", "success")
            return redirect(url_for("reset_password_code"))

        return render_template("forgot_password.html")

    @app.route("/reset-password-code", methods=["GET", "POST"])
    def reset_password_code():
        email = request.values.get("email", "").strip().lower() or session.get("password_reset_email", "")
        if not email:
            flash("Enter your email to reset your password.", "warning")
            return redirect(url_for("forgot_password"))

        user = get_user_by_email(email)
        if user is None:
            flash("Account not found.", "danger")
            return redirect(url_for("forgot_password"))

        if request.method == "GET":
            return render_template("reset_password_code.html", email=email)

        code = request.form.get("code", "").strip()
        if not (code.isdigit() and len(code) == 4):
            flash("Enter the 4 digit reset code from your email.", "danger")
            return render_template("reset_password_code.html", email=email)

        if not is_valid_verification_code(user, code):
            flash("Invalid or expired reset code.", "danger")
            return render_template("reset_password_code.html", email=email)

        session["password_reset_email"] = email
        session["password_reset_verified"] = True
        return redirect(url_for("reset_password"))

    @app.route("/reset-password", methods=["GET", "POST"])
    def reset_password():
        email = session.get("password_reset_email", "")
        reset_verified = session.get("password_reset_verified", False)
        if not email or not reset_verified:
            flash("Please verify your reset code first.", "warning")
            return redirect(url_for("forgot_password"))

        user = get_user_by_email(email)
        if user is None:
            flash("Account not found.", "danger")
            session.pop("password_reset_email", None)
            session.pop("password_reset_verified", None)
            return redirect(url_for("forgot_password"))

        if request.method == "GET":
            return render_template("reset_password.html", email=email)

        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")
        if len(password) < 8:
            flash("Password must be at least 8 characters long.", "danger")
            return render_template("reset_password.html", email=email)
        if password != confirm_password:
            flash("Passwords do not match.", "danger")
            return render_template("reset_password.html", email=email)

        db = get_db()
        db.execute(
            """
            UPDATE users
            SET password_hash = ?,
                verification_code_hash = NULL,
                verification_code_expires_at = NULL
            WHERE id = ?
            """,
            (hash_password(password), user["id"]),
        )
        db.commit()

        session.pop("password_reset_email", None)
        session.pop("password_reset_verified", None)
        flash("Password reset successfully. Please log in with your new password.", "success")
        return redirect(url_for("login"))

    @app.route("/logout")
    def logout():
        session.clear()
        flash("You have been logged out.", "success")
        return redirect(url_for("landing"))

    @app.route("/dashboard", methods=["GET", "POST"])
    @login_required
    def user_dashboard():
        if g.user["role"] == "admin":
            return redirect(url_for("admin_dashboard"))

        scans = get_user_scans(g.user["id"])
        return render_template(
            "user_dashboard.html",
            scans=scans,
            scan_count=len(scans),
        )

    @app.route("/scanner")
    @login_required
    def scanner_page():
        if g.user["role"] == "admin":
            return redirect(url_for("admin_dashboard"))
        return render_template("scanner.html")

    @app.route("/scan-result/<int:scan_id>")
    @login_required
    def scan_result_page(scan_id: int):
        scan = get_scan_for_user(g.user["id"], scan_id)
        if scan is None:
            flash("Scan result not found.", "danger")
            return redirect(url_for("user_dashboard"))
        return render_template("scan_result.html", scan=scan, risk_score=calculate_risk_score(scan))

    @app.route("/scan-result/<int:scan_id>/report.pdf")
    @login_required
    def download_scan_report(scan_id: int):
        scan = get_scan_for_user(g.user["id"], scan_id)
        if scan is None:
            flash("Scan result not found.", "danger")
            return redirect(url_for("user_dashboard"))

        report_generator = ReportGenerator(BASE_DIR / "reports")
        report_path = report_generator.generate_pdf_report(scan, calculate_risk_score(scan))
        return send_file(report_path, as_attachment=True, download_name=Path(report_path).name, mimetype="application/pdf")

    @app.route("/dashboard/scan-live", methods=["POST"])
    @login_required
    def live_scan():
        if g.user["role"] == "admin":
            return stream_error("Admins cannot run user scans from this endpoint.", 403)

        form_data = {
            "target": request.form.get("target", "").strip(),
            "start_port": request.form.get("start_port", "1").strip(),
            "end_port": request.form.get("end_port", "65535").strip(),
            "threads": request.form.get("threads", str(FULL_SCAN_THREADS)).strip(),
            "timeout": request.form.get("timeout", str(FULL_SCAN_TIMEOUT)).strip(),
            "legal_consent": request.form.get("legal_consent", ""),
            "scan_job_id": request.form.get("scan_job_id", "").strip(),
        }

        if form_data["legal_consent"] != "on":
            return stream_error("You must confirm authorized scanning before starting.", 400)

        restriction = find_restricted_target_match(form_data["target"])
        if restriction is not None:
            incident_id = create_restricted_scan_incident(g.user, form_data, restriction)
            incident = get_security_incident(incident_id)
            if incident is not None:
                try:
                    if send_security_incident_email(incident):
                        mark_incident_alert_sent(incident_id)
                except Exception:
                    pass
            session.clear()
            return stream_error(
                "Restricted target detected. The scan was blocked, your account was blocked for admin review, and an admin incident alert was created.",
                403,
            )

        user_id = g.user["id"]

        @stream_with_context
        def generate():
            for event in run_live_scan_for_user(user_id, form_data):
                yield f"data: {json.dumps(event)}\n\n"

        return Response(generate(), mimetype="text/event-stream")

    @app.route("/dashboard/scan-stop", methods=["POST"])
    @login_required
    def stop_scan():
        job_id = request.form.get("scan_job_id", "").strip()
        if not job_id:
            parsed_body = parse_qs(request.get_data(as_text=True))
            job_id = parsed_body.get("scan_job_id", [""])[0].strip()
        if not job_id:
            return {"stopped": False, "message": "Missing scan job id."}, 400

        key = f"{g.user['id']}:{job_id}"
        with SCAN_CANCEL_LOCK:
            stop_event = SCAN_CANCEL_EVENTS.get(key)
            if stop_event is None:
                user_prefix = f"{g.user['id']}:"
                matching_events = [
                    event
                    for event_key, event in SCAN_CANCEL_EVENTS.items()
                    if event_key.startswith(user_prefix)
                ]
                for event in matching_events:
                    event.set()
                if matching_events:
                    return {"stopped": True, "message": "All active scans for this user were stopped."}
                return {"stopped": False, "message": "No active scan found."}, 404

        stop_event.set()
        return {"stopped": True, "message": "Scan stop requested."}

    @app.route("/admin")
    @admin_required
    def admin_dashboard():
        return render_template(
            "admin_dashboard.html",
            stats=get_dashboard_counts(),
            users=get_all_users_with_scan_counts(),
            recent_scans=get_recent_scans(limit=100),
            security_incidents=get_security_incidents(limit=100),
        )

    @app.route("/admin/users/<int:user_id>/edit", methods=["GET", "POST"])
    @admin_required
    def edit_user(user_id: int):
        user = get_user_by_id(user_id)
        if user is None:
            flash("User not found.", "danger")
            return redirect(url_for("admin_dashboard"))

        if request.method == "POST":
            full_name = request.form.get("full_name", "").strip()
            email = request.form.get("email", "").strip().lower()

            if not full_name or not email:
                flash("Name and email are required.", "danger")
                return render_template("edit_user.html", managed_user=user)

            existing_user = get_user_by_email(email)
            if existing_user is not None and existing_user["id"] != user_id:
                flash("That email is already assigned to another account.", "danger")
                return render_template("edit_user.html", managed_user=user)

            status = user["status"]
            email_verified_at = user["email_verified_at"]
            email_changed = email != user["email"]
            if email_changed:
                status = "pending_verification"
                email_verified_at = None

            db = get_db()
            db.execute(
                """
                UPDATE users
                SET full_name = ?, email = ?, status = ?, email_verified_at = ?
                WHERE id = ?
                """,
                (full_name, email, status, email_verified_at, user_id),
            )
            db.commit()

            if email_changed:
                code = generate_verification_code()
                store_verification_code(user_id, code)
                try:
                    send_verification_email(full_name, email, code)
                except Exception:
                    flash("User updated, but the verification email could not be sent.", "warning")
                    return redirect(url_for("admin_dashboard"))

            flash("User details updated.", "success")
            return redirect(url_for("admin_dashboard"))

        return render_template("edit_user.html", managed_user=user)

    @app.route("/admin/users/<int:user_id>/delete", methods=["POST"])
    @admin_required
    def delete_user(user_id: int):
        user = get_user_by_id(user_id)
        if user is None:
            flash("User not found.", "danger")
            return redirect(url_for("admin_dashboard"))

        if user["role"] == "admin":
            flash("The admin account cannot be deleted from the dashboard.", "danger")
            return redirect(url_for("admin_dashboard"))

        delete_user_completely(user_id)
        flash("User deleted completely. The email address can be registered again.", "success")
        return redirect(url_for("admin_dashboard"))

    @app.route("/admin/users/<int:user_id>/unblock", methods=["POST"])
    @admin_required
    def unblock_user(user_id: int):
        user = get_user_by_id(user_id)
        if user is None:
            flash("User not found.", "danger")
            return redirect(url_for("admin_dashboard"))

        if user["role"] == "admin":
            flash("Admin accounts are not unblocked from this control.", "danger")
            return redirect(url_for("admin_dashboard"))

        if user["status"] != "blocked":
            flash("That user is not blocked.", "warning")
            return redirect(url_for("admin_dashboard"))

        get_db().execute("UPDATE users SET status = 'approved' WHERE id = ?", (user_id,))
        get_db().commit()
        flash("User account unblocked. Review the incident record before allowing new scans.", "success")
        return redirect(url_for("admin_dashboard"))


def run_scan_for_user(user_id: int, form_data: dict) -> dict:
    target = form_data["target"]
    if not target:
        raise ValueError("Target host is required.")

    try:
        start_port = int(form_data["start_port"])
        end_port = int(form_data["end_port"])
        threads = int(form_data["threads"])
        timeout = float(form_data["timeout"])
    except ValueError as exc:
        raise ValueError("Ports, threads, and timeout must use valid numeric values.") from exc

    resolved_host = InputValidator.validate_host(target)
    start_port, end_port = InputValidator.validate_port_range(start_port, end_port)
    scanner = PortScanner(
        ScannerConfig(num_threads=threads, connection_timeout=timeout, show_closed_ports=False)
    )
    scan_result = scanner.scan(resolved_host, start_port, end_port)
    open_port_details = scan_result.open_port_details
    cve_findings = enrich_services_with_cves(open_port_details)
    add_friendly_summaries(cve_findings)
    scan_id = save_scan(user_id, target, start_port, end_port, scan_result, open_port_details, cve_findings)

    return {
        "scan_id": scan_id,
        "target": target,
        "resolved_host": resolved_host,
        "open_ports": scan_result.open_ports,
        "open_port_details": open_port_details,
        "cve_findings": cve_findings,
        "total_ports_scanned": scan_result.total_ports_scanned,
        "total_open_ports": scan_result.total_open_ports,
        "duration_seconds": round(scan_result.duration, 2),
    }


def stream_error(message: str, status_code: int) -> Response:
    payload = {"type": "error", "message": message}
    return Response(f"data: {json.dumps(payload)}\n\n", status=status_code, mimetype="text/event-stream")


def run_live_scan_for_user(user_id: int, form_data: dict):
    job_id = form_data.get("scan_job_id") or secrets.token_urlsafe(12)
    job_key = f"{user_id}:{job_id}"
    stop_event = Event()
    with SCAN_CANCEL_LOCK:
        SCAN_CANCEL_EVENTS[job_key] = stop_event

    try:
        target, resolved_host, start_port, end_port, threads, timeout = parse_scan_form(form_data)
    except (ValueError, PortScannerException) as exc:
        with SCAN_CANCEL_LOCK:
            SCAN_CANCEL_EVENTS.pop(job_key, None)
        yield {"type": "error", "message": str(exc)}
        return

    total_ports = (end_port - start_port) + 1
    phase_messages = [
        f"Initializing scan for target: {target}",
        f"Resolving {target}...",
        "Performing TCP SYN stealth scan...",
        "Service detection in progress...",
        "OS fingerprinting...",
        "Analyzing vulnerabilities...",
    ]

    yield {
        "type": "start",
        "scan_job_id": job_id,
        "target": target,
        "resolved_host": resolved_host,
        "start_port": start_port,
        "end_port": end_port,
        "total_ports": total_ports,
        "message": f"Authorization accepted. Scanning {resolved_host}:{start_port}-{end_port}.",
    }
    for message in phase_messages:
        yield {"type": "phase", "message": message}

    event_queue = Queue()
    result_holder = {"scan_result": None, "error": None}

    def progress_callback(event: dict) -> None:
        event_queue.put(event.copy())

    def worker() -> None:
        try:
            scanner = PortScanner(
                ScannerConfig(num_threads=threads, connection_timeout=timeout, show_closed_ports=False)
            )
            result_holder["scan_result"] = scanner.scan(
                resolved_host,
                start_port,
                end_port,
                progress_callback=progress_callback,
                stop_event=stop_event,
            )
        except Exception as exc:
            result_holder["error"] = str(exc)

    scan_thread = Thread(target=worker, daemon=True)
    scan_thread.start()

    scanned_count = 0
    while scan_thread.is_alive() or not event_queue.empty():
        try:
            event = event_queue.get(timeout=0.2)
        except Empty:
            continue
        scanned_count += 1
        event["type"] = "progress"
        event["scanned"] = scanned_count
        event["total_ports"] = total_ports
        yield event

    scan_thread.join()
    with SCAN_CANCEL_LOCK:
        SCAN_CANCEL_EVENTS.pop(job_key, None)

    if stop_event.is_set():
        yield {"type": "stopped", "message": "Scan stopped by user. No scan history was saved."}
        return

    if result_holder["error"]:
        yield {"type": "error", "message": result_holder["error"]}
        return

    scan_result = result_holder["scan_result"]
    if scan_result is None:
        yield {"type": "error", "message": "Scan did not return a result."}
        return

    open_port_details = scan_result.open_port_details
    cve_findings = enrich_services_with_cves(open_port_details)
    yield {"type": "phase", "message": "Generating user-friendly vulnerability summaries..."}
    add_friendly_summaries(cve_findings)
    scan_id = save_scan(user_id, target, start_port, end_port, scan_result, open_port_details, cve_findings)
    email_notice = "Report email was not sent."
    scan = get_scan_for_user(user_id, scan_id)
    user = get_user_by_id(user_id)
    if scan is not None and user is not None:
        risk_score = calculate_risk_score(scan)
        try:
            report_path = ReportGenerator(BASE_DIR / "reports").generate_pdf_report(scan, risk_score)
            if send_scan_completed_email(user, scan, risk_score, report_path):
                email_notice = "PDF report was emailed to your registered email."
        except Exception as exc:
            email_notice = f"Scan saved, but report email could not be sent: {exc}"

    yield {
        "type": "complete",
        "scan_id": scan_id,
        "redirect_url": url_for("scan_result_page", scan_id=scan_id),
        "target": target,
        "resolved_host": resolved_host,
        "total_ports_scanned": scan_result.total_ports_scanned,
        "total_open_ports": scan_result.total_open_ports,
        "duration_seconds": round(scan_result.duration, 2),
        "open_ports": scan_result.open_ports,
        "open_port_details": open_port_details,
        "cve_findings": cve_findings,
        "message": f"Scan completed and saved to your history. {email_notice}",
    }


def parse_scan_form(form_data: dict):
    target = form_data["target"]
    if not target:
        raise ValueError("Target host is required.")

    try:
        start_port = int(form_data.get("start_port", 1))
        end_port = int(form_data.get("end_port", 65535))
        threads = int(form_data.get("threads", FULL_SCAN_THREADS))
        timeout = float(form_data.get("timeout", FULL_SCAN_TIMEOUT))
    except ValueError as exc:
        raise ValueError("Ports, threads, and timeout must use valid numeric values.") from exc

    resolved_host = InputValidator.validate_host(target)
    start_port, end_port = InputValidator.validate_port_range(start_port, end_port)
    return target, resolved_host, start_port, end_port, threads, timeout


def save_scan(
    user_id: int,
    target: str,
    start_port: int,
    end_port: int,
    scan_result,
    open_port_details: list[dict] | None = None,
    cve_findings: list[dict] | None = None,
) -> int:
    open_port_details = open_port_details if open_port_details is not None else scan_result.open_port_details
    cve_findings = cve_findings if cve_findings is not None else []
    cursor = get_db().execute(
        """
        INSERT INTO scans (
            user_id,
            target,
            start_port,
            end_port,
            total_ports_scanned,
            total_open_ports,
            duration_seconds,
            open_ports_json,
            services_json,
            cve_findings_json,
            created_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            user_id,
            target,
            start_port,
            end_port,
            scan_result.total_ports_scanned,
            scan_result.total_open_ports,
            scan_result.duration,
            json.dumps(scan_result.open_ports),
            json.dumps(open_port_details),
            json.dumps(cve_findings),
            datetime.utcnow().isoformat(),
        ),
    )
    get_db().commit()
    return cursor.lastrowid


def get_user_scans(user_id: int):
    rows = get_db().execute(
        """
        SELECT *
        FROM scans
        WHERE user_id = ?
        ORDER BY created_at DESC
        """,
        (user_id,),
    ).fetchall()
    return [scan_row_to_dict(row) for row in rows]


def get_scan_for_user(user_id: int, scan_id: int):
    row = get_db().execute(
        """
        SELECT *
        FROM scans
        WHERE id = ? AND user_id = ?
        """,
        (scan_id, user_id),
    ).fetchone()
    if row is None:
        return None
    return scan_row_to_dict(row)


def calculate_risk_score(scan: dict) -> int:
    open_ports = int(scan["total_open_ports"])
    cve_findings = scan.get("cve_findings", [])
    if open_ports == 0:
        score = 1
    elif open_ports <= 2:
        score = 4
    elif open_ports <= 5:
        score = 7
    else:
        score = 9

    exposed_high_risk_ports = {
        int(item.get("port", 0))
        for item in scan.get("open_port_details", [])
        if int(item.get("port", 0) or 0) in {21, 22, 23, 80, 445, 3389}
    }
    if exposed_high_risk_ports:
        score = max(score, 7)

    max_cvss = max((float(item.get("score") or 0.0) for item in cve_findings), default=0.0)
    if max_cvss >= 9:
        score = max(score, 10)
    elif max_cvss >= 7:
        score = max(score, 8)
    elif max_cvss >= 4:
        score = max(score, 6)
    elif cve_findings:
        score = max(score, 5)

    return min(score, 10)


def cve_risk_label(scan: dict) -> str:
    findings = scan.get("cve_findings", [])
    if not findings:
        return "No CVEs"
    max_score = max((float(item.get("score") or 0.0) for item in findings), default=0.0)
    if max_score >= 9:
        return "Critical CVE"
    if max_score >= 7:
        return "High CVE"
    if max_score >= 4:
        return "Medium CVE"
    return "Low CVE"


def scan_row_to_dict(row) -> dict:
    scan = dict(
        row,
        open_ports=json.loads(row["open_ports_json"]),
        open_port_details=json.loads(row["services_json"]),
        cve_findings=json.loads(row["cve_findings_json"] or "[]"),
    )
    scan["risk_score"] = calculate_risk_score(scan)
    scan["cve_risk_label"] = cve_risk_label(scan)
    return scan


def get_recent_scans(limit: int = 5):
    rows = get_db().execute(
        """
        SELECT scans.*, users.full_name
        FROM scans
        JOIN users ON users.id = scans.user_id
        ORDER BY scans.created_at DESC
        LIMIT ?
        """,
        (limit,),
    ).fetchall()
    return [scan_row_to_dict(row) for row in rows]


def get_all_users_with_scan_counts():
    return get_db().execute(
        """
        SELECT users.*, COUNT(scans.id) AS scan_count
        FROM users
        LEFT JOIN scans ON scans.user_id = users.id
        GROUP BY users.id
        ORDER BY users.created_at DESC
        """
    ).fetchall()


def get_security_incidents(limit: int = 100):
    return get_db().execute(
        """
        SELECT *
        FROM security_incidents
        ORDER BY created_at DESC
        LIMIT ?
        """,
        (limit,),
    ).fetchall()


def get_dashboard_counts() -> dict:
    db = get_db()
    total_users = db.execute("SELECT COUNT(*) FROM users WHERE role = 'user'").fetchone()[0]
    pending_users = db.execute(
        "SELECT COUNT(*) FROM users WHERE role = 'user' AND status = 'pending_verification'"
    ).fetchone()[0]
    blocked_users = db.execute(
        "SELECT COUNT(*) FROM users WHERE role = 'user' AND status = 'blocked'"
    ).fetchone()[0]
    total_scans = db.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
    open_ports = db.execute("SELECT COALESCE(SUM(total_open_ports), 0) FROM scans").fetchone()[0]
    security_incidents = db.execute("SELECT COUNT(*) FROM security_incidents").fetchone()[0]
    return {
        "total_users": total_users,
        "pending_users": pending_users,
        "blocked_users": blocked_users,
        "total_scans": total_scans,
        "open_ports": open_ports,
        "security_incidents": security_incidents,
    }


app = create_app()
