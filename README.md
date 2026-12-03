# BMS Institute of Technology — Mission Portal Shield

A Flask and SQLite demonstration website with sample public pages, student and administrator portals, and an administrator-only security lab. It is not connected to BMS Institute of Technology systems. All seeded people, records and announcements are fictional; academic categories, eligibility guidance, institutional statements and contact details are illustrative, not official.

## Requirements

- Python 3.10 or later
- Packages in `requirements.txt`: Flask, Flask-Login, Flask-WTF, OpenCV (headless) and Pillow

## Install and run (Windows PowerShell)

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
$env:SECRET_KEY = (& .\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_hex(32))")
.\.venv\Scripts\python.exe -m flask --app app init-db
.\.venv\Scripts\python.exe -m flask --app app run
```

Open `http://127.0.0.1:5000`. Set a persistent, randomly generated `SECRET_KEY` in the environment before deployment. For HTTPS deployments, set `COOKIE_SECURE=1`. The development server is not intended for production.

The database is created as `campus_security.db` in the project directory by `python -m flask --app app init-db`, or automatically on first request. Existing student tables are migrated to add profile fields. Set `DATABASE_PATH` to choose another path. To recreate clean demo data, stop the app, remove only the project database file and run the initialization command again.

Run the focused automated checks with `.\.venv\Scripts\python.exe -m unittest discover -s tests`.

## Demonstration credentials

- Student portal: `student.demo` / `CampusDemo!26`
- Administrator console: `admin.demo` / `AdminDemo!26`

These are public demonstration credentials, not suitable for deployment. Passwords are stored as Werkzeug password hashes. Change or remove the seeded accounts before any shared deployment.

## Features

- Responsive college home page, about, academics, admissions, campus life and contact pages.
- Local admissions/contact forms with server-side validation, CSRF protection and no external submission.
- Student sign-in and own-account dashboard, attendance, results and library records.
- Student profile editing with a 5 MB JPG/PNG upload limit, drag-and-drop, progress and preview. OpenCV validates one detectable face on the server; accepted photos are normalized to random-name JPEGs and kept outside the public static directory.
- Profile photos are served only to the owning authenticated student. Face validation checks presence only: no face templates or identity matching are created.
- Admin sign-in, student directory, overview chart, event monitoring, alerts, event log, agent integration status and settings.
- Security event logger and modular risk classification; failed/successful sign-ins, logout, record access, suspicious forms and denied role access are logged.
- Administrator-only safe testing lab for fictional sign-in, suspicious-input and blocked-record-access events. No attack input is executed.
- SQLite schema includes students, administrators, attendance, results, library records, announcements, security events, security alerts and agent decisions.
- Hashed passwords, role checks, CSRF forms, prepared SQL parameters, protective response headers and `HttpOnly`/`SameSite` session cookies.

## Major modules

- `app.py`: Flask routes, authentication, authorization and response headers.
- `database/db_setup.py`: schema creation and fictional seed records.
- `security/event_logger.py`: event/alert persistence.
- `security/monitor.py`: dashboard event summaries and recent records.
- `security/profile_photo.py`: image signature/content checks, face detection and safe photo re-encoding.
- `security/threat_detector.py`: inert text classification for suspicious-looking input.
- `templates/`: shared layout and public, student and administrator pages.
- `static/css/style.css`, `static/js/script.js`: responsive visual design and small UI behaviours.

## Limitations

This is a hackathon/demo foundation, not a production campus system. OpenCV's frontal-face detector works best with clear, front-facing photos and can miss faces or produce false detections; it does not reliably distinguish every screenshot, illustration or animal from a human portrait. Use human review for consequential decisions. This is not facial recognition or identity verification. Profile images remain in `instance/profile_photos` until replaced; remove that specific directory if demo images should be purged. The app also has no password reset, account provisioning, MFA, rate limiting, email delivery, real institutional data, verified official content or connected AI agent. The built-in SQLite database is intended for local demonstration. Use a production WSGI server, HTTPS, a managed database, secrets management, operational monitoring and independently reviewed identity/security controls before deployment.
