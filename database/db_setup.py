import os
import secrets
import sqlite3

from werkzeug.security import generate_password_hash


def connect_db(path):
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    db = sqlite3.connect(path)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys = ON")
    return db


SCHEMA = """
CREATE TABLE IF NOT EXISTS students (
    id INTEGER PRIMARY KEY,
    student_id TEXT NOT NULL UNIQUE,
    username TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    department TEXT NOT NULL,
    academic_year TEXT NOT NULL,
    year_of_study INTEGER NOT NULL DEFAULT 1,
    semester INTEGER NOT NULL,
    email TEXT NOT NULL,
    phone TEXT NOT NULL DEFAULT '',
    profile_photo TEXT,
    password_hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS administrators (
    id INTEGER PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    password_hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS security_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    user_id TEXT,
    event_type TEXT NOT NULL,
    request_details TEXT NOT NULL,
    status TEXT NOT NULL,
    risk_level TEXT
);
CREATE TABLE IF NOT EXISTS security_alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id INTEGER NOT NULL REFERENCES security_events(id) ON DELETE CASCADE,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    acknowledged INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS agent_decisions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id INTEGER NOT NULL REFERENCES security_events(id) ON DELETE CASCADE,
    decision TEXT NOT NULL,
    rationale TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS attendance (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    student_id INTEGER NOT NULL REFERENCES students(id) ON DELETE CASCADE,
    subject TEXT NOT NULL,
    total_classes INTEGER NOT NULL,
    attended INTEGER NOT NULL,
    UNIQUE(student_id, subject)
);
CREATE TABLE IF NOT EXISTS results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    student_id INTEGER NOT NULL REFERENCES students(id) ON DELETE CASCADE,
    semester INTEGER NOT NULL,
    subject TEXT NOT NULL,
    subject_code TEXT NOT NULL,
    internal_marks INTEGER NOT NULL,
    external_marks INTEGER NOT NULL,
    total_marks INTEGER NOT NULL,
    grade TEXT NOT NULL,
    status TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS library_records (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    student_id INTEGER NOT NULL REFERENCES students(id) ON DELETE CASCADE,
    title TEXT NOT NULL,
    author TEXT NOT NULL,
    issue_date TEXT NOT NULL,
    due_date TEXT,
    returned_date TEXT,
    status TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS announcements (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    published_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_created ON security_events(timestamp);
CREATE INDEX IF NOT EXISTS idx_events_type ON security_events(event_type);
"""


def init_db(path):
    db = connect_db(path)
    try:
        db.executescript(SCHEMA)
        student_columns = {
            row["name"] for row in db.execute("PRAGMA table_info(students)").fetchall()
        }
        migrations = (
            ("year_of_study", "INTEGER NOT NULL DEFAULT 1"),
            ("phone", "TEXT NOT NULL DEFAULT ''"),
            ("profile_photo", "TEXT"),
        )
        for column, definition in migrations:
            if column not in student_columns:
                db.execute(f"ALTER TABLE students ADD COLUMN {column} {definition}")
        db.execute(
            "UPDATE students SET year_of_study = MIN(4, CAST((semester + 1) / 2 AS INTEGER)) "
            "WHERE year_of_study = 1 AND semester > 2"
        )
        if db.execute("SELECT COUNT(*) FROM students").fetchone()[0] == 0:
            db.execute(
                "INSERT INTO students (student_id, username, name, department, academic_year, year_of_study, "
                "semester, email, password_hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                ("DEMO-2026-001", "student.demo", "Aarav Rao", "Computer Science & Engineering",
                 "2025–26", 3, 5, "aarav.demo@example.invalid", generate_password_hash("CampusDemo!26")),
            )
            student_id = db.execute("SELECT id FROM students WHERE username = ?", ("student.demo",)).fetchone()[0]
            db.executemany(
                "INSERT INTO attendance (student_id, subject, total_classes, attended) VALUES (?, ?, ?, ?)",
                [(student_id, "Data Structures", 42, 38), (student_id, "Database Systems", 40, 35),
                 (student_id, "Computer Networks", 38, 34), (student_id, "Engineering Mathematics", 44, 37)],
            )
            db.executemany(
                "INSERT INTO results (student_id, semester, subject, subject_code, internal_marks, external_marks, total_marks, grade, status) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                [(student_id, 4, "Operating Systems", "DEMO-CS401", 26, 61, 87, "A", "Pass"),
                 (student_id, 4, "Software Engineering", "DEMO-CS402", 24, 58, 82, "A", "Pass"),
                 (student_id, 4, "Computer Organisation", "DEMO-CS403", 25, 55, 80, "A", "Pass")],
            )
            db.executemany(
                "INSERT INTO library_records (student_id, title, author, issue_date, due_date, returned_date, status) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                [(student_id, "Designing Data-Intensive Applications", "Martin Kleppmann", "2026-11-18", "2026-12-02", None, "Issued"),
                 (student_id, "Clean Code", "Robert C. Martin", "2026-10-04", "2026-10-18", "2026-10-16", "Returned")],
            )
            sample_students = [
                ("DEMO-2026-002", "student.sample02", "Nisha Kumar", "Information Science & Engineering", "2025–26", 5, "nisha.sample@example.invalid"),
                ("DEMO-2026-003", "student.sample03", "Kabir Shah", "Electronics & Communication Engineering", "2025–26", 3, "kabir.sample@example.invalid"),
            ]
            for record in sample_students:
                db.execute(
                    "INSERT INTO students (student_id, username, name, department, academic_year, semester, email, "
                    "year_of_study, password_hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (*record, min(4, (record[5] + 1) // 2), generate_password_hash(secrets.token_urlsafe(24))),
                )
        if db.execute("SELECT COUNT(*) FROM administrators").fetchone()[0] == 0:
            db.execute("INSERT INTO administrators (username, name, password_hash) VALUES (?, ?, ?)",
                       ("admin.demo", "Portal Administrator", generate_password_hash("AdminDemo!26")))
        if db.execute("SELECT COUNT(*) FROM announcements").fetchone()[0] == 0:
            db.executemany(
                "INSERT INTO announcements (title, body, published_at) VALUES (?, ?, ?)",
                [("Student project showcase", "A sample campus event announcement for this demonstration portal.", "2026-11-20"),
                 ("Library study hours", "Please check campus notice boards for verified operational hours.", "2026-11-18"),
                 ("Admissions enquiry window", "Demonstration admissions information only; confirm actual dates with the institution.", "2026-11-15")],
            )
        db.commit()
    finally:
        db.close()
