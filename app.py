import os
import re
from datetime import datetime
from functools import wraps

from flask import Flask, abort, flash, g, jsonify, redirect, render_template, request, send_from_directory, session, url_for
from flask_login import LoginManager, UserMixin, current_user, login_user, logout_user
from flask_wtf.csrf import CSRFProtect
from werkzeug.security import check_password_hash

from config import Config
from database.db_setup import connect_db, init_db
from security.event_logger import log_event
from security.monitor import event_counts, recent_events, security_alerts
from security.profile_photo import (
    PhotoValidationError,
    delete_profile_photo,
    is_safe_photo_filename,
    validate_and_store,
)
from security.threat_detector import assess_text

app = Flask(__name__)
app.config.from_object(Config)
csrf = CSRFProtect(app)
login_manager = LoginManager()
login_manager.login_view = "student_login"
login_manager.login_message = "Please sign in to access the student portal."
login_manager.session_protection = "strong"
initialized_database_paths = set()


class PortalUser(UserMixin):
    def __init__(self, row, role):
        self.id = str(row["id"])
        self.name = row["name"]
        self.username = row["username"]
        self.role = role
        self.department = row["department"] if role == "student" else "Administration"
        self.student_id = row["student_id"] if role == "student" else None
        self.academic_year = row["academic_year"] if role == "student" else None
        self.semester = row["semester"] if role == "student" else None
        self.year_of_study = row["year_of_study"] if role == "student" else None
        self.profile_photo = row["profile_photo"] if role == "student" else None

    def get_id(self):
        return f"{self.role}:{self.id}"


@app.before_request
def attach_database():
    database_path = os.path.abspath(app.config["DATABASE"])
    if database_path not in initialized_database_paths:
        init_db(database_path)
        initialized_database_paths.add(database_path)
    g.db = connect_db(database_path)

login_manager.init_app(app)

@app.teardown_appcontext
def close_database(_error=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


@app.after_request
def security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self' https://cdn.jsdelivr.net https://cdnjs.cloudflare.com https://images.unsplash.com; "
        "img-src 'self' data: https://images.unsplash.com; style-src 'self' 'unsafe-inline' "
        "https://cdn.jsdelivr.net https://cdnjs.cloudflare.com https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com https://cdnjs.cloudflare.com; "
        "script-src 'self' https://cdn.jsdelivr.net https://cdnjs.cloudflare.com; "
        "connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"
    )
    return response


@login_manager.user_loader
def load_user(user_id):
    try:
        role, record_id = user_id.split(":", 1)
    except (AttributeError, ValueError):
        return None
    if role not in ("student", "admin") or not record_id.isdigit():
        return None
    table = "students" if role == "student" else "administrators"
    row = g.db.execute(f"SELECT * FROM {table} WHERE id = ?", (record_id,)).fetchone()
    session["role"] = role
    return PortalUser(row, role) if row else None


def role_required(role):
    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if not current_user.is_authenticated:
                log_event("unauthorized_access", status="blocked", risk="high",
                          details=f"Unauthenticated request to {role}-restricted page")
                endpoint = "admin_login" if role == "admin" else "student_login"
                return redirect(url_for(endpoint))
            if getattr(current_user, "role", None) != role:
                abort(403)
            return view(*args, **kwargs)
        return wrapped
    return decorator


def valid_email(value):
    return bool(re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", value or ""))


def login_with_role(user, role, remember=False):
    if current_user.is_authenticated and current_user.role == "student" and role != "student":
        _discard_pending_profile_photo(current_user.id)
    session.clear()
    session["role"] = role
    login_user(user, remember=remember, fresh=True)


@app.route("/")
def home():
    announcements = g.db.execute(
        "SELECT title, body, published_at FROM announcements ORDER BY published_at DESC LIMIT 3"
    ).fetchall()
    return render_template("index.html", announcements=announcements)


@app.route("/about")
def about():
    return render_template("about.html")


@app.route("/academics")
def academics():
    return render_template("academics.html")


@app.route("/admissions", methods=["GET", "POST"])
def admissions():
    if request.method == "POST":
        name, email = request.form.get("name", "").strip(), request.form.get("email", "").strip()
        details = request.form.get("message", "").strip()
        risk, suspicious = assess_text(name + " " + email + " " + details)
        if suspicious:
            log_event("form_submission", status="flagged", risk=risk,
                      details=f"Admissions enquiry flagged; input length {len(details)}")
        if not name or len(name) > 100 or not valid_email(email) or len(email) > 254 or not details or len(details) > 2000:
            flash("Please check the form fields and try again.", "danger")
        else:
            if not suspicious:
                log_event("form_submission", status="received", risk="low",
                          details=f"Admissions enquiry received; input length {len(details)}")
            flash("Your enquiry was received by this local demo. Its content was not retained or sent externally.", "success")
            return redirect(url_for("admissions"))
    return render_template("admissions.html")


@app.route("/campus-life")
def campus_life():
    return render_template("campus_life.html")


@app.route("/contact", methods=["GET", "POST"])
def contact():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip()
        subject = request.form.get("subject", "").strip()
        message = request.form.get("message", "").strip()
        risk, suspicious = assess_text(" ".join((name, email, subject, message)))
        if suspicious:
            log_event("form_submission", status="flagged", risk=risk,
                      details=f"Contact message flagged; input length {len(message)}")
        if not name or len(name) > 100 or not valid_email(email) or len(email) > 254 or not subject or len(subject) > 150 or not message or len(message) > 3000:
            flash("Please provide valid details in all fields.", "danger")
        else:
            if not suspicious:
                log_event("form_submission", status="received", risk="low",
                          details=f"Contact message received; subject length {len(subject)}")
            flash("Your message was received by this local demo. It was not retained or sent externally.", "success")
            return redirect(url_for("contact"))
    return render_template("contact.html")


def authenticate(table, username, password):
    if not username or len(username) > 100 or not password or len(password) > 256:
        return None
    if table == "students":
        row = g.db.execute(
            "SELECT * FROM students WHERE username = ? OR student_id = ?", (username, username)
        ).fetchone()
    else:
        row = g.db.execute("SELECT * FROM administrators WHERE username = ?", (username,)).fetchone()
    if row and check_password_hash(row["password_hash"], password):
        return PortalUser(row, "student" if table == "students" else "admin")
    return None


@app.route("/portal/login", methods=["GET", "POST"])
def student_login():
    if current_user.is_authenticated and current_user.role == "student":
        return redirect(url_for("student_dashboard"))
    if request.method == "POST":
        username = request.form.get("username", "").strip()[:100]
        password = request.form.get("password", "")
        user = authenticate("students", username, password)
        log_event("login_success" if user else "login_failure",
                  user_id=user.id if user else None,
                  status="success" if user else "failed",
                  risk="low" if user else "medium",
                  details="Student portal authentication")
        if user:
            login_with_role(user, "student", request.form.get("remember") == "on")
            return redirect(url_for("student_dashboard"))
        flash("The username or password was not recognised.", "danger")
    return render_template("login.html")


@app.route("/portal/logout", methods=["POST"])
@role_required("student")
def student_logout():
    log_event("logout", user_id=current_user.id, status="success", details="Student signed out")
    _discard_pending_profile_photo(current_user.id)
    logout_user()
    session.clear()
    flash("You have been signed out.", "info")
    return redirect(url_for("student_login"))


@app.route("/portal/forgot-password")
def forgot_password():
    return render_template("forgot_password.html")


def _discard_pending_profile_photo(user_id):
    pending = session.get("pending_profile_photo")
    pending_user = session.get("pending_profile_user")
    if pending_user == str(user_id) and is_safe_photo_filename(pending):
        delete_profile_photo(pending, app.config["PROFILE_PHOTO_DIR"])
    session.pop("pending_profile_photo", None)
    session.pop("pending_profile_user", None)


def _valid_phone(value):
    if not re.fullmatch(r"[+0-9() .-]{7,25}", value or ""):
        return False
    digits = re.sub(r"\D", "", value)
    return 7 <= len(digits) <= 15


@app.route("/portal/profile", methods=["GET", "POST"])
@role_required("student")
def student_profile():
    student = g.db.execute("SELECT * FROM students WHERE id = ?", (current_user.id,)).fetchone()
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        student_id = request.form.get("student_id", "").strip()
        department = request.form.get("department", "").strip()
        email = request.form.get("email", "").strip()
        phone = request.form.get("phone", "").strip()
        try:
            year_of_study = int(request.form.get("year_of_study", ""))
            semester = int(request.form.get("semester", ""))
        except ValueError:
            year_of_study, semester = 0, 0

        errors = []
        if not 2 <= len(name) <= 100:
            errors.append("Enter your full name (2–100 characters).")
        if student_id != student["student_id"]:
            errors.append("The student ID must match your signed-in account.")
        if not department or len(department) > 120:
            errors.append("Enter a department (up to 120 characters).")
        if not 1 <= year_of_study <= 4 or semester not in (2 * year_of_study - 1, 2 * year_of_study):
            errors.append("Choose a semester that matches your year of study.")
        if not valid_email(email) or len(email) > 254:
            errors.append("Enter a valid email address.")
        if not _valid_phone(phone):
            errors.append("Enter a valid phone number with 7–15 digits.")

        posted_photo = request.form.get("profile_photo_token", "")
        pending_photo = session.get("pending_profile_photo")
        pending_owner = session.get("pending_profile_user")
        use_pending = (
            is_safe_photo_filename(posted_photo)
            and posted_photo == pending_photo
            and pending_owner == current_user.id
            and os.path.isfile(os.path.join(app.config["PROFILE_PHOTO_DIR"], posted_photo))
        )
        remove_existing = request.form.get("remove_existing_photo") == "1"
        if posted_photo and not use_pending:
            errors.append("Please upload and validate your profile photograph again.")
        if use_pending:
            photo_filename = posted_photo
        elif not remove_existing and is_safe_photo_filename(student["profile_photo"]):
            existing_path = os.path.join(app.config["PROFILE_PHOTO_DIR"], student["profile_photo"])
            photo_filename = student["profile_photo"] if os.path.isfile(existing_path) else None
        else:
            photo_filename = None
        if not photo_filename:
            errors.append("Upload a valid photograph with exactly one detectable face before saving.")

        if errors:
            log_event("profile_update", user_id=current_user.id, status="rejected", risk="low",
                      details="Profile validation failed")
            for error in errors:
                flash(error, "danger")
            return redirect(url_for("student_profile"))

        old_photo = student["profile_photo"]
        g.db.execute(
            "UPDATE students SET name = ?, department = ?, year_of_study = ?, semester = ?, "
            "email = ?, phone = ?, profile_photo = ? WHERE id = ?",
            (name, department, year_of_study, semester, email, phone, photo_filename, current_user.id),
        )
        g.db.commit()
        if old_photo and old_photo != photo_filename:
            delete_profile_photo(old_photo, app.config["PROFILE_PHOTO_DIR"])
        session.pop("pending_profile_photo", None)
        session.pop("pending_profile_user", None)
        log_event("profile_update", user_id=current_user.id, status="success", risk="low",
                  details="Student profile updated with validated single-face photo")
        flash("Your profile was saved.", "success")
        return redirect(url_for("student_profile"))

    pending_photo = session.get("pending_profile_photo")
    if session.get("pending_profile_user") != current_user.id:
        pending_photo = None
    preview_photo = pending_photo or student["profile_photo"]
    if not is_safe_photo_filename(preview_photo):
        preview_photo = None
    if preview_photo and not os.path.isfile(os.path.join(app.config["PROFILE_PHOTO_DIR"], preview_photo)):
        preview_photo = None
    return render_template(
        "student_profile.html",
        student=student,
        preview_url=url_for("profile_photo_image", filename=preview_photo) if preview_photo else "",
        pending_photo=pending_photo or "",
    )


@app.route("/portal/profile/photo", methods=["POST"])
@role_required("student")
def upload_profile_photo():
    photo = request.files.get("photo")
    if photo is None or not photo.filename:
        log_event("profile_photo_rejected", user_id=current_user.id, status="rejected", risk="medium",
                  details="Profile-photo upload did not include a file")
        return jsonify(success=False, message="Choose a JPG or PNG photograph to upload."), 400
    try:
        filename = validate_and_store(photo, app.config["PROFILE_PHOTO_DIR"])
    except PhotoValidationError as error:
        log_event("profile_photo_rejected", user_id=current_user.id, status="rejected", risk="medium",
                  details=f"Profile-photo validation rejected an upload: {error}")
        return jsonify(success=False, message=str(error)), 400

    _discard_pending_profile_photo(current_user.id)
    session["pending_profile_photo"] = filename
    session["pending_profile_user"] = current_user.id
    log_event("profile_photo_validated", user_id=current_user.id, status="accepted", risk="low",
              details="Image security checks passed; exactly one face detected")
    return jsonify(
        success=True,
        message="Photograph accepted. Exactly one face was detected.",
        photo_token=filename,
        preview_url=url_for("profile_photo_image", filename=filename),
    )


@app.route("/portal/profile/photo/cancel", methods=["POST"])
@role_required("student")
def cancel_profile_photo_upload():
    token = request.form.get("profile_photo_token", "")
    if token == session.get("pending_profile_photo"):
        _discard_pending_profile_photo(current_user.id)
    return jsonify(success=True)


@app.route("/portal/profile/photo/<filename>")
@role_required("student")
def profile_photo_image(filename):
    if not is_safe_photo_filename(filename):
        abort(404)
    student = g.db.execute(
        "SELECT profile_photo FROM students WHERE id = ?", (current_user.id,)
    ).fetchone()
    pending_allowed = (
        session.get("pending_profile_photo") == filename
        and session.get("pending_profile_user") == current_user.id
    )
    if not pending_allowed and (not student or student["profile_photo"] != filename):
        abort(404)
    response = send_from_directory(
        app.config["PROFILE_PHOTO_DIR"], filename, mimetype="image/jpeg", conditional=False
    )
    response.headers["Cache-Control"] = "private, no-store"
    return response


@app.route("/portal")
@role_required("student")
def student_dashboard():
    attendance = g.db.execute(
        "SELECT COALESCE(SUM(attended), 0) attended, COALESCE(SUM(total_classes), 0) total "
        "FROM attendance WHERE student_id = ?", (current_user.id,)
    ).fetchone()
    results = g.db.execute(
        "SELECT AVG(total_marks) average FROM results WHERE student_id = ?", (current_user.id,)
    ).fetchone()
    announcements = g.db.execute("SELECT title, body, published_at FROM announcements ORDER BY published_at DESC LIMIT 3").fetchall()
    return render_template("student_dashboard.html", attendance=attendance, results=results, announcements=announcements)


@app.route("/portal/attendance")
@role_required("student")
def attendance_page():
    rows = g.db.execute("SELECT * FROM attendance WHERE student_id = ? ORDER BY subject", (current_user.id,)).fetchall()
    log_event("attendance_access", user_id=current_user.id, status="success", details="Viewed own attendance records")
    return render_template("attendance.html", rows=rows)


@app.route("/portal/results")
@role_required("student")
def results_page():
    semester = request.args.get("semester", "all")
    if semester != "all" and not semester.isdigit():
        abort(400)
    if semester == "all":
        rows = g.db.execute("SELECT * FROM results WHERE student_id = ? ORDER BY semester, subject", (current_user.id,)).fetchall()
    else:
        rows = g.db.execute("SELECT * FROM results WHERE student_id = ? AND semester = ? ORDER BY subject",
                            (current_user.id, int(semester))).fetchall()
    log_event("results_access", user_id=current_user.id, status="success", details="Viewed own examination results")
    semesters = g.db.execute("SELECT DISTINCT semester FROM results WHERE student_id = ? ORDER BY semester",
                             (current_user.id,)).fetchall()
    return render_template("results.html", rows=rows, semesters=semesters, selected_semester=semester)


@app.route("/portal/library")
@role_required("student")
def library_page():
    rows = g.db.execute("SELECT * FROM library_records WHERE student_id = ? ORDER BY issue_date DESC", (current_user.id,)).fetchall()
    return render_template("library.html", rows=rows)


@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    if current_user.is_authenticated and current_user.role == "admin":
        return redirect(url_for("admin_dashboard"))
    if request.method == "POST":
        username = request.form.get("username", "").strip()[:100]
        user = authenticate("administrators", username, request.form.get("password", ""))
        log_event("login_success" if user else "login_failure",
                  user_id=user.id if user else None, status="success" if user else "failed",
                  risk="low" if user else "high", details="Administrator authentication")
        if user:
            login_with_role(user, "admin")
            return redirect(url_for("admin_dashboard"))
        flash("Administrator credentials were not recognised.", "danger")
    return render_template("admin_login.html")


@app.route("/admin/logout", methods=["POST"])
@role_required("admin")
def admin_logout():
    log_event("logout", user_id=current_user.id, status="success", details="Administrator signed out")
    logout_user()
    session.clear()
    return redirect(url_for("admin_login"))


@app.route("/admin")
@role_required("admin")
def admin_dashboard():
    counts = event_counts()
    students = g.db.execute("SELECT COUNT(*) FROM students").fetchone()[0]
    return render_template("admin_dashboard.html", counts=counts, students=students, events=recent_events(8))


@app.route("/admin/security")
@role_required("admin")
def security_monitoring():
    return render_template("security_monitoring.html", events=recent_events(100), counts=event_counts())


@app.route("/admin/students")
@role_required("admin")
def admin_students():
    rows = g.db.execute("SELECT student_id, name, department, academic_year, semester FROM students ORDER BY name").fetchall()
    return render_template("admin_students.html", students=rows)


@app.route("/admin/alerts")
@role_required("admin")
def admin_alerts():
    rows = security_alerts()
    return render_template("admin_alerts.html", alerts=rows)


@app.route("/admin/events")
@role_required("admin")
def admin_events():
    return render_template("admin_events.html", events=recent_events(200))


@app.route("/admin/agent")
@role_required("admin")
def admin_agent():
    return render_template("admin_agent.html", timestamp=datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC"))


@app.route("/admin/settings", methods=["GET", "POST"])
@role_required("admin")
def admin_settings():
    if request.method == "POST":
        flash("Demo settings are read-only; no system configuration was changed.", "info")
        return redirect(url_for("admin_settings"))
    return render_template("admin_settings.html")


@app.route("/admin/security-lab", methods=["GET", "POST"])
@role_required("admin")
def security_lab():
    if request.method == "POST":
        scenario = request.form.get("scenario")
        cases = {
            "record-access": ("unauthorized_access", "high", "Simulation: blocked request to another fictional student's record."),
        }
        if scenario == "repeated-failures":
            for attempt in range(1, 4):
                log_event("login_failure", status="simulated_blocked", risk="high",
                          details=f"Simulation: failed sign-in sample {attempt} of 3; no authentication attempt was made.")
            flash("Three fictional failed-sign-in events were generated; no account was accessed.", "success")
            return redirect(url_for("security_lab"))
        if scenario == "suspicious-input":
            risk, suspicious = assess_text("SELECT simulation_marker FROM sample_only")
            if not suspicious:
                raise RuntimeError("The safe SQL-like demonstration marker was not classified")
            log_event("form_submission", status="simulated_blocked", risk=risk,
                      details="Simulation: harmless SQL-like marker classified and treated as inert text.")
            flash("A harmless marker was classified as suspicious text; nothing was executed.", "success")
            return redirect(url_for("security_lab"))
        if scenario not in cases:
            abort(400)
        event_type, risk, details = cases[scenario]
        log_event(event_type, status="simulated_blocked", risk=risk, details=details)
        flash("A safe fictional event was generated. No payload was executed and no account data changed.", "success")
        return redirect(url_for("security_lab"))
    return render_template("security_lab.html", events=recent_events(20))


@app.errorhandler(403)
def forbidden(_error):
    if current_user.is_authenticated:
        log_event("unauthorized_access", user_id=current_user.id, status="blocked", risk="high",
                  details="Role-protected route access denied")
    return render_template("error.html", code=403, title="Access restricted",
                           message="This area is available only to its authorised role."), 403


@app.errorhandler(404)
def not_found(_error):
    return render_template("error.html", code=404, title="Page not found",
                           message="That page could not be found."), 404


@app.errorhandler(413)
def request_too_large(_error):
    if request.endpoint == "upload_profile_photo":
        if current_user.is_authenticated and current_user.role == "student":
            log_event("profile_photo_rejected", user_id=current_user.id, status="rejected", risk="medium",
                      details="Profile-photo upload exceeded the request-size limit")
        return jsonify(success=False, message="Image size exceeds the 5 MB limit."), 413
    return render_template("error.html", code=413, title="Upload too large",
                           message="The submitted request exceeds the permitted size."), 413


@app.cli.command("init-db")
def initialize_database():
    init_db(app.config["DATABASE"])
    print(f"Database initialized at {app.config['DATABASE']}")


if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1")
