import re
import tempfile
import unittest
import io
from pathlib import Path
from unittest.mock import patch

from app import app
from database.db_setup import connect_db, init_db
from PIL import Image


class PortalAppTests(unittest.TestCase):
    def setUp(self):
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.database_path = str(Path(self.temporary_directory.name) / "portal-test.db")
        init_db(self.database_path)
        app.config.update(
            TESTING=True,
            DATABASE=self.database_path,
            PROFILE_PHOTO_DIR=str(Path(self.temporary_directory.name) / "profile-photos"),
            SECRET_KEY="test-only-session-secret",
            WTF_CSRF_ENABLED=True,
        )
        self.client = app.test_client()

    def tearDown(self):
        self.temporary_directory.cleanup()

    def csrf_token(self, path):
        response = self.client.get(path)
        match = re.search(
            r'name="csrf_token" value="([^"]+)"',
            response.get_data(as_text=True),
        )
        self.assertIsNotNone(match)
        return match.group(1)

    def sign_in_student(self):
        token = self.csrf_token("/portal/login")
        return self.client.post(
            "/portal/login",
            data={"csrf_token": token, "username": "student.demo", "password": "CampusDemo!26"},
        )

    def test_public_pages_and_password_help_render(self):
        for path in (
            "/",
            "/about",
            "/academics",
            "/admissions",
            "/campus-life",
            "/contact",
            "/portal/login",
            "/portal/forgot-password",
            "/admin/login",
        ):
            with self.subTest(path=path):
                self.assertEqual(self.client.get(path).status_code, 200)

    def test_student_data_is_private_and_student_id_login_works(self):
        db = connect_db(self.database_path)
        other_student = db.execute(
            "SELECT id FROM students WHERE username = ?", ("student.sample02",)
        ).fetchone()["id"]
        db.execute(
            "INSERT INTO results (student_id, semester, subject, subject_code, internal_marks, "
            "external_marks, total_marks, grade, status) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (other_student, 1, "Private Sample Course", "DEMO-OTHER", 10, 10, 20, "F", "Fail"),
        )
        db.commit()
        db.close()

        token = self.csrf_token("/portal/login")
        response = self.client.post(
            "/portal/login",
            data={"csrf_token": token, "username": "DEMO-2026-001", "password": "CampusDemo!26"},
        )
        self.assertEqual(response.status_code, 302)
        for path in ("/portal", "/portal/attendance", "/portal/results", "/portal/library"):
            with self.subTest(path=path):
                self.assertEqual(self.client.get(path).status_code, 200)
        results = self.client.get("/portal/results").get_data(as_text=True)
        self.assertNotIn("Private Sample Course", results)
        self.assertEqual(self.client.get("/admin").status_code, 403)

    def test_profile_requires_accepted_photo_and_saves_private_photo(self):
        self.assertEqual(self.sign_in_student().status_code, 302)
        profile_html = self.client.get("/portal/profile").get_data(as_text=True)
        token = re.search(r'name="csrf_token" value="([^"]+)"', profile_html).group(1)
        self.assertIn('id="save-profile" type="submit" form="profile-form" disabled', profile_html)
        profile_data = {
            "csrf_token": token,
            "name": "Aarav Rao Updated",
            "student_id": "DEMO-2026-001",
            "department": "Computer Science & Engineering",
            "year_of_study": "3",
            "semester": "5",
            "email": "aarav.demo@example.invalid",
            "phone": "+1 555 010 1234",
            "profile_photo_token": "",
            "remove_existing_photo": "0",
        }
        rejected = self.client.post("/portal/profile", data=profile_data)
        self.assertEqual(rejected.status_code, 302)
        db = connect_db(self.database_path)
        self.assertEqual(
            db.execute("SELECT name FROM students WHERE id=1").fetchone()["name"], "Aarav Rao"
        )
        db.close()

        image_buffer = io.BytesIO()
        Image.new("RGB", (500, 500), (220, 210, 200)).save(image_buffer, format="PNG")
        image_buffer.seek(0)
        with patch("security.profile_photo.detect_faces", return_value=[(120, 100, 180, 180)]):
            upload = self.client.post(
                "/portal/profile/photo",
                data={
                    "csrf_token": token,
                    "photo": (image_buffer, "portrait.png", "image/png"),
                },
                content_type="multipart/form-data",
            )
        self.assertEqual(upload.status_code, 200, upload.get_data(as_text=True))
        uploaded = upload.get_json()
        self.assertTrue(uploaded["success"])
        profile_data["profile_photo_token"] = uploaded["photo_token"]
        saved = self.client.post("/portal/profile", data=profile_data)
        self.assertEqual(saved.status_code, 302)

        image_response = self.client.get(uploaded["preview_url"])
        self.assertEqual(image_response.status_code, 200)
        self.assertEqual(image_response.mimetype, "image/jpeg")
        self.assertEqual(image_response.headers["Cache-Control"], "private, no-store")
        image_response.close()
        db = connect_db(self.database_path)
        row = db.execute(
            "SELECT name, phone, year_of_study, profile_photo FROM students WHERE id=1"
        ).fetchone()
        db.close()
        self.assertEqual(row["name"], "Aarav Rao Updated")
        self.assertEqual(row["phone"], "+1 555 010 1234")
        self.assertEqual(row["year_of_study"], 3)
        self.assertEqual(row["profile_photo"], uploaded["photo_token"])
        self.client.post("/portal/logout", data={"csrf_token": token})
        self.assertEqual(self.client.get(uploaded["preview_url"]).status_code, 302)

    def test_profile_photo_endpoint_rejects_non_face_images(self):
        self.assertEqual(self.sign_in_student().status_code, 302)
        profile_html = self.client.get("/portal/profile").get_data(as_text=True)
        token = re.search(r'name="csrf_token" value="([^"]+)"', profile_html).group(1)
        image_buffer = io.BytesIO()
        Image.new("RGB", (500, 500), (230, 225, 215)).save(image_buffer, format="PNG")
        image_buffer.seek(0)
        response = self.client.post(
            "/portal/profile/photo",
            data={
                "csrf_token": token,
                "photo": (image_buffer, "not-a-face.png", "image/png"),
            },
            content_type="multipart/form-data",
        )
        self.assertEqual(response.status_code, 400)
        self.assertEqual(
            response.get_json()["message"],
            "Please upload a photograph containing your face.",
        )
        self.assertFalse(Path(app.config["PROFILE_PHOTO_DIR"]).exists())

    def test_unauthenticated_record_access_is_logged_and_csrf_is_required(self):
        self.assertEqual(self.client.get("/portal/attendance").status_code, 302)
        self.assertEqual(self.client.post("/contact", data={}).status_code, 400)
        db = connect_db(self.database_path)
        event = db.execute(
            "SELECT event_type, status FROM security_events WHERE event_type = ?",
            ("unauthorized_access",),
        ).fetchone()
        db.close()
        self.assertIsNotNone(event)
        self.assertEqual(event["status"], "blocked")

    def test_admin_can_generate_safe_lab_events_and_alerts(self):
        token = self.csrf_token("/admin/login")
        response = self.client.post(
            "/admin/login",
            data={"csrf_token": token, "username": "admin.demo", "password": "AdminDemo!26"},
        )
        self.assertEqual(response.status_code, 302)
        lab_token = self.csrf_token("/admin/security-lab")
        for scenario in ("repeated-failures", "suspicious-input", "record-access"):
            with self.subTest(scenario=scenario):
                self.assertEqual(
                    self.client.post(
                        "/admin/security-lab",
                        data={"csrf_token": lab_token, "scenario": scenario},
                    ).status_code,
                    302,
                )
        self.assertEqual(self.client.get("/admin/security").status_code, 200)
        db = connect_db(self.database_path)
        event_count = db.execute(
            "SELECT COUNT(*) FROM security_events WHERE status = 'simulated_blocked'"
        ).fetchone()[0]
        alert_count = db.execute("SELECT COUNT(*) FROM security_alerts").fetchone()[0]
        db.close()
        self.assertEqual(event_count, 5)
        self.assertEqual(alert_count, 5)

    def test_suspicious_contact_input_is_logged_without_raw_text(self):
        token = self.csrf_token("/contact")
        self.client.post(
            "/contact",
            data={
                "csrf_token": token,
                "name": "Demo User",
                "email": "demo@example.invalid",
                "subject": "Question",
                "message": "union select demo from sample",
            },
        )
        db = connect_db(self.database_path)
        event = db.execute(
            "SELECT request_details, risk_level FROM security_events "
            "WHERE event_type = 'form_submission'"
        ).fetchone()
        db.close()
        self.assertEqual(event["risk_level"], "medium")
        self.assertNotIn("union select", event["request_details"].lower())


if __name__ == "__main__":
    unittest.main()
