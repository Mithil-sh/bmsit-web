import io
import tempfile
import unittest
from unittest.mock import patch

from PIL import Image
from werkzeug.datastructures import FileStorage

from security.profile_photo import PhotoValidationError, validate_and_store


def png_image_bytes(size=(500, 500)):
    image = Image.new("RGB", size, (230, 225, 215))
    data = io.BytesIO()
    image.save(data, format="PNG")
    return data.getvalue()


def uploaded_file(data, filename="portrait.png", mimetype="image/png"):
    return FileStorage(stream=io.BytesIO(data), filename=filename, content_type=mimetype)


class ProfilePhotoValidationTests(unittest.TestCase):
    def test_rejects_an_image_with_no_detectable_face(self):
        with tempfile.TemporaryDirectory() as output:
            with self.assertRaisesRegex(PhotoValidationError, "Please upload a photograph containing your face"):
                validate_and_store(uploaded_file(png_image_bytes()), output)

    def test_rejects_multiple_detected_faces(self):
        with tempfile.TemporaryDirectory() as output:
            with patch("security.profile_photo.detect_faces", return_value=[
                (80, 80, 140, 140), (280, 80, 140, 140)
            ]):
                with self.assertRaisesRegex(PhotoValidationError, "Multiple faces detected"):
                    validate_and_store(uploaded_file(png_image_bytes()), output)

    def test_accepts_one_detected_face_and_reencodes_to_random_jpeg(self):
        with tempfile.TemporaryDirectory() as output:
            with patch("security.profile_photo.detect_faces", return_value=[(120, 100, 180, 180)]):
                filename = validate_and_store(uploaded_file(png_image_bytes()), output)
            self.assertRegex(filename, r"^[a-f0-9]{32}\.jpg$")
            with Image.open(f"{output}\\{filename}") as saved:
                self.assertEqual(saved.format, "JPEG")
                self.assertEqual(saved.size, (500, 500))

    def test_rejects_large_files_before_decoding(self):
        data = b"x" * (5 * 1024 * 1024 + 1)
        with tempfile.TemporaryDirectory() as output:
            with self.assertRaisesRegex(PhotoValidationError, "Image size exceeds the 5 MB limit"):
                validate_and_store(uploaded_file(data), output)

    def test_rejects_unsupported_extensions_and_mismatched_mime(self):
        with tempfile.TemporaryDirectory() as output:
            with self.assertRaisesRegex(PhotoValidationError, "Unsupported file format"):
                validate_and_store(uploaded_file(png_image_bytes(), "portrait.gif", "image/gif"), output)
            with self.assertRaisesRegex(PhotoValidationError, "Unsupported file format"):
                validate_and_store(uploaded_file(png_image_bytes(), "portrait.png", "image/jpeg"), output)
            with self.assertRaisesRegex(PhotoValidationError, "Unsupported file format"):
                validate_and_store(uploaded_file(png_image_bytes(), "..\\portrait.png"), output)

    def test_rejects_content_with_a_mismatched_signature(self):
        with tempfile.TemporaryDirectory() as output:
            with self.assertRaisesRegex(PhotoValidationError, "Unsupported file format"):
                validate_and_store(uploaded_file(b"\xff\xd8\xffnot-a-png"), output)


if __name__ == "__main__":
    unittest.main()
