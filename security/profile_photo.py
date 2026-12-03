import io
import os
import re
import uuid
import warnings
from pathlib import Path

import cv2
import numpy as np
from PIL import Image, ImageOps, UnidentifiedImageError


MAX_PHOTO_BYTES = 5 * 1024 * 1024
MAX_IMAGE_PIXELS = 20_000_000
MAX_IMAGE_DIMENSION = 6000
PROFILE_PHOTO_PATTERN = re.compile(r"[a-f0-9]{32}\.jpg\Z")
ALLOWED_FORMATS = {
    ".jpg": ("JPEG", "image/jpeg", b"\xff\xd8\xff"),
    ".jpeg": ("JPEG", "image/jpeg", b"\xff\xd8\xff"),
    ".png": ("PNG", "image/png", b"\x89PNG\r\n\x1a\n"),
}
_FACE_CASCADE = None


class PhotoValidationError(ValueError):
    """A safe, user-presentable rejection reason for a profile photo."""


def detect_faces(image):
    """Return frontal-face boxes only; this does not identify or match a person."""
    global _FACE_CASCADE
    if _FACE_CASCADE is None:
        cascade_path = os.path.join(cv2.data.haarcascades, "haarcascade_frontalface_default.xml")
        _FACE_CASCADE = cv2.CascadeClassifier(cascade_path)
        if _FACE_CASCADE.empty():
            _FACE_CASCADE = None
            raise RuntimeError("OpenCV's frontal-face detection model could not be loaded")

    gray = np.asarray(image.convert("L"))
    gray = cv2.equalizeHist(gray)
    boxes = _FACE_CASCADE.detectMultiScale(
        gray,
        scaleFactor=1.1,
        minNeighbors=6,
        minSize=(80, 80),
    )
    return [tuple(int(value) for value in box) for box in boxes]


def _read_image(file_storage):
    filename = file_storage.filename or ""
    if (
        not filename
        or len(filename) > 255
        or "\x00" in filename
        or "/" in filename
        or "\\" in filename
    ):
        raise PhotoValidationError("Unsupported file format. Please upload JPG or PNG.")
    suffix = Path(filename).suffix.lower()
    expected = ALLOWED_FORMATS.get(suffix)
    if expected is None:
        raise PhotoValidationError("Unsupported file format. Please upload JPG or PNG.")
    expected_format, expected_mime, signature = expected
    if (file_storage.mimetype or "").lower() != expected_mime:
        raise PhotoValidationError("Unsupported file format. Please upload JPG or PNG.")

    data = file_storage.stream.read(MAX_PHOTO_BYTES + 1)
    if len(data) > MAX_PHOTO_BYTES:
        raise PhotoValidationError("Image size exceeds the 5 MB limit.")
    if not data.startswith(signature):
        raise PhotoValidationError("Unsupported file format. Please upload JPG or PNG.")

    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", Image.DecompressionBombWarning)
            image = Image.open(io.BytesIO(data))
            if image.format != expected_format:
                raise PhotoValidationError("Unsupported file format. Please upload JPG or PNG.")
            width, height = image.size
            if (
                width < 200
                or height < 200
                or width > MAX_IMAGE_DIMENSION
                or height > MAX_IMAGE_DIMENSION
                or width * height > MAX_IMAGE_PIXELS
            ):
                raise PhotoValidationError("Image dimensions are unsuitable. Upload a clear photo up to 20 megapixels.")
            image.load()
            normalized = ImageOps.exif_transpose(image).convert("RGB")
            image.close()
            return data, normalized
    except PhotoValidationError:
        raise
    except (
        EOFError,
        Image.DecompressionBombError,
        Image.DecompressionBombWarning,
        OSError,
        SyntaxError,
        UnidentifiedImageError,
        ValueError,
    ) as error:
        raise PhotoValidationError("The uploaded image is invalid or could not be decoded.") from error


def validate_and_store(file_storage, target_directory):
    """Validate image bytes and one-face presence, then save a metadata-free JPEG."""
    _data, image = _read_image(file_storage)
    faces = detect_faces(image)
    if not faces:
        raise PhotoValidationError("Please upload a photograph containing your face.")
    if len(faces) != 1:
        raise PhotoValidationError("Multiple faces detected. Please upload an individual photograph.")
    if faces[0][2] < 80 or faces[0][3] < 80:
        raise PhotoValidationError("Please upload a clear, front-facing photograph.")

    image.thumbnail((2400, 2400), Image.Resampling.LANCZOS)
    os.makedirs(target_directory, mode=0o700, exist_ok=True)
    filename = f"{uuid.uuid4().hex}.jpg"
    destination = os.path.join(target_directory, filename)
    with open(destination, "xb") as output:
        image.save(output, format="JPEG", quality=88, optimize=True)
    return filename


def is_safe_photo_filename(filename):
    return bool(filename and PROFILE_PHOTO_PATTERN.fullmatch(filename))


def delete_profile_photo(filename, target_directory):
    if not is_safe_photo_filename(filename):
        return False
    photo_path = os.path.join(target_directory, filename)
    if os.path.isfile(photo_path):
        os.remove(photo_path)
        return True
    return False
