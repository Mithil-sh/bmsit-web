document.addEventListener("DOMContentLoaded", () => {
  const chartCanvas = document.getElementById("activityChart");
  if (chartCanvas && window.Chart) {
    const values = JSON.parse(chartCanvas.dataset.values);
    new Chart(chartCanvas, {
      type: "bar",
      data: {
        labels: ["Successful login", "Failed login", "Risk flagged"],
        datasets: [{
          data: values,
          backgroundColor: ["#173c68", "#d5aa62", "#c16c61"],
          borderRadius: 7,
          maxBarThickness: 45,
        }],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: {
          y: { beginAtZero: true, ticks: { precision: 0 }, grid: { color: "#edf0f3" } },
          x: { grid: { display: false } },
        },
      },
    });
  }

  document.querySelectorAll("[data-toggle-password]").forEach((button) => {
    button.addEventListener("click", () => {
      const input = document.getElementById(button.dataset.togglePassword);
      if (!input) return;
      const show = input.type === "password";
      input.type = show ? "text" : "password";
      button.setAttribute("aria-label", show ? "Hide password" : "Show password");
      const icon = button.querySelector("i");
      if (icon) icon.className = show ? "fa-regular fa-eye-slash" : "fa-regular fa-eye";
    });
  });

  document.querySelectorAll("form[data-validate]").forEach((form) => {
    form.addEventListener("submit", (event) => {
      if (!form.checkValidity()) {
        event.preventDefault();
        event.stopPropagation();
      }
      form.classList.add("was-validated");
    });
  });

  const profileForm = document.getElementById("profile-form");
  if (!profileForm) return;

  const photoUploadForm = document.getElementById("photo-upload-form");
  const photoInput = document.getElementById("profile-photo-file");
  const dropzone = document.getElementById("photo-dropzone");
  const preview = document.getElementById("profile-photo-preview");
  const placeholder = document.getElementById("profile-photo-placeholder");
  const photoToken = document.getElementById("profile-photo-token");
  const removeExisting = document.getElementById("remove-existing-photo");
  const removePhotoButton = document.getElementById("remove-photo");
  const saveButton = document.getElementById("save-profile");
  const uploadStatus = document.getElementById("photo-upload-status");
  const faceStatus = document.getElementById("profile-detection-status");
  const progressWrap = document.getElementById("photo-progress-wrap");
  const progressBar = document.getElementById("photo-progress-bar");
  const progressValue = document.getElementById("photo-progress-value");
  const progress = progressWrap.querySelector('[role="progressbar"]');
  const yearSelect = document.getElementById("year-of-study");
  const semesterSelect = document.getElementById("semester");
  const phoneInput = document.getElementById("phone");
  const maxBytes = 5 * 1024 * 1024;
  let photoIsValid = profileForm.dataset.photoValid === "true";
  let existingPhotoRemoved = false;

  const setStatus = (element, message, state) => {
    element.textContent = message;
    element.classList.remove("is-success", "is-error", "is-pending");
    element.classList.add(`is-${state}`);
  };

  const rejectPhoto = (message) => {
    setStatus(uploadStatus, message, "error");
    setStatus(faceStatus, `Photo rejected: ${message}`, "error");
  };

  const updateSaveButton = () => {
    const photoReady = photoIsValid && (!existingPhotoRemoved || Boolean(photoToken.value));
    saveButton.disabled = !(profileForm.checkValidity() && photoReady);
  };

  const updateSemesterOptions = () => {
    const firstSemester = (Number(yearSelect.value) - 1) * 2 + 1;
    const previous = Number(semesterSelect.value);
    semesterSelect.replaceChildren();
    [firstSemester, firstSemester + 1].forEach((value) => {
      const option = document.createElement("option");
      option.value = String(value);
      option.textContent = `Semester ${value}`;
      semesterSelect.append(option);
    });
    if (previous >= firstSemester && previous <= firstSemester + 1) {
      semesterSelect.value = String(previous);
    }
    updateSaveButton();
  };

  const validatePhoneInput = () => {
    const digits = (phoneInput.value.match(/[0-9]/g) || []).length;
    const valid = /^[+0-9() .-]{7,25}$/.test(phoneInput.value) && digits >= 7 && digits <= 15;
    phoneInput.setCustomValidity(phoneInput.value && !valid
      ? "Enter a phone number containing 7–15 digits and only common phone punctuation."
      : "");
    updateSaveButton();
  };

  const updatePreview = (url) => {
    preview.src = url;
    preview.hidden = false;
    if (placeholder) placeholder.hidden = true;
    removePhotoButton.hidden = false;
  };

  const uploadPhoto = (file) => {
    const extension = file.name.split(".").pop().toLowerCase();
    const formats = {
      jpg: "image/jpeg",
      jpeg: "image/jpeg",
      png: "image/png",
    };
    if (!formats[extension] || file.type !== formats[extension]) {
      rejectPhoto("Unsupported file format. Please upload JPG or PNG.");
      photoInput.value = "";
      return;
    }
    if (file.size > maxBytes) {
      rejectPhoto("Image size exceeds the 5 MB limit.");
      photoInput.value = "";
      return;
    }

    const data = new FormData(photoUploadForm);
    data.set("photo", file);
    const xhr = new XMLHttpRequest();
    progressWrap.hidden = false;
    progressBar.style.width = "0%";
    progress.setAttribute("aria-valuenow", "0");
    progressValue.textContent = "0%";
    setStatus(uploadStatus, "Uploading photo and checking for one face…", "pending");
    xhr.open("POST", photoUploadForm.action);
    xhr.upload.addEventListener("progress", (event) => {
      if (!event.lengthComputable) return;
      const percent = Math.round((event.loaded / event.total) * 100);
      progressBar.style.width = `${percent}%`;
      progress.setAttribute("aria-valuenow", String(percent));
      progressValue.textContent = `${percent}%`;
    });
    xhr.addEventListener("load", () => {
      progressWrap.hidden = true;
      let result;
      try {
        result = JSON.parse(xhr.responseText);
      } catch (_error) {
        photoInput.value = "";
        rejectPhoto("The photo could not be checked. Please try again.");
        return;
      }
      photoInput.value = "";
      if (xhr.status < 200 || xhr.status >= 300 || !result.success) {
        rejectPhoto(result.message || "The photo was rejected. Please choose another.");
        return;
      }
      photoToken.value = result.photo_token;
      removeExisting.value = "0";
      existingPhotoRemoved = false;
      photoIsValid = true;
      updatePreview(result.preview_url);
      setStatus(uploadStatus, result.message, "success");
      setStatus(faceStatus, "One face detected · security checks passed", "success");
      updateSaveButton();
    });
    xhr.addEventListener("error", () => {
      progressWrap.hidden = true;
      rejectPhoto("Upload failed. Check your connection and try again.");
    });
    xhr.addEventListener("timeout", () => {
      progressWrap.hidden = true;
      rejectPhoto("Photo validation timed out. Please try again.");
    });
    xhr.timeout = 60000;
    xhr.send(data);
  };

  document.getElementById("browse-photo").addEventListener("click", () => photoInput.click());
  photoInput.addEventListener("change", () => {
    if (photoInput.files.length) uploadPhoto(photoInput.files[0]);
  });
  dropzone.addEventListener("click", (event) => {
    if (!event.target.closest("button")) photoInput.click();
  });
  dropzone.addEventListener("keydown", (event) => {
    if (event.target === dropzone && (event.key === "Enter" || event.key === " ")) {
      event.preventDefault();
      photoInput.click();
    }
  });
  ["dragenter", "dragover"].forEach((eventName) => {
    dropzone.addEventListener(eventName, (event) => {
      event.preventDefault();
      dropzone.classList.add("is-dragging");
    });
  });
  ["dragleave", "drop"].forEach((eventName) => {
    dropzone.addEventListener(eventName, (event) => {
      event.preventDefault();
      dropzone.classList.remove("is-dragging");
    });
  });
  dropzone.addEventListener("drop", (event) => {
    const [file] = event.dataTransfer.files;
    if (file) uploadPhoto(file);
  });

  removePhotoButton.addEventListener("click", async () => {
    const data = new FormData(photoUploadForm);
    data.set("profile_photo_token", photoToken.value);
    try {
      const response = await fetch(`${photoUploadForm.action}/cancel`, {
        method: "POST",
        body: data,
        credentials: "same-origin",
      });
      if (!response.ok) throw new Error("Unable to remove the pending photo");
    } catch (_error) {
      setStatus(uploadStatus, "The photo could not be removed. Please try again.", "error");
      return;
    }
    photoToken.value = "";
    removeExisting.value = "1";
    existingPhotoRemoved = true;
    photoIsValid = false;
    preview.removeAttribute("src");
    preview.hidden = true;
    if (placeholder) placeholder.hidden = false;
    removePhotoButton.hidden = true;
    setStatus(uploadStatus, "Photo removed from this edit. Upload a replacement to save.", "pending");
    setStatus(faceStatus, "A new photo must pass face validation before saving.", "pending");
    updateSaveButton();
  });

  profileForm.addEventListener("input", updateSaveButton);
  profileForm.addEventListener("change", updateSaveButton);
  phoneInput.addEventListener("input", validatePhoneInput);
  profileForm.addEventListener("submit", (event) => {
    if (!profileForm.checkValidity()) {
      event.preventDefault();
      profileForm.reportValidity();
      return;
    }
    if (!photoIsValid || (existingPhotoRemoved && !photoToken.value)) {
      event.preventDefault();
      setStatus(uploadStatus, "Upload and validate one clear face before saving your profile.", "error");
    }
  });
  document.getElementById("profile-name").addEventListener("input", (event) => {
    document.getElementById("profile-name-preview").textContent = event.target.value || "Your name";
  });
  document.getElementById("department").addEventListener("input", (event) => {
    document.getElementById("profile-department-preview").textContent = event.target.value || "Department";
  });
  yearSelect.addEventListener("change", updateSemesterOptions);

  if (photoIsValid) {
    setStatus(faceStatus, "One face validated on this saved photo", "success");
    setStatus(uploadStatus, "Saved profile photograph is ready.", "success");
  } else {
    setStatus(faceStatus, "Photo validation required before saving", "pending");
  }
  validatePhoneInput();
  updateSaveButton();
});
