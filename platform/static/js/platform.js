document.addEventListener("DOMContentLoaded", function () {
  var btn = document.getElementById("sidebar-toggle");
  var sidebar = document.getElementById("sidebar");
  if (btn && sidebar) {
    btn.addEventListener("click", function () {
      sidebar.classList.toggle("open");
    });
  }

  var dmBox = document.getElementById("dm-messages");
  if (dmBox) {
    dmBox.scrollTop = dmBox.scrollHeight;
  }

  document.querySelectorAll("[data-copy-target]").forEach(function (copyBtn) {
    copyBtn.addEventListener("click", function () {
      var id = copyBtn.getAttribute("data-copy-target");
      var el = document.getElementById(id);
      if (!el) return;
      var text = el.textContent || "";
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(function () {
          var prev = copyBtn.textContent;
          copyBtn.textContent = "Copied";
          setTimeout(function () { copyBtn.textContent = prev; }, 1400);
        });
      }
    });
  });

  // TryHackMe-style top Update Profile & Security drawers
  var editPanel = document.getElementById("profile-edit-panel");
  var secPanel = document.getElementById("profile-security-panel");
  var editToggle = document.getElementById("toggle-edit-profile");
  var editClose = document.getElementById("close-edit-profile");
  var secToggle = document.getElementById("toggle-account-security");
  var secClose = document.getElementById("close-security-panel");

  function openEditPanel(focusName) {
    if (!editPanel) return;
    if (secPanel) secPanel.hidden = true;
    editPanel.hidden = false;
    editPanel.scrollIntoView({ behavior: "smooth", block: "nearest" });
    if (focusName) {
      var target = editPanel.querySelector("[name='" + focusName + "']");
      if (target) setTimeout(function () { target.focus(); }, 120);
    }
  }

  if (editToggle && editPanel) {
    editToggle.addEventListener("click", function () {
      if (editPanel.hidden) {
        openEditPanel("full_name");
      } else {
        editPanel.hidden = true;
      }
    });
  }
  if (editClose && editPanel) {
    editClose.addEventListener("click", function () { editPanel.hidden = true; });
  }
  if (secToggle && secPanel) {
    secToggle.addEventListener("click", function () {
      if (editPanel) editPanel.hidden = true;
      secPanel.hidden = !secPanel.hidden;
    });
  }
  if (secClose && secPanel) {
    secClose.addEventListener("click", function () { secPanel.hidden = true; });
  }

  document.querySelectorAll("[data-open-profile-field]").forEach(function (trigger) {
    trigger.addEventListener("click", function () {
      openEditPanel(trigger.getAttribute("data-open-profile-field"));
    });
  });

  // Avatar preset selector inside Update Profile
  var avatarInput = document.getElementById("profile-avatar-input");
  document.querySelectorAll("[data-avatar-preset]").forEach(function (choice) {
    choice.addEventListener("click", function () {
      if (!avatarInput) return;
      avatarInput.value = choice.getAttribute("data-avatar-preset") || "";
      document.querySelectorAll("[data-avatar-preset]").forEach(function (c) {
        c.classList.toggle("is-selected", c === choice);
      });
    });
  });

  // Language quick-toggle chips
  var langInput = document.getElementById("profile-languages-input");
  document.querySelectorAll("[data-lang-chip]").forEach(function (chip) {
    chip.addEventListener("click", function () {
      if (!langInput) return;
      var lang = (chip.getAttribute("data-lang-chip") || "").trim();
      var parts = langInput.value.split(",").map(function (s) { return s.trim(); }).filter(Boolean);
      var idx = parts.findIndex(function (s) { return s.toLowerCase() === lang.toLowerCase(); });
      if (idx === -1) {
        parts.push(lang);
      } else {
        parts.splice(idx, 1);
      }
      langInput.value = parts.join(", ");
      chip.classList.toggle("is-selected", idx === -1);
    });
  });
});
