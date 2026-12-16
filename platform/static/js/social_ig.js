(function () {
  function csrfToken() {
    var el = document.querySelector("input[name='csrf_token']");
    return el ? el.value : "";
  }

  // Instant AJAX Like & Save toggles (Instagram style)
  document.querySelectorAll("[data-ig-like]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var pid = btn.getAttribute("data-ig-like");
      fetch("/social/like/" + pid, {
        method: "POST",
        headers: {
          "X-CSRF-Token": csrfToken(),
          "X-Requested-With": "fetch"
        }
      })
      .then(function (r) {
        if (r.status === 401) { window.location.href = "/login"; return null; }
        return r.json();
      })
      .then(function (data) {
        if (!data || !data.ok) return;
        btn.classList.toggle("is-liked", !!data.liked);
        var cnt = document.getElementById("like-count-" + pid);
        if (cnt) cnt.textContent = String(data.count);
      });
    });
  });

  document.querySelectorAll("[data-ig-save]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var pid = btn.getAttribute("data-ig-save");
      fetch("/social/save/" + pid, {
        method: "POST",
        headers: {
          "X-CSRF-Token": csrfToken(),
          "X-Requested-With": "fetch"
        }
      })
      .then(function (r) {
        if (r.status === 401) { window.location.href = "/login"; return null; }
        return r.json();
      })
      .then(function (data) {
        if (!data || !data.ok) return;
        btn.classList.toggle("is-saved", !!data.saved);
      });
    });
  });

  // Double-tap / double-click on post visual -> Heart burst + Like
  document.querySelectorAll("[data-ig-dbl]").forEach(function (card) {
    card.addEventListener("dblclick", function () {
      var pid = card.getAttribute("data-ig-dbl");
      var burst = card.querySelector(".ig-heart-burst");
      if (burst) {
        burst.classList.add("pop");
        setTimeout(function () { burst.classList.remove("pop"); }, 650);
      }
      var likeBtn = document.querySelector("[data-ig-like='" + pid + "']");
      if (likeBtn && !likeBtn.classList.contains("is-liked")) {
        likeBtn.click();
      }
    });
  });

  // Instagram Story Viewer Modal
  var storyModal = document.getElementById("ig-story-modal");
  if (storyModal) {
    var stUser = document.getElementById("story-modal-user");
    var stTitle = document.getElementById("story-modal-title");
    var stBody = document.getElementById("story-modal-body");
    var stTime = document.getElementById("story-modal-time");
    var stCard = document.getElementById("story-modal-card");

    document.querySelectorAll("[data-story-open]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        stUser.textContent = "@" + (btn.getAttribute("data-story-user") || "");
        stTitle.textContent = btn.getAttribute("data-story-title") || "";
        stBody.textContent = btn.getAttribute("data-story-caption") || "";
        stTime.textContent = btn.getAttribute("data-story-time") || "";
        stCard.className = "ig-modal-card ig-post-visual ig-theme-" + (btn.getAttribute("data-story-theme") || "crimson");
        storyModal.hidden = false;
      });
    });

    var closeBtn = document.getElementById("story-modal-close");
    if (closeBtn) {
      closeBtn.addEventListener("click", function () { storyModal.hidden = true; });
    }
    storyModal.addEventListener("click", function (ev) {
      if (ev.target === storyModal) storyModal.hidden = true;
    });
  }

  // Direct Messages: live @username filter, auto-scroll, quick reply chips
  var dmSearch = document.getElementById("dm-thread-search");
  if (dmSearch) {
    var emptyNote = document.getElementById("dm-empty-search");
    dmSearch.addEventListener("input", function () {
      var term = dmSearch.value.trim().toLowerCase().replace(/^@+/, "");
      var visible = 0;
      document.querySelectorAll(".dm-thread[data-search]").forEach(function (row) {
        var hay = row.getAttribute("data-search") || "";
        var match = !term || hay.indexOf(term) !== -1;
        row.hidden = !match;
        if (match) visible += 1;
      });
      if (emptyNote) emptyNote.hidden = visible > 0;
    });
  }

  var dmMessages = document.getElementById("dm-messages");
  if (dmMessages) {
    dmMessages.scrollTop = dmMessages.scrollHeight;
  }

  var dmBody = document.getElementById("dm-body-input");
  if (dmBody) {
    document.querySelectorAll("[data-dm-quick]").forEach(function (chip) {
      chip.addEventListener("click", function () {
        var text = chip.getAttribute("data-dm-quick") || "";
        dmBody.value = dmBody.value ? dmBody.value.trim() + " " + text : text;
        dmBody.focus();
      });
    });
  }

  // Public Profile Tabs (Achievement Posts / Solved 20 Labs)
  document.querySelectorAll("[data-ig-tab]").forEach(function (tabBtn) {
    tabBtn.addEventListener("click", function () {
      var target = tabBtn.getAttribute("data-ig-tab");
      document.querySelectorAll("[data-ig-tab]").forEach(function (b) {
        b.classList.toggle("btn-orange", b === tabBtn);
        b.classList.toggle("btn-ghost", b !== tabBtn);
      });
      document.querySelectorAll("[data-ig-pane]").forEach(function (pane) {
        pane.hidden = pane.getAttribute("data-ig-pane") !== target;
      });
    });
  });
})();
