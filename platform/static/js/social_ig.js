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
        .then(function (r) { return r.json(); })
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
        .then(function (r) { return r.json(); })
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

  // Reels Prev / Next snap controls + keyboard arrows
  var viewport = document.getElementById("reels-viewport");
  if (viewport) {
    var prevBtn = document.getElementById("reel-prev");
    var nextBtn = document.getElementById("reel-next");
    if (prevBtn) prevBtn.addEventListener("click", function () { viewport.scrollBy({ top: -640, behavior: "smooth" }); });
    if (nextBtn) nextBtn.addEventListener("click", function () { viewport.scrollBy({ top: 640, behavior: "smooth" }); });
    document.addEventListener("keydown", function (e) {
      if (document.activeElement && (document.activeElement.tagName === "INPUT" || document.activeElement.tagName === "TEXTAREA")) return;
      if (e.key === "ArrowDown") viewport.scrollBy({ top: 640, behavior: "smooth" });
      if (e.key === "ArrowUp") viewport.scrollBy({ top: -640, behavior: "smooth" });
    });
  }

  // Public Profile Tabs (Posts Grid / Reels / Solved 20 Labs)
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
