document.addEventListener("DOMContentLoaded", function () {
  var btn = document.getElementById("sidebar-toggle");
  var sidebar = document.getElementById("sidebar");
  if (btn && sidebar) {
    btn.addEventListener("click", function () {
      sidebar.classList.toggle("open");
      var dmBox = document.getElementById("dm-messages");
  if (dmBox) {
    dmBox.scrollTop = dmBox.scrollHeight;
  }
});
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
          var dmBox = document.getElementById("dm-messages");
  if (dmBox) {
    dmBox.scrollTop = dmBox.scrollHeight;
  }
});
      }
      var dmBox = document.getElementById("dm-messages");
  if (dmBox) {
    dmBox.scrollTop = dmBox.scrollHeight;
  }
});
    var dmBox = document.getElementById("dm-messages");
  if (dmBox) {
    dmBox.scrollTop = dmBox.scrollHeight;
  }
});
  var dmBox = document.getElementById("dm-messages");
  if (dmBox) {
    dmBox.scrollTop = dmBox.scrollHeight;
  }
});
