(function () {
  var root = document.getElementById("queue-root");
  if (!root) return;
  var tid = root.dataset.tid || "";
  var nextPath = root.dataset.next || "/dashboard";
  var statusUrl = root.dataset.statusUrl || "/api/queue/status";
  var posEl = document.getElementById("queue-pos");
  var etaEl = document.getElementById("queue-eta");
  var statEl = document.getElementById("queue-status-text");

  function pollQueue() {
    var url = statusUrl + "?tid=" + encodeURIComponent(tid) + "&next=" + encodeURIComponent(nextPath);
    fetch(url, { credentials: "same-origin", cache: "no-store" })
      .then(function (res) { return res.json(); })
      .then(function (data) {
        if (data && data.ready && data.redirect_to) {
          if (statEl) statEl.textContent = "Entering Now...";
          window.location.replace(data.redirect_to);
          return;
        }
        if (data && posEl && data.position) posEl.textContent = "#" + data.position;
        if (data && etaEl && data.est_sec) etaEl.textContent = "~" + data.est_sec + "s";
        if (statEl) statEl.textContent = "Queued (Auto-Check)";
        var baseMs = (data && data.retry_ms) ? data.retry_ms : 2500;
        var jitter = Math.floor(Math.random() * 800);
        setTimeout(pollQueue, baseMs + jitter);
      })
      .catch(function () {
        if (statEl) statEl.textContent = "Retrying...";
        setTimeout(pollQueue, 3500);
      });
  }

  setTimeout(pollQueue, 2000 + Math.floor(Math.random() * 700));
})();
