(function () {
  var preflight = document.getElementById("exam-preflight");
  if (preflight) {
    var btnTestCam = document.getElementById("btn-test-hardware");
    var camPreview = document.getElementById("preflight-cam-video");
    var camBadge = document.getElementById("preflight-cam-status");
    var camInput = document.getElementById("preflight-camera-ready");
    var rulesBox = document.getElementById("preflight-rules-check");
    var startBtn = document.getElementById("btn-start-exam");

    function syncStartBtn() {
      if (!startBtn) return;
      var ready = (camInput && camInput.value === "1") && (rulesBox && rulesBox.checked);
      startBtn.disabled = !ready;
    }

    if (rulesBox) {
      rulesBox.addEventListener("change", syncStartBtn);
    }

    if (btnTestCam) {
      btnTestCam.addEventListener("click", function () {
        if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
          if (camBadge) {
            camBadge.textContent = "Browser Webcam API unavailable (use Chrome/Edge/Firefox on HTTPS)";
            camBadge.className = "badge badge-err";
          }
          return;
        }
        navigator.mediaDevices.getUserMedia({ video: true, audio: false })
          .then(function (stream) {
            if (camPreview) camPreview.srcObject = stream;
            if (camInput) camInput.value = "1";
            if (camBadge) {
              camBadge.textContent = "Webcam + Browser Check Verified";
              camBadge.className = "badge badge-ok";
            }
            syncStartBtn();
          })
          .catch(function () {
            if (camInput) camInput.value = "0";
            if (camBadge) {
              camBadge.textContent = "Camera Permission Denied — Required for Proctored Exam";
              camBadge.className = "badge badge-err";
            }
            syncStartBtn();
          });
      });
    }
    syncStartBtn();
  }

  var ws = document.getElementById("exam-workspace");
  if (!ws) return;

  var proctorUrl = ws.getAttribute("data-proctor-url") || "";
  var finishForm = document.getElementById("exam-finish-form");
  var csrf = ws.getAttribute("data-csrf") || "";
  var remSec = parseInt(ws.getAttribute("data-remaining-sec") || "3600", 10);
  var timerEl = document.getElementById("exam-timer-display");
  var warnEl = document.getElementById("proctor-warning-banner");
  var focusBadge = document.getElementById("proctor-focus-badge");
  var camBadgeLive = document.getElementById("proctor-cam-badge");
  var videoEl = document.getElementById("proctor-cam-video");
  var fsBtn = document.getElementById("btn-enter-fullscreen");
  var terminated = false;
  var camStream = null;
  var camMissingTicks = 0;

  function formatTimer(sec) {
    var s = Math.max(0, sec);
    var m = Math.floor(s / 60);
    var r = s % 60;
    return (m < 10 ? "0" : "") + m + ":" + (r < 10 ? "0" : "") + r;
  }

  function showWarning(msg) {
    if (!warnEl) return;
    warnEl.textContent = msg;
    warnEl.hidden = false;
  }

  function sendProctorEvent(evType, detail) {
    if (terminated || !proctorUrl) return;
    fetch(proctorUrl, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-CSRF-Token": csrf,
      },
      body: JSON.stringify({ event: evType, detail: detail || "" }),
    })
      .then(function (r) { return r.json(); })
      .then(function (data) {
        if (!data) return;
        if (typeof data.remaining_sec === "number") {
          remSec = data.remaining_sec;
        }
        if (data.terminated) {
          terminated = true;
          window.location.href = data.redirect || window.location.href;
          return;
        }
        if (data.warning) {
          showWarning(data.warning);
        }
      })
      .catch(function () {});
  }

  // Live 1s countdown + server heartbeat every 20s
  setInterval(function () {
    if (terminated) return;
    remSec = Math.max(0, remSec - 1);
    if (timerEl) timerEl.textContent = formatTimer(remSec);
    if (remSec === 0) {
      terminated = true;
      if (finishForm) finishForm.submit();
    } else if (remSec % 20 === 0) {
      sendProctorEvent("heartbeat", "");
    }
  }, 1000);
  if (timerEl) timerEl.textContent = formatTimer(remSec);

  function requestFullScreenLock() {
    var el = document.documentElement;
    if (el.requestFullscreen) {
      el.requestFullscreen().catch(function () {});
    }
  }

  if (fsBtn) {
    fsBtn.addEventListener("click", requestFullScreenLock);
  }
  requestFullScreenLock();

  // Monitor Fullscreen Exit & Tab/Window Focus Loss
  var wasFullscreen = Boolean(document.fullscreenElement);
  document.addEventListener("fullscreenchange", function () {
    var nowFs = Boolean(document.fullscreenElement);
    if (focusBadge) {
      focusBadge.textContent = nowFs ? "Fullscreen Locked" : "Fullscreen Exited!";
      focusBadge.className = nowFs ? "badge badge-ok" : "badge badge-err";
    }
    if (wasFullscreen && !nowFs && !terminated) {
      sendProctorEvent("fullscreen_exit", "Student exited fullscreen exam workspace");
    }
    wasFullscreen = nowFs;
  });

  document.addEventListener("visibilitychange", function () {
    if (document.hidden && !terminated) {
      sendProctorEvent("tab_blur", "Browser tab hidden during active practical exam");
    }
  });

  window.addEventListener("blur", function () {
    // Allow same-origin target iframe clicks without false focus strikes
    setTimeout(function () {
      var active = document.activeElement;
      if (active && active.id === "exam-target-frame") return;
      if (document.hidden && !terminated) {
        sendProctorEvent("focus_loss", "Window lost focus outside exam workspace");
      }
    }, 120);
  });

  // Start On-Device Webcam Continuity & Brightness/Presence Monitor (Zero Upload)
  if (navigator.mediaDevices && navigator.mediaDevices.getUserMedia && videoEl) {
    navigator.mediaDevices.getUserMedia({ video: true, audio: false })
      .then(function (stream) {
        camStream = stream;
        videoEl.srcObject = stream;
        if (camBadgeLive) {
          camBadgeLive.textContent = "Proctor Cam Active (Local)";
          camBadgeLive.className = "badge badge-ok";
        }
        var sampleCanvas = document.createElement("canvas");
        sampleCanvas.width = 64;
        sampleCanvas.height = 48;
        var sctx = sampleCanvas.getContext("2d");

        setInterval(function () {
          if (terminated) return;
          var tracks = camStream ? camStream.getVideoTracks() : [];
          var live = tracks.length > 0 && tracks[0].readyState === "live" && tracks[0].enabled;
          if (!live) {
            camMissingTicks += 3;
            if (camBadgeLive) {
              camBadgeLive.textContent = "Camera Disconnected!";
              camBadgeLive.className = "badge badge-err";
            }
            if (camMissingTicks >= 9) {
              camMissingTicks = 0;
              sendProctorEvent("camera_lost", "Webcam stream interrupted during exam");
            }
            return;
          }
          // Covered-lens brightness / black-frame guard
          if (sctx && videoEl.readyState >= 2) {
            sctx.drawImage(videoEl, 0, 0, 64, 48);
            var pixels = sctx.getImageData(0, 0, 64, 48).data;
            var sum = 0;
            for (var i = 0; i < pixels.length; i += 16) {
              sum += pixels[i] + pixels[i + 1] + pixels[i + 2];
            }
            var avg = sum / ((pixels.length / 16) * 3);
            if (avg < 8) {
              camMissingTicks += 3;
              showWarning("Camera frame appears covered or dark! Uncover camera within 10s.");
              if (camMissingTicks >= 12) {
                camMissingTicks = 0;
                sendProctorEvent("face_missing", "Camera dark or covered continuously");
              }
            } else {
              camMissingTicks = 0;
            }
          }
        }, 3000);
      })
      .catch(function () {
        if (camBadgeLive) {
          camBadgeLive.textContent = "Camera Blocked";
          camBadgeLive.className = "badge badge-err";
        }
        sendProctorEvent("camera_lost", "Camera permission revoked during active exam");
      });
  }

  // Built-in Split-Screen HTTP Request Console for Red Team Exam (`cpt`)
  var httpForm = document.getElementById("exam-http-form");
  if (httpForm) {
    var mSel = document.getElementById("http-method");
    var pInp = document.getElementById("http-path");
    var hInp = document.getElementById("http-headers");
    var bInp = document.getElementById("http-body");
    var outPre = document.getElementById("http-response-out");
    var iframeEl = document.getElementById("exam-target-frame");

    httpForm.addEventListener("submit", function (e) {
      e.preventDefault();
      var method = (mSel ? mSel.value : "GET") || "GET";
      var path = (pInp ? pInp.value : "/") || "/";
      var hdrs = {};
      if (hInp && hInp.value.trim()) {
        try { hdrs = JSON.parse(hInp.value); } catch (err) {}
      }
      var opts = { method: method, headers: hdrs, credentials: "same-origin" };
      if (method !== "GET" && method !== "HEAD" && bInp && bInp.value) {
        opts.body = bInp.value;
      }
      fetch(path, opts)
        .then(function (resp) {
          return resp.text().then(function (txt) {
            if (outPre) outPre.textContent = "HTTP " + resp.status + "\n\n" + txt;
            if (method === "GET" && iframeEl && path.indexOf("/exam-target/") === 0) {
              iframeEl.src = path;
            }
          });
        })
        .catch(function (err) {
          if (outPre) outPre.textContent = "Request error: " + String(err);
        });
    });
  }
})();
