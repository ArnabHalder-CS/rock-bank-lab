(function () {
  var canvas = document.getElementById("cert-canvas");
  if (!canvas || !canvas.dataset.cert) return;

  var certData = JSON.parse(canvas.dataset.cert);
  var ctx = canvas.getContext("2d");
  var W = 1600, H = 1130;
  var theme = "obsidian";
  var customBgImg = null;

  function roundRect(c, x, y, w, h, r) {
    c.beginPath();
    c.moveTo(x + r, y);
    c.arcTo(x + w, y, x + w, y + h, r);
    c.arcTo(x + w, y + h, x, y + h, r);
    c.arcTo(x, y + h, x, y, r);
    c.arcTo(x, y, x + w, y, r);
    c.closePath();
  }

  function drawSeal(cx, cy, isDark) {
    ctx.save();
    ctx.translate(cx, cy);
    var teeth = 36;
    ctx.beginPath();
    for (var i = 0; i < teeth * 2; i++) {
      var a = (Math.PI * i) / teeth;
      var rad = i % 2 === 0 ? 96 : 86;
      var px = Math.cos(a) * rad, py = Math.sin(a) * rad;
      if (i === 0) ctx.moveTo(px, py); else ctx.lineTo(px, py);
    }
    ctx.closePath();
    var grad = ctx.createLinearGradient(-90, -90, 90, 90);
    grad.addColorStop(0, "#FBBF24");
    grad.addColorStop(0.5, "#D97706");
    grad.addColorStop(1, "#F59E0B");
    ctx.fillStyle = grad;
    ctx.fill();

    ctx.beginPath();
    ctx.arc(0, 0, 72, 0, Math.PI * 2);
    ctx.fillStyle = isDark ? "#7F1D1D" : "#991B1B";
    ctx.fill();
    ctx.lineWidth = 3;
    ctx.strokeStyle = "#FDE68A";
    ctx.stroke();

    ctx.beginPath();
    ctx.arc(0, 0, 56, 0, Math.PI * 2);
    ctx.setLineDash([6, 6]);
    ctx.lineWidth = 2;
    ctx.strokeStyle = "rgba(253,230,138,.65)";
    ctx.stroke();
    ctx.setLineDash([]);

    ctx.fillStyle = "#FEF3C7";
    ctx.textAlign = "center";
    ctx.textBaseline = "middle";
    ctx.font = "800 34px Georgia, serif";
    ctx.fillText("RB", 0, -6);
    ctx.font = "700 12px system-ui, sans-serif";
    ctx.fillText("VERIFIED LAB", 0, 24);
    ctx.restore();
  }

  function drawCertificate() {
    if (customBgImg) {
      ctx.clearRect(0, 0, W, H);
      ctx.drawImage(customBgImg, 0, 0, W, H);
      ctx.textAlign = "center";
      ctx.fillStyle = "#0F172A";
      ctx.font = "800 64px Georgia, 'Times New Roman', serif";
      ctx.fillText(certData.fullName, W / 2, H * 0.49);
      ctx.fillStyle = "#334155";
      ctx.font = "600 22px system-ui, sans-serif";
      ctx.fillText(certData.issued + "  \u00B7  ID: " + certData.certCode, W / 2, H * 0.84);
      return;
    }

    var isDark = theme === "obsidian";
    var bgMain = isDark ? "#0B0F18" : "#FCFBF7";
    var bgPanel = isDark ? "#111827" : "#FFFFFF";
    var textMain = isDark ? "#F8FAFC" : "#0F172A";
    var textMuted = isDark ? "#94A3B8" : "#475569";
    var accent = isDark ? "#F59E0B" : "#B45309";
    var crimson = "#E11D48";
    var borderSoft = isDark ? "rgba(245,158,11,0.28)" : "rgba(180,83,9,0.28)";

    ctx.fillStyle = bgMain;
    ctx.fillRect(0, 0, W, H);

    var spot = ctx.createRadialGradient(W * 0.5, H * 0.35, 80, W * 0.5, H * 0.4, 820);
    spot.addColorStop(0, isDark ? "rgba(225,29,72,0.12)" : "rgba(245,158,11,0.08)");
    spot.addColorStop(1, "rgba(0,0,0,0)");
    ctx.fillStyle = spot;
    ctx.fillRect(0, 0, W, H);

    roundRect(ctx, 42, 42, W - 84, H - 84, 20);
    ctx.fillStyle = bgPanel;
    ctx.fill();

    roundRect(ctx, 58, 58, W - 116, H - 116, 14);
    ctx.lineWidth = 3;
    ctx.strokeStyle = accent;
    ctx.stroke();

    roundRect(ctx, 72, 72, W - 144, H - 144, 10);
    ctx.lineWidth = 1.2;
    ctx.strokeStyle = borderSoft;
    ctx.stroke();

    var corners = [[72, 72, 1, 1], [W - 72, 72, -1, 1], [72, H - 72, 1, -1], [W - 72, H - 72, -1, -1]];
    corners.forEach(function (pt) {
      ctx.beginPath();
      ctx.moveTo(pt[0], pt[1] + pt[3] * 46);
      ctx.lineTo(pt[0], pt[1]);
      ctx.lineTo(pt[0] + pt[2] * 46, pt[1]);
      ctx.lineWidth = 5;
      ctx.strokeStyle = crimson;
      ctx.stroke();
    });

    ctx.textAlign = "left";
    ctx.fillStyle = crimson;
    ctx.font = "800 18px system-ui, sans-serif";
    ctx.fillText("BE A MASTERMIND  \u2022  ROCK BANK LAB 2.0", 120, 142);

    ctx.fillStyle = textMuted;
    ctx.font = "600 14px system-ui, sans-serif";
    ctx.fillText("OFFENSIVE & DEFENSIVE BANKING CYBER RANGE", 120, 168);

    ctx.textAlign = "right";
    ctx.fillStyle = textMuted;
    ctx.font = "600 13px ui-monospace, Consolas, monospace";
    ctx.fillText("CREDENTIAL ID", W - 120, 136);
    ctx.fillStyle = accent;
    ctx.font = "800 20px ui-monospace, Consolas, monospace";
    ctx.fillText(certData.certCode, W - 120, 164);

    ctx.beginPath();
    ctx.moveTo(120, 198);
    ctx.lineTo(W - 120, 198);
    ctx.lineWidth = 1;
    ctx.strokeStyle = borderSoft;
    ctx.stroke();

    ctx.textAlign = "center";
    ctx.fillStyle = textMain;
    ctx.font = "700 62px Georgia, 'Times New Roman', serif";
    ctx.fillText("Certificate of Practical Mastery", W / 2, 290);

    ctx.fillStyle = textMuted;
    ctx.font = "600 18px system-ui, sans-serif";
    ctx.fillText("THIS CREDENTIAL PROUDLY CERTIFIES THAT", W / 2, 354);

    ctx.fillStyle = accent;
    ctx.font = "800 68px Georgia, 'Times New Roman', serif";
    ctx.fillText(certData.fullName, W / 2, 444);

    var nameW = Math.min(820, Math.max(380, ctx.measureText(certData.fullName).width + 80));
    ctx.beginPath();
    ctx.moveTo((W - nameW) / 2, 466);
    ctx.lineTo((W + nameW) / 2, 466);
    ctx.lineWidth = 2;
    ctx.strokeStyle = crimson;
    ctx.stroke();

    ctx.fillStyle = textMuted;
    ctx.font = "600 19px ui-monospace, Consolas, monospace";
    ctx.fillText(certData.handle + "  \u00B7  " + certData.cohort, W / 2, 502);

    ctx.fillStyle = textMain;
    ctx.font = "500 22px system-ui, sans-serif";
    ctx.fillText(
      "has investigated, exploited, and verified all " + certData.solved + " / " + certData.totalActive +
      " OWASP Web Application Security objectives",
      W / 2, 574
    );
    ctx.fillText(
      "inside the simulated ROCK BANK LAB environment, achieving " + certData.score + " / " + certData.maxScore + " points.",
      W / 2, 608
    );

    var pills = (certData.categories || []).slice(0, 5);
    var pillW = 240, pillH = 40, gap = 16;
    var totalW = pills.length * pillW + Math.max(0, pills.length - 1) * gap;
    var px = (W - totalW) / 2;
    pills.forEach(function (cat) {
      roundRect(ctx, px, 668, pillW, pillH, 20);
      ctx.fillStyle = isDark ? "rgba(255,255,255,0.05)" : "rgba(15,23,42,0.04)";
      ctx.fill();
      ctx.lineWidth = 1;
      ctx.strokeStyle = borderSoft;
      ctx.stroke();

      ctx.fillStyle = textMain;
      ctx.font = "600 13.5px system-ui, sans-serif";
      ctx.textAlign = "center";
      var label = cat.length > 26 ? cat.slice(0, 24) + "\u2026" : cat;
      ctx.fillText("\u2713  " + label, px + pillW / 2, 693);
      px += pillW + gap;
    });

    drawSeal(W / 2, 875, isDark);

    ctx.textAlign = "left";
    ctx.fillStyle = textMain;
    ctx.font = "700 22px system-ui, sans-serif";
    ctx.fillText(certData.issued, 130, 882);
    ctx.beginPath(); ctx.moveTo(130, 898); ctx.lineTo(480, 898);
    ctx.lineWidth = 1.5; ctx.strokeStyle = borderSoft; ctx.stroke();
    ctx.fillStyle = textMuted;
    ctx.font = "600 14px system-ui, sans-serif";
    ctx.fillText("DATE ISSUED (UTC)", 130, 922);
    ctx.fillStyle = accent;
    ctx.font = "600 13px ui-monospace, Consolas, monospace";
    ctx.fillText("Verify: rockbank-academy.onrender.com" + certData.verifyPath, 130, 956);

    ctx.textAlign = "right";
    ctx.fillStyle = textMain;
    ctx.font = "italic 700 34px Georgia, 'Times New Roman', serif";
    ctx.fillText("Arnab Halder", W - 130, 880);
    ctx.beginPath(); ctx.moveTo(W - 480, 898); ctx.lineTo(W - 130, 898);
    ctx.lineWidth = 1.5; ctx.strokeStyle = borderSoft; ctx.stroke();
    ctx.fillStyle = textMuted;
    ctx.font = "600 14px system-ui, sans-serif";
    ctx.fillText("FOUNDER & LEAD DEVELOPER, BE A MASTERMIND", W - 130, 922);
    ctx.fillStyle = textMuted;
    ctx.font = "500 13px system-ui, sans-serif";
    ctx.fillText("Simulated Educational Security Lab", W - 130, 956);
  }

  if (certData.customBgUrl) {
    var img = new Image();
    img.onload = function () { customBgImg = img; drawCertificate(); };
    img.src = certData.customBgUrl;
  } else {
    drawCertificate();
  }

  var fileInput = document.getElementById("canva-file-input");
  if (fileInput) {
    fileInput.addEventListener("change", function (ev) {
      var file = ev.target.files && ev.target.files[0];
      if (!file) return;
      var reader = new FileReader();
      reader.onload = function () {
        var img = new Image();
        img.onload = function () { customBgImg = img; drawCertificate(); };
        img.src = reader.result;
      };
      reader.readAsDataURL(file);
    });
  }

  var themeBtn = document.getElementById("btn-theme-toggle");
  if (themeBtn) {
    themeBtn.addEventListener("click", function (e) {
      theme = theme === "obsidian" ? "ivory" : "obsidian";
      e.target.textContent = theme === "obsidian" ? "Switch Theme: Ivory Print" : "Switch Theme: Dark Obsidian";
      drawCertificate();
    });
  }

  var dlBtn = document.getElementById("btn-download-png");
  if (dlBtn) {
    dlBtn.addEventListener("click", function () {
      var a = document.createElement("a");
      a.download = "ROCK-BANK-LAB-Certificate-" + certData.certCode + ".png";
      a.href = canvas.toDataURL("image/png");
      a.click();
    });
  }

  var printBtn = document.getElementById("btn-print-pdf");
  if (printBtn) {
    printBtn.addEventListener("click", function () { window.print(); });
  }

  var copyBtn = document.getElementById("btn-copy-verify");
  if (copyBtn) {
    copyBtn.addEventListener("click", function (e) {
      var txt = document.getElementById("verify-url-text");
      if (navigator.clipboard && txt) navigator.clipboard.writeText(txt.textContent);
      e.target.textContent = "Copied!";
      setTimeout(function () { e.target.textContent = "Copy Verification Link"; }, 1600);
    });
  }
})();
