(function () {
  var canvas = document.getElementById("cert-canvas");
  if (!canvas || !canvas.dataset.cert) return;

  var certData = JSON.parse(canvas.dataset.cert);
  var ctx = canvas.getContext("2d");
  var W = 1600, H = 960;
  var theme = "obsidian";
  var customBgImg = null;
  var badgeImg = null;
  var brandImg = null;

  function roundRect(c, x, y, w, h, r) {
    c.beginPath();
    c.moveTo(x + r, y);
    c.arcTo(x + w, y, x + w, y + h, r);
    c.arcTo(x + w, y + h, x, y + h, r);
    c.arcTo(x, y + h, x, y, r);
    c.arcTo(x, y, x + w, y, r);
    c.closePath();
  }

  function hexPath(c, cx, cy, r) {
    c.beginPath();
    for (var i = 0; i < 6; i++) {
      var a = (Math.PI / 3) * i - Math.PI / 2;
      var px = cx + Math.cos(a) * r;
      var py = cy + Math.sin(a) * r;
      if (i === 0) c.moveTo(px, py); else c.lineTo(px, py);
    }
    c.closePath();
  }

  function shieldPath(c, cx, cy, r) {
    c.beginPath();
    c.moveTo(cx, cy - r * 1.05);
    c.lineTo(cx + r * 0.92, cy - r * 0.68);
    c.lineTo(cx + r * 0.88, cy + r * 0.1);
    c.quadraticCurveTo(cx + r * 0.65, cy + r * 0.78, cx, cy + r * 1.08);
    c.quadraticCurveTo(cx - r * 0.65, cy + r * 0.78, cx - r * 0.88, cy + r * 0.1);
    c.lineTo(cx - r * 0.92, cy - r * 0.68);
    c.closePath();
  }

  function star8Path(c, cx, cy, rOut, rIn) {
    c.beginPath();
    for (var i = 0; i < 16; i++) {
      var r = i % 2 === 0 ? rOut : rIn;
      var a = (Math.PI / 8) * i - Math.PI / 2;
      var px = cx + Math.cos(a) * r;
      var py = cy + Math.sin(a) * r;
      if (i === 0) c.moveTo(px, py); else c.lineTo(px, py);
    }
    c.closePath();
  }

  function drawTopographicMesh(isDark) {
    ctx.save();
    ctx.lineWidth = 1.25;
    ctx.strokeStyle = isDark ? "rgba(255,255,255,0.045)" : "rgba(15,23,42,0.06)";
    for (var i = 0; i < 16; i++) {
      var xBase = -60 + i * 30;
      ctx.beginPath();
      ctx.moveTo(xBase, -20);
      ctx.bezierCurveTo(xBase + 170, H * 0.25, xBase - 120, H * 0.65, xBase + 90, H + 20);
      ctx.stroke();
    }
    ctx.restore();
  }

  function drawBrandMarkTopRight(x, y, isDark) {
    ctx.save();
    ctx.textAlign = "right";
    ctx.textBaseline = "middle";
    ctx.fillStyle = isDark ? "#F8FAFC" : "#0F172A";
    ctx.font = "800 22px system-ui, -apple-system, sans-serif";
    var w1 = ctx.measureText("BE A MASTERMIND").width;
    ctx.fillText("BE A MASTERMIND", x, y - 9);

    ctx.fillStyle = isDark ? "#94A3B8" : "#475569";
    ctx.font = "700 11.5px ui-monospace, Consolas, monospace";
    var subTxt = "CYBERSECURITY ACADEMY  \u00b7  ROCK BANK LAB";
    var w2 = ctx.measureText(subTxt).width;
    ctx.fillText(subTxt, x, y + 14);

    var blockW = Math.max(w1, w2);
    var logoX = x - blockW - 76;
    if (brandImg && brandImg.complete && brandImg.naturalWidth > 0) {
      ctx.drawImage(brandImg, logoX, y - 30, 60, 60);
    } else {
      hexPath(ctx, logoX + 30, y, 18);
      ctx.lineWidth = 2;
      ctx.strokeStyle = isDark ? "#E2E8F0" : "#0F172A";
      ctx.stroke();
      hexPath(ctx, logoX + 30, y, 9);
      ctx.strokeStyle = certData.accent || "#F43F5E";
      ctx.stroke();
    }
    ctx.restore();
  }

  function drawCrest(cx, cy, isDark) {
    ctx.save();
    var kind = certData.crest || "master";
    var c1 = certData.accent || "#F43F5E";
    var c2 = certData.accent2 || "#38BDF8";

    // Track-colored dramatic volumetric aura + radial cyber ticks (Cyberspace C-SOC inspired energy glow)
    var glow = ctx.createRadialGradient(cx, cy, 35, cx, cy, 290);
    glow.addColorStop(0, c1 + (isDark ? "44" : "24"));
    glow.addColorStop(0.45, c2 + (isDark ? "22" : "12"));
    glow.addColorStop(1, "rgba(0,0,0,0)");
    ctx.fillStyle = glow;
    ctx.beginPath();
    ctx.arc(cx, cy, 290, 0, Math.PI * 2);
    ctx.fill();

    // Subtle radial turbine ticks & twin energy arcs around crest
    ctx.save();
    for (var ti = 0; ti < 24; ti++) {
      var ta = (Math.PI * 2 * ti) / 24;
      ctx.beginPath();
      ctx.moveTo(cx + Math.cos(ta) * 196, cy + Math.sin(ta) * 196);
      ctx.lineTo(cx + Math.cos(ta) * (ti % 3 === 0 ? 222 : 208), cy + Math.sin(ta) * (ti % 3 === 0 ? 222 : 208));
      ctx.lineWidth = ti % 3 === 0 ? 2.2 : 1;
      ctx.strokeStyle = ti % 3 === 0 ? c1 + "88" : "rgba(255,255,255,0.12)";
      ctx.stroke();
    }
    ctx.beginPath();
    ctx.arc(cx, cy, 232, -Math.PI * 0.36, Math.PI * 0.14);
    ctx.lineWidth = 2.6;
    ctx.strokeStyle = c1;
    ctx.stroke();
    ctx.beginPath();
    ctx.arc(cx, cy, 232, Math.PI * 0.64, Math.PI * 1.14);
    ctx.lineWidth = 2.6;
    ctx.strokeStyle = c2;
    ctx.stroke();
    ctx.restore();

    if (badgeImg && badgeImg.complete && badgeImg.naturalWidth > 0) {
      ctx.drawImage(badgeImg, cx - 210, cy - 210, 420, 420);
      ctx.restore();
      return;
    }

    var rimGrad = ctx.createLinearGradient(cx - 170, cy - 170, cx + 170, cy + 170);
    rimGrad.addColorStop(0, c1);
    rimGrad.addColorStop(0.5, "#8B5CF6");
    rimGrad.addColorStop(1, c2);

    var faceGrad = ctx.createLinearGradient(cx - 150, cy - 160, cx + 150, cy + 160);
    faceGrad.addColorStop(0, isDark ? "#1C212E" : "#1E293B");
    faceGrad.addColorStop(0.55, isDark ? "#0D1017" : "#0F172A");
    faceGrad.addColorStop(1, "#07080D");

    // Outer shape per career track / master
    if (kind === "def") {
      shieldPath(ctx, cx, cy, 178);
      ctx.fillStyle = faceGrad;
      ctx.fill();
      ctx.lineWidth = 4;
      ctx.strokeStyle = rimGrad;
      ctx.stroke();

      shieldPath(ctx, cx, cy, 152);
      ctx.lineWidth = 1.5;
      ctx.strokeStyle = "rgba(255,255,255,0.16)";
      ctx.stroke();
    } else if (kind === "jpt") {
      star8Path(ctx, cx, cy, 188, 146);
      ctx.fillStyle = faceGrad;
      ctx.fill();
      ctx.lineWidth = 4;
      ctx.strokeStyle = rimGrad;
      ctx.stroke();

      ctx.beginPath();
      ctx.arc(cx, cy, 118, 0, Math.PI * 2);
      ctx.lineWidth = 2;
      ctx.strokeStyle = c1;
      ctx.stroke();
      // Reticle crosshairs
      [[-132, 0, -96, 0], [96, 0, 132, 0], [0, -132, 0, -96], [0, 96, 0, 132]].forEach(function (ln) {
        ctx.beginPath();
        ctx.moveTo(cx + ln[0], cy + ln[1]);
        ctx.lineTo(cx + ln[2], cy + ln[3]);
        ctx.lineWidth = 3;
        ctx.strokeStyle = c1;
        ctx.stroke();
      });
    } else {
      hexPath(ctx, cx, cy, 184);
      ctx.fillStyle = faceGrad;
      ctx.fill();
      ctx.lineWidth = 4.5;
      ctx.strokeStyle = rimGrad;
      ctx.stroke();

      hexPath(ctx, cx, cy, 158);
      ctx.lineWidth = 1.4;
      ctx.strokeStyle = "rgba(255,255,255,0.14)";
      ctx.stroke();

      if (kind === "soc") {
        // Radar sweep rings
        [124, 90, 56].forEach(function (r) {
          ctx.beginPath();
          ctx.arc(cx, cy, r, 0, Math.PI * 2);
          ctx.lineWidth = 1;
          ctx.strokeStyle = "rgba(56,189,248,0.28)";
          ctx.stroke();
        });
        ctx.beginPath();
        ctx.moveTo(cx, cy);
        ctx.lineTo(cx + 88, cy - 88);
        ctx.lineWidth = 2.5;
        ctx.strokeStyle = c1;
        ctx.stroke();
      } else if (kind === "api") {
        // Violet circuit nodes at vertices
        for (var vi = 0; vi < 6; vi++) {
          var va = (Math.PI / 3) * vi - Math.PI / 2;
          ctx.beginPath();
          ctx.arc(cx + Math.cos(va) * 158, cy + Math.sin(va) * 158, 7, 0, Math.PI * 2);
          ctx.fillStyle = c1;
          ctx.fill();
        }
      } else {
        // Master etched top & bottom circuit lines
        ctx.strokeStyle = "rgba(255,255,255,0.18)";
        ctx.lineWidth = 1.6;
        [[-70, -135, -35, -95], [70, -135, 35, -95], [-40, -146, -20, -108], [40, -146, 20, -108],
         [-70, 135, -35, 95], [70, 135, 35, 95]].forEach(function (l) {
          ctx.beginPath();
          ctx.moveTo(cx + l[0], cy + l[1]);
          ctx.lineTo(cx + l[2], cy + l[3]);
          ctx.stroke();
        });
      }
    }

    // Center typography inside crest
    ctx.textAlign = "center";
    ctx.textBaseline = "middle";
    ctx.fillStyle = "#F8FAFC";
    ctx.font = "800 58px system-ui, -apple-system, sans-serif";
    ctx.fillText(certData.crestTop || "BAM", cx, cy - 14);

    ctx.fillStyle = "#CBD5E1";
    ctx.font = "700 17px ui-monospace, Consolas, monospace";
    ctx.fillText(certData.crestSub || "VAPT MASTER", cx, cy + 36);

    ctx.fillStyle = c1;
    ctx.font = "700 13px ui-monospace, Consolas, monospace";
    ctx.fillText(kind === "master" ? "COMPLETION" : "BAM", cx, cy + 72);
    ctx.restore();
  }

  function drawBarcode(x, y, w, h, bits, isDark) {
    if (!bits) return;
    ctx.save();
    ctx.fillStyle = isDark ? "#F8FAFC" : "#0F172A";
    var modW = w / bits.length;
    for (var i = 0; i < bits.length; i++) {
      if (bits.charAt(i) === "1") {
        ctx.fillRect(x + i * modW, y, Math.ceil(modW), h);
      }
    }
    ctx.restore();
  }

  function drawQR(x, y, sizePx, matrix) {
    if (!matrix || !matrix.length) return;
    ctx.save();
    var pad = 10;
    roundRect(ctx, x - pad, y - pad, sizePx + pad * 2, sizePx + pad * 2, 8);
    ctx.fillStyle = "#FFFFFF";
    ctx.fill();

    var n = matrix.length;
    var cell = sizePx / n;
    ctx.fillStyle = "#06070B";
    for (var r = 0; r < n; r++) {
      for (var c = 0; c < n; c++) {
        if (matrix[r][c]) {
          ctx.fillRect(x + c * cell, y + r * cell, Math.ceil(cell), Math.ceil(cell));
        }
      }
    }
    ctx.restore();
  }

  function drawCertificate() {
    if (customBgImg) {
      ctx.clearRect(0, 0, W, H);
      ctx.drawImage(customBgImg, 0, 0, W, H);
      ctx.textAlign = "left";
      ctx.fillStyle = "#FFFFFF";
      ctx.font = "800 62px system-ui, sans-serif";
      ctx.fillText(certData.fullName, 110, H * 0.45);
      ctx.fillStyle = "#94A3B8";
      ctx.font = "600 18px ui-monospace, Consolas, monospace";
      ctx.fillText("ID: " + certData.certCode + "  ·  " + certData.issued, 110, H * 0.88);
      drawBarcode(110, H * 0.77, 360, 48, certData.barcodeBits, true);
      drawQR(W - 220, H - 220, 112, certData.qrMatrix);
      return;
    }

    var isDark = theme === "obsidian";
    var styleKind = certData.certStyle || "standard";
    var isExam = Boolean(certData.isExamCert);
    var bgMain = styleKind === "exam-azure"
      ? (isDark ? "#050B16" : "#F0F9FF")
      : (styleKind === "exam-crimson"
          ? (isDark ? "#090408" : "#FFF1F2")
          : (isDark ? "#07080D" : "#F8FAFC"));
    var textMain = isDark ? "#F8FAFC" : "#0F172A";
    var textMuted = isDark ? "#94A3B8" : "#475569";
    var accent = certData.accent || "#F43F5E";
    var hairline = isDark ? "rgba(255,255,255,0.10)" : "rgba(15,23,42,0.12)";

    // Backdrop + style-specific security art
    ctx.fillStyle = bgMain;
    ctx.fillRect(0, 0, W, H);

    var ambientLeft = ctx.createRadialGradient(W * 0.18, H * 0.25, 20, W * 0.18, H * 0.25, 580);
    ambientLeft.addColorStop(0, accent + (isDark ? "22" : "0E"));
    ambientLeft.addColorStop(1, "rgba(0,0,0,0)");
    ctx.fillStyle = ambientLeft;
    ctx.fillRect(0, 0, W, H);

    var spot = ctx.createRadialGradient(W * 0.77, H * 0.46, 30, W * 0.77, H * 0.46, 560);
    spot.addColorStop(0, (certData.accent2 || accent) + (isDark ? "26" : "12"));
    spot.addColorStop(1, "rgba(0,0,0,0)");
    ctx.fillStyle = spot;
    ctx.fillRect(0, 0, W, H);

    if (styleKind === "exam-azure") {
      // Tactical Defense Radar Sonar Rings + Blueprint Grid (Distinct CSOC Identity)
      ctx.save();
      ctx.strokeStyle = isDark ? "rgba(34,211,238,0.06)" : "rgba(14,165,233,0.08)";
      ctx.lineWidth = 1;
      for (var gx = 60; gx < W; gx += 60) {
        ctx.beginPath(); ctx.moveTo(gx, 0); ctx.lineTo(gx, H); ctx.stroke();
      }
      for (var gy = 60; gy < H; gy += 60) {
        ctx.beginPath(); ctx.moveTo(0, gy); ctx.lineTo(W, gy); ctx.stroke();
      }
      for (var rr = 140; rr <= 560; rr += 90) {
        ctx.beginPath();
        ctx.arc(1225, 445, rr, 0, Math.PI * 2);
        ctx.strokeStyle = isDark ? "rgba(56,189,248,0.09)" : "rgba(2,132,199,0.09)";
        ctx.stroke();
      }
      ctx.restore();
    } else if (styleKind === "exam-crimson") {
      // Precision Offensive Crosshair Lattice & Ember Diagonal Beam (Distinct CPT Identity)
      ctx.save();
      ctx.strokeStyle = isDark ? "rgba(225,29,72,0.08)" : "rgba(225,29,72,0.07)";
      ctx.lineWidth = 1.4;
      for (var d = -H; d < W + H; d += 72) {
        ctx.beginPath(); ctx.moveTo(d, 0); ctx.lineTo(d - H * 0.45, H); ctx.stroke();
      }
      ctx.strokeStyle = isDark ? "rgba(245,158,11,0.22)" : "rgba(217,119,6,0.22)";
      ctx.lineWidth = 2;
      ctx.strokeRect(28, 28, W - 56, H - 56);
      ctx.strokeStyle = isDark ? "rgba(225,29,72,0.45)" : "rgba(225,29,72,0.35)";
      ctx.lineWidth = 1;
      ctx.strokeRect(40, 40, W - 80, H - 80);
      ctx.restore();
    } else {
      drawTopographicMesh(isDark);
    }

    if (styleKind === "exam-azure") {
      ctx.save();
      roundRect(ctx, 30, 30, W - 60, H - 60, 18);
      ctx.lineWidth = 2;
      ctx.strokeStyle = isDark ? "rgba(34,211,238,0.38)" : "rgba(14,165,233,0.38)";
      ctx.stroke();
      ctx.restore();
    }

    // Top-left sleek pill badge
    roundRect(ctx, 96, 68, isExam ? 440 : 340, 42, 21);
    ctx.fillStyle = isExam
      ? (accent + (isDark ? "22" : "18"))
      : (isDark ? "rgba(255,255,255,0.05)" : "rgba(15,23,42,0.06)");
    ctx.fill();
    ctx.lineWidth = 1.25;
    ctx.strokeStyle = isExam ? accent : hairline;
    ctx.stroke();

    ctx.textAlign = "center";
    ctx.textBaseline = "middle";
    ctx.fillStyle = isDark ? "#F8FAFC" : "#0F172A";
    ctx.font = "700 13.5px ui-monospace, Consolas, monospace";
    var topPillLabel = isExam
      ? "OFFICIAL ROLE CERTIFICATION  \u00b7  PROCTORED EXAM"
      : "CERTIFICATE OF COMPLETION";
    ctx.fillText(topPillLabel, 96 + (isExam ? 220 : 170), 89);

    // Top-right wordmark
    drawBrandMarkTopRight(W - 96, 89, isDark);

    // Left Column Content (Bold Gradient Track Title Lockup)
    ctx.textAlign = "left";
    ctx.textBaseline = "alphabetic";
    var badgeGrad = ctx.createLinearGradient(96, 200, 420, 260);
    badgeGrad.addColorStop(0, certData.accent || "#F43F5E");
    badgeGrad.addColorStop(1, certData.accent2 || "#38BDF8");
    ctx.fillStyle = badgeGrad;
    ctx.font = "900 54px ui-monospace, Consolas, sans-serif";
    ctx.fillText(certData.trackBadge || "BAM-VAPT", 96, 248);

    ctx.fillStyle = textMuted;
    ctx.font = "700 15.5px ui-monospace, Consolas, monospace";
    ctx.fillText(
      (isExam ? "DECLARED ROLE  //  " : "COURSE / TRACK  //  ") +
        (certData.roleDeclared || certData.trackTitle).toUpperCase(),
      96, 282, 820
    );

    ctx.fillStyle = accent;
    ctx.font = "700 12.5px ui-monospace, Consolas, monospace";
    ctx.fillText(
      isExam ? "THIS OFFICIAL INDUSTRY CREDENTIAL CERTIFIES THAT" : "THIS CREDENTIAL IS PROUDLY AWARDED TO",
      96, 326, 820
    );

    ctx.fillStyle = textMain;
    ctx.font = "800 62px system-ui, -apple-system, sans-serif";
    ctx.fillText(certData.fullName, 96, 386, 820);

    ctx.fillStyle = textMuted;
    ctx.font = "500 20px system-ui, -apple-system, sans-serif";
    ctx.fillText(
      isExam
        ? ("has passed the 60-minute proctored practical assessment (" + certData.score + "%) as")
        : ("for successfully completing all " + certData.solved + " / " + certData.totalActive + " hands-on practical modules in"),
      96, 438, 820
    );
    ctx.fillStyle = isDark ? "#E2E8F0" : "#1E293B";
    ctx.font = "700 21px system-ui, -apple-system, sans-serif";
    ctx.fillText(
      isExam
        ? (certData.trackTitle + " \u2014 BE A MASTERMIND Examining Board")
        : (certData.trackTitle + " \u2014 BE A MASTERMIND Cybersecurity Academy"),
      96, 470, 820
    );
    ctx.fillStyle = isExam ? accent : textMuted;
    ctx.font = "600 14.5px ui-monospace, Consolas, monospace";
    ctx.fillText(
      isExam
        ? ((certData.proctoredBadge || "PROCTORED // FULLSCREEN + CAMERA VERIFIED") + "  \u00b7  SCORE: " + certData.score + "%")
        : ("VERIFIED SCORE: " + certData.score + " / " + certData.maxScore + " PTS  \u00b7  BE A MASTERMIND ACADEMY"),
      96, 502, 820
    );

    // Clean subtle domain pills below text
    var pills = (certData.categories || []).slice(0, 4);
    var px = 96;
    pills.forEach(function (cat) {
      var lbl = cat.length > 22 ? cat.slice(0, 20) + "\u2026" : cat;
      ctx.font = "600 13px ui-monospace, Consolas, monospace";
      var pw = Math.max(130, ctx.measureText(lbl).width + 32);
      if (px + pw > 910) return;
      roundRect(ctx, px, 536, pw, 34, 17);
      ctx.fillStyle = isDark ? "rgba(255,255,255,0.04)" : "rgba(15,23,42,0.05)";
      ctx.fill();
      ctx.lineWidth = 1;
      ctx.strokeStyle = hairline;
      ctx.stroke();

      ctx.fillStyle = textMuted;
      ctx.textAlign = "center";
      ctx.textBaseline = "middle";
      ctx.fillText(lbl, px + pw / 2, 553);
      px += pw + 10;
    });

    // Right Centerpiece Crest Emblem
    drawCrest(1225, 445, isDark);

    // Bottom-left: Optical Code-128B Barcode + Credential Metadata
    if (certData.isPreview) {
      roundRect(ctx, 96, 725, 360, 56, 8);
      ctx.fillStyle = isDark ? "rgba(255,255,255,0.05)" : "rgba(15,23,42,0.06)";
      ctx.fill();
      ctx.strokeStyle = hairline;
      ctx.lineWidth = 1.5;
      ctx.stroke();
      ctx.textAlign = "center";
      ctx.textBaseline = "middle";
      ctx.fillStyle = textMuted;
      ctx.font = "700 13px ui-monospace, Consolas, monospace";
      ctx.fillText("BARCODE LOCKED UNTIL 100% COMPLETION", 96 + 180, 753);
    } else {
      drawBarcode(96, 725, 360, 56, certData.barcodeBits, isDark);
    }

    ctx.textAlign = "left";
    ctx.textBaseline = "alphabetic";
    ctx.fillStyle = textMuted;
    ctx.font = "600 14px ui-monospace, Consolas, monospace";
    ctx.fillText("ID: " + certData.certCode, 96, 815);
    ctx.fillText("ISSUED: " + certData.issued + " UTC", 96, 840);
    ctx.fillText("SCOPE: " + certData.scope, 96, 865);
    ctx.fillStyle = accent;
    ctx.fillText("SIG: HMAC-SHA256-" + (certData.sigHmac || ""), 96, 890);

    // Bottom-right: Signature + Genuine Scannable QR Code
    ctx.textAlign = "right";
    ctx.fillStyle = textMain;
    ctx.font = "italic 700 34px Georgia, 'Times New Roman', serif";
    ctx.fillText("Arnab Halder", W - 260, 822);

    ctx.beginPath();
    ctx.moveTo(W - 490, 838);
    ctx.lineTo(W - 255, 838);
    ctx.lineWidth = 1.2;
    ctx.strokeStyle = hairline;
    ctx.stroke();

    ctx.fillStyle = textMuted;
    ctx.font = "600 13.5px system-ui, sans-serif";
    ctx.fillText("Arnab Halder \u2014 Founder, BE A MASTERMIND", W - 260, 865);
    ctx.font = "500 12px ui-monospace, Consolas, monospace";
    ctx.fillText(certData.isPreview ? "Preview Mode (Not Yet Issued)" : ("Verify: /verify/" + certData.certCode), W - 260, 890);

    // Scannable QR Block bottom-right
    if (certData.isPreview) {
      roundRect(ctx, W - 220, 746, 134, 134, 10);
      ctx.fillStyle = isDark ? "rgba(255,255,255,0.05)" : "rgba(15,23,42,0.06)";
      ctx.fill();
      ctx.strokeStyle = hairline;
      ctx.stroke();
      ctx.textAlign = "center";
      ctx.textBaseline = "middle";
      ctx.fillStyle = textMuted;
      ctx.font = "700 11px ui-monospace, Consolas, monospace";
      ctx.fillText("QR AT 100%", W - 153, 813);

      // Subtle diagonal Sample Preview watermark
      ctx.save();
      ctx.translate(W / 2, H / 2);
      ctx.rotate(-0.26);
      ctx.textAlign = "center";
      ctx.textBaseline = "middle";
      ctx.fillStyle = isDark ? "rgba(248,250,252,0.075)" : "rgba(15,23,42,0.075)";
      ctx.font = "900 72px ui-monospace, Consolas, sans-serif";
      ctx.fillText("SAMPLE PREVIEW", 0, 0);
      ctx.restore();
    } else {
      drawQR(W - 210, 756, 114, certData.qrMatrix);
    }
  }

  if (certData.badgeUrl) {
    var bImg = new Image();
    bImg.onload = function () { badgeImg = bImg; drawCertificate(); };
    bImg.src = certData.badgeUrl;
  }
  if (certData.brandUrl) {
    var mImg = new Image();
    mImg.onload = function () { brandImg = mImg; drawCertificate(); };
    mImg.src = certData.brandUrl;
  }
  if (certData.customBgUrl) {
    var img = new Image();
    img.onload = function () { customBgImg = img; drawCertificate(); };
    img.src = certData.customBgUrl;
  }
  drawCertificate();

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
      a.download = "BE-A-MASTERMIND-" + certData.certCode + ".png";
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
