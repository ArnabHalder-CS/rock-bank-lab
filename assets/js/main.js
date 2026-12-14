/* ==========================================================================
   BE A MASTERMIND (ROCK BANK LAB) — Interactive Logic
   Preserves manifest loading, SHA-256 verification, tier filtering,
   keyword search, orbital selector, modal dialogs, and mobile drawer.
   ========================================================================== */

(function () {
  "use strict";

  const data = window.ROCK_BANK_DATA;
  if (!data) return;

  const ICONS = {
    box: '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><path d="M21 8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16Z"/><path d="m3.3 7 8.7 5 8.7-5"/><path d="M12 22V12"/></svg>',
    terminal: '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/></svg>',
    layers: '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><polygon points="12 2 2 7 12 12 22 7 12 2"/><polyline points="2 17 12 22 22 17"/><polyline points="2 12 12 17 22 12"/></svg>',
    monitor: '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><rect x="2" y="3" width="20" height="14" rx="2"/><line x1="8" y1="21" x2="16" y2="21"/><line x1="12" y1="17" x2="12" y2="21"/></svg>',
    cpu: '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><rect x="4" y="4" width="16" height="16" rx="2"/><rect x="9" y="9" width="6" height="6"/><path d="M9 1v3M15 1v3M9 20v3M15 20v3M20 9h3M20 14h3M1 9h3M1 14h3"/></svg>',
    book: '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><path d="M4 19.5v-15A2.5 2.5 0 0 1 6.5 2H20v20H6.5a2.5 2.5 0 0 1 0-5H20"/></svg>'
  };

  let activeTier = "all";
  let searchQuery = "";

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (typeof text === "string") node.textContent = text;
    return node;
  }

  /* ------------------------------------------------------------------------
     Slide 2 Interactive Orbital Diagram
     ------------------------------------------------------------------------ */
  function setupOrbitalDiagram() {
    const nodes = document.querySelectorAll("[data-orbital-node]");
    const streamItems = document.querySelectorAll("[data-orbital-item]");
    const tagEl = document.getElementById("orbital-hub-tag");
    const titleEl = document.getElementById("orbital-hub-title");
    const subEl = document.getElementById("orbital-hub-sub");
    if (!nodes.length || !tagEl || !titleEl || !subEl) return;

    const details = {
      "01": {
        tag: "MODULE 01",
        title: "Realistic Banking Workflows",
        sub: "Transfers, statements, card disputes, cashback, support & onboarding."
      },
      "02": {
        tag: "MODULE 02",
        title: "Live Attack Investigation",
        sub: "Inspect HTTP traffic, cookies, tokens & authorization in an isolated target."
      },
      "03": {
        tag: "MODULE 03",
        title: "20 Progressive Challenges",
        sub: "Advance from Foundation through Expert tiers with flag verification."
      },
      "04": {
        tag: "MODULE 04",
        title: "Engineering Remediation",
        sub: "Unlock root-cause analysis and defensive code guidance per objective."
      }
    };

    function activate(id) {
      const info = details[id] || details["01"];
      tagEl.textContent = info.tag;
      titleEl.textContent = info.title;
      subEl.textContent = info.sub;

      nodes.forEach((n) => n.classList.toggle("is-active", n.dataset.orbitalNode === id));
      streamItems.forEach((s) => s.classList.toggle("is-active", s.dataset.orbitalItem === id));
    }

    nodes.forEach((n) => {
      n.addEventListener("click", () => activate(n.dataset.orbitalNode));
    });
    streamItems.forEach((s) => {
      s.addEventListener("click", () => activate(s.dataset.orbitalItem));
    });

    activate("01");
  }

  /* ------------------------------------------------------------------------
     Slide 3 — 20 Learning Objectives (Hairline Security Ledger)
     ------------------------------------------------------------------------ */
  function renderObjectives() {
    const container = document.getElementById("objectives-container");
    const countEl = document.getElementById("objectives-count");
    if (!container) return;
    container.innerHTML = "";

    const q = searchQuery.trim().toLowerCase();
    let visibleTotal = 0;

    data.tiers.forEach((tier) => {
      if (activeTier !== "all" && activeTier !== tier.id) return;

      const filteredItems = tier.items.filter((item) => {
        if (!q) return true;
        return (
          item.num.toLowerCase().includes(q) ||
          item.name.toLowerCase().includes(q) ||
          item.desc.toLowerCase().includes(q) ||
          tier.label.toLowerCase().includes(q)
        );
      });

      if (!filteredItems.length) return;
      visibleTotal += filteredItems.length;

      const group = el("div", "tier-group");
      group.dataset.tier = tier.id;

      const header = el("div", "tier-header");
      const title = el("h3", "tier-header__title");
      title.appendChild(el("span", "tier-dot " + tier.dotClass));
      title.appendChild(document.createTextNode(tier.label.toUpperCase()));

      const range = el("span", "tier-header__range", tier.range);
      header.append(title, range);
      group.appendChild(header);

      const ledger = el("div", "objectives-ledger");
      filteredItems.forEach((item) => {
        const row = el("article", "objective-row");

        const medallion = el("span", "objective-medallion", item.num);
        const body = el("div", "objective-row__body");
        body.append(
          el("h4", "objective-row__title", item.name),
          el("p", "objective-row__desc", item.desc)
        );
        const badge = el("span", "objective-tier " + tier.badgeClass, tier.label);

        row.append(medallion, body, badge);
        ledger.appendChild(row);
      });

      group.appendChild(ledger);
      container.appendChild(group);
    });

    if (countEl) {
      countEl.textContent = `${visibleTotal} / 20 shown`;
    }

    if (visibleTotal === 0) {
      const empty = el("div", "objectives-empty");
      empty.appendChild(
        el("p", "", "No learning objectives match the current tier and keyword filter.")
      );
      const resetBtn = el("button", "btn btn--outline-crimson btn--sm", "Reset Filters");
      resetBtn.type = "button";
      resetBtn.addEventListener("click", () => {
        activeTier = "all";
        searchQuery = "";
        const searchInput = document.getElementById("objectives-search");
        if (searchInput) searchInput.value = "";
        document.querySelectorAll("[data-tier-filter]").forEach((b) => {
          const isAll = b.dataset.tierFilter === "all";
          b.classList.toggle("is-active", isAll);
          b.setAttribute("aria-pressed", isAll ? "true" : "false");
        });
        renderObjectives();
      });
      empty.appendChild(resetBtn);
      container.appendChild(empty);
    }
  }

  function setupObjectiveControls() {
    const buttons = document.querySelectorAll("[data-tier-filter]");
    buttons.forEach((btn) => {
      btn.addEventListener("click", () => {
        buttons.forEach((b) => {
          b.classList.remove("is-active");
          b.setAttribute("aria-pressed", "false");
        });
        btn.classList.add("is-active");
        btn.setAttribute("aria-pressed", "true");
        activeTier = btn.dataset.tierFilter || "all";
        renderObjectives();
      });
    });

    const searchInput = document.getElementById("objectives-search");
    if (searchInput) {
      searchInput.addEventListener("input", () => {
        searchQuery = searchInput.value || "";
        renderObjectives();
      });
    }
  }

  /* ------------------------------------------------------------------------
     SHA-256 Verification Modal Helper
     ------------------------------------------------------------------------ */
  function showChecksumModal(m, manifest) {
    openStatusModal({
      eyebrow: "VERIFIED RELEASE CHECKSUM",
      title: m.asset_name,
      body:
        "Verify the cryptographic integrity of your downloaded archive before extracting and running install_windows.bat.",
      meta:
        `Version: ${manifest.version} (${manifest.release_date})\n` +
        `File Size: ${m.size_human} (${m.size_bytes} bytes)\n` +
        `SHA-256:\n${m.sha256}\n\n` +
        `PowerShell check:\nGet-FileHash .\\${m.asset_name} -Algorithm SHA256`
    });
  }

  /* ------------------------------------------------------------------------
     Slide 5 — Environment & Download Centre (manifest-driven)
     ------------------------------------------------------------------------ */
  function renderEnvironments(manifest) {
    const spotlightDl = document.getElementById("spotlight-download");
    const spotlightSha = document.getElementById("spotlight-sha");
    const spotlightGuide = document.getElementById("spotlight-guide");
    const spotlightMeta = document.getElementById("spotlight-meta");

    const winMeta = manifest && manifest.platforms && manifest.platforms.windows;
    if (winMeta && winMeta.available && winMeta.verified && winMeta.download_url) {
      if (spotlightDl) {
        spotlightDl.href = winMeta.download_url;
        spotlightDl.setAttribute("download", winMeta.asset_name || "");
        spotlightDl.textContent = `Download Windows v${manifest.version} (${winMeta.size_human}) ↓`;
      }
      if (spotlightSha) {
        spotlightSha.hidden = false;
        spotlightSha.onclick = () => showChecksumModal(winMeta, manifest);
      }
      if (spotlightGuide && winMeta.guide_url) {
        spotlightGuide.href = winMeta.guide_url;
      }
      if (spotlightMeta) {
        spotlightMeta.textContent = `Verified Release v${manifest.version} · ${winMeta.size_human} · SHA-256 Published`;
      }
    }

    const list = document.getElementById("env-list");
    if (!list) return;
    list.innerHTML = "";

    const platforms = (manifest && manifest.platforms) || {};

    data.environments.forEach((env) => {
      const m = env.manifestKey ? platforms[env.manifestKey] : null;
      const isAvailable = Boolean(m && m.available && m.download_url);
      const isVerified = Boolean(isAvailable && m.verified);
      const displayLabel = m && m.status_label ? m.status_label : env.label;
      const displayVersion = m && manifest ? `v${manifest.version}` : env.version;
      const displaySize = m && m.size_human ? m.size_human : env.size;
      const guideUrl = m && m.guide_url ? m.guide_url : null;

      const row = el("article", "env-row" + (env.recommended ? " env-row--recommended" : ""));

      const iconWrap = el("div", "env-icon");
      iconWrap.innerHTML = ICONS[env.icon] || ICONS.box;

      const body = el("div", "env-body");
      const titleLine = el("div", "env-title-line");
      const h3 = el("h3", "", env.name);
      const badgeClass = isVerified
        ? "env-badge env-badge--verified"
        : isAvailable || env.recommended
          ? "env-badge env-badge--accent"
          : "env-badge";
      titleLine.append(h3, el("span", badgeClass, displayLabel));

      const desc = el("p", "env-desc", env.description);

      const specs = el("div", "env-specs");
      let specsHtml =
        `<span><strong>Platform:</strong> ${env.platform}</span>` +
        `<span><strong>Requirements:</strong> ${env.requirements}</span>` +
        `<span><strong>Version:</strong> ${displayVersion}</span>` +
        `<span><strong>Size:</strong> ${displaySize}</span>`;
      if (isAvailable && m.sha256) {
        specsHtml += `<span><strong>SHA-256:</strong> ${m.sha256.slice(0, 16)}…</span>`;
      }
      specs.innerHTML = specsHtml;

      body.append(titleLine, desc, specs);

      const actions = el("div", "env-actions");
      if (env.status === "scroll_docs") {
        const docsBtn = el("a", "btn btn--outline-crimson btn--sm", "Browse Docs ↓");
        docsBtn.href = "#documentation";
        actions.appendChild(docsBtn);
      } else if (isAvailable) {
        const btnCls = isVerified ? "btn btn--primary btn--sm" : "btn btn--outline-crimson btn--sm";
        const dlLink = el("a", btnCls, `Download (${displaySize}) ↓`);
        dlLink.href = m.download_url;
        dlLink.setAttribute("download", m.asset_name || "");

        const shaBtn = el("button", "env-guide-link", "Verify SHA-256");
        shaBtn.type = "button";
        shaBtn.addEventListener("click", () => showChecksumModal(m, manifest));

        actions.append(dlLink, shaBtn);

        if (guideUrl) {
          const guideLink = el("a", "env-guide-link", "Setup Guide PDF ↗");
          guideLink.href = guideUrl;
          guideLink.target = "_blank";
          guideLink.rel = "noopener";
          actions.appendChild(guideLink);
        }
      } else {
        const pendingLabel =
          m && m.status === "pending_verification" ? "Pending Verification" : "Coming Soon";
        const dlBtn = el("button", "btn btn--secondary btn--sm", pendingLabel);
        dlBtn.type = "button";
        dlBtn.addEventListener("click", () => {
          openStatusModal({
            eyebrow: "PACKAGE STATUS — NOT YET PUBLISHED FOR DOWNLOAD",
            title: env.name,
            body:
              "Only packages that have been built AND verified end-to-end are published for direct download. Use the verified Windows package or inspect the setup guide below for current status.",
            meta:
              `Environment: ${env.name}\n` +
              `Status: ${displayLabel}\n` +
              `Supported Platform: ${env.platform}\n` +
              `Requirements: ${env.requirements}`
          });
        });

        if (guideUrl) {
          const guideLink = el("a", "env-guide-link", "Setup Guide PDF ↗");
          guideLink.href = guideUrl;
          guideLink.target = "_blank";
          guideLink.rel = "noopener";
          actions.append(dlBtn, guideLink);
        } else {
          const guideBtn = el("button", "env-guide-link", "Installation Info");
          guideBtn.type = "button";
          guideBtn.addEventListener("click", () => {
            openStatusModal({
              eyebrow: "INSTALLATION GUIDANCE",
              title: env.guideTitle,
              body: env.guideSummary,
              meta:
                `Supported Platform: ${env.platform}\n` +
                `Requirements: ${env.requirements}\n` +
                `Package Status: ${displayLabel}`
            });
          });
          actions.append(dlBtn, guideBtn);
        }
      }

      row.append(iconWrap, body, actions);
      list.appendChild(row);
    });
  }

  /* ------------------------------------------------------------------------
     Slide 7 — Documentation Centre (Hairline Shelf with Circular Medallions)
     ------------------------------------------------------------------------ */
  function renderDocumentation(manifest) {
    const shelf = document.getElementById("docs-grid");
    if (!shelf) return;
    shelf.innerHTML = "";

    const docsMap = (manifest && manifest.documentation) || {};

    data.docs.forEach((doc) => {
      const m = doc.manifestKey ? docsMap[doc.manifestKey] : null;
      const isAvailable = Boolean(
        (m && m.verified && m.download_url) || (doc.status === "available" && doc.href)
      );
      const href = m && m.download_url ? m.download_url : doc.href;
      const sizeSuffix = m && m.size_human ? ` (${m.size_human})` : "";
      const shortTag = doc.type.startsWith("PDF")
        ? "PDF"
        : doc.type === "CHANGELOG"
          ? "LOG"
          : doc.type === "INTEGRITY"
            ? "SHA"
            : doc.type.slice(0, 3);

      const item = el("article", "doc-item");

      const top = el("div");
      const head = el("div", "doc-item__head");
      const badgeWrap = el("div", "doc-item__badge-wrap");
      badgeWrap.append(
        el("span", "doc-circle", shortTag),
        el("span", "doc-card__type", doc.type)
      );

      const chip = el(
        "span",
        "status-chip" + (isAvailable ? " status-chip--available" : ""),
        isAvailable ? "Verified" : "Coming Soon"
      );
      head.append(badgeWrap, chip);

      top.append(head, el("h3", "", doc.title), el("p", "", doc.desc));

      let actionNode;
      if (isAvailable && href) {
        const isPdf = href.endsWith(".pdf");
        const label = doc.ctaLabel || (isPdf ? `Download PDF${sizeSuffix} ↓` : `Open / Download${sizeSuffix} ↗`);
        actionNode = el("a", "btn btn--outline-crimson btn--sm doc-card__action", label);
        actionNode.href = href;
        if (isPdf) {
          actionNode.setAttribute("download", "");
        } else if (href.endsWith(".txt")) {
          actionNode.target = "_blank";
          actionNode.rel = "noopener";
        }
      } else {
        actionNode = el("button", "btn btn--secondary btn--sm doc-card__action", "Coming Soon");
        actionNode.type = "button";
        actionNode.addEventListener("click", () => {
          openStatusModal({
            eyebrow: "DOCUMENTATION STATUS",
            title: doc.title,
            body:
              "This reference document has not been published yet. It will become downloadable once the corresponding package is built and verified.",
            meta:
              `Resource: ${doc.title}\n` +
              `Category: ${doc.type}\n` +
              `Status: Coming Soon (Pending Verified Build)`
          });
        });
      }

      item.append(top, actionNode);
      shelf.appendChild(item);
    });
  }

  /* ------------------------------------------------------------------------
     Accessible Modal Dialog
     ------------------------------------------------------------------------ */
  let lastTrigger = null;

  function openStatusModal({ eyebrow, title, body, meta }) {
    const backdrop = document.getElementById("status-modal");
    if (!backdrop) return;

    lastTrigger = document.activeElement;
    document.getElementById("modal-eyebrow").textContent = eyebrow;
    document.getElementById("modal-title").textContent = title;
    document.getElementById("modal-body").textContent = body;
    document.getElementById("modal-meta").textContent = meta;

    backdrop.classList.add("is-open");
    backdrop.setAttribute("aria-hidden", "false");
    document.body.style.overflow = "hidden";

    const closeBtn = document.getElementById("modal-close");
    if (closeBtn) closeBtn.focus();
  }

  function closeStatusModal() {
    const backdrop = document.getElementById("status-modal");
    if (!backdrop || !backdrop.classList.contains("is-open")) return;

    backdrop.classList.remove("is-open");
    backdrop.setAttribute("aria-hidden", "true");
    document.body.style.overflow = "";

    if (lastTrigger && typeof lastTrigger.focus === "function") {
      lastTrigger.focus();
    }
  }

  function setupModal() {
    const backdrop = document.getElementById("status-modal");
    const closeBtn = document.getElementById("modal-close");
    const okBtn = document.getElementById("modal-ok");
    if (!backdrop) return;

    if (closeBtn) closeBtn.addEventListener("click", closeStatusModal);
    if (okBtn) okBtn.addEventListener("click", closeStatusModal);

    backdrop.addEventListener("click", (e) => {
      if (e.target === backdrop) closeStatusModal();
    });

    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") closeStatusModal();
    });
  }

  /* ------------------------------------------------------------------------
     Mobile Navigation Drawer & Active Scrollspy
     ------------------------------------------------------------------------ */
  function setupNavigation() {
    const toggle = document.getElementById("nav-toggle");
    const drawer = document.getElementById("mobile-drawer");
    if (toggle && drawer) {
      const setOpen = (open) => {
        drawer.classList.toggle("is-open", open);
        drawer.setAttribute("aria-hidden", open ? "false" : "true");
        toggle.setAttribute("aria-expanded", open ? "true" : "false");
        document.body.style.overflow = open ? "hidden" : "";
      };

      toggle.addEventListener("click", () => {
        setOpen(!drawer.classList.contains("is-open"));
      });

      drawer.querySelectorAll("a").forEach((link) => {
        link.addEventListener("click", () => setOpen(false));
      });

      document.addEventListener("keydown", (e) => {
        if (e.key === "Escape" && drawer.classList.contains("is-open")) {
          setOpen(false);
          toggle.focus();
        }
      });

      window.addEventListener("resize", () => {
        if (window.innerWidth > 1100 && drawer.classList.contains("is-open")) {
          setOpen(false);
        }
      });
    }

    const navLinks = Array.from(document.querySelectorAll('.nav-links a[href^="#"]'));
    const sections = navLinks
      .map((a) => document.querySelector(a.getAttribute("href")))
      .filter(Boolean);

    if ("IntersectionObserver" in window && sections.length) {
      const spy = new IntersectionObserver(
        (entries) => {
          entries.forEach((entry) => {
            if (!entry.isIntersecting) return;
            const id = "#" + entry.target.id;
            navLinks.forEach((a) => {
              a.classList.toggle("is-active", a.getAttribute("href") === id);
            });
          });
        },
        { rootMargin: "-30% 0px -55% 0px", threshold: 0.01 }
      );
      sections.forEach((sec) => spy.observe(sec));
    }
  }

  /* ------------------------------------------------------------------------
     Scroll Reveal (respects prefers-reduced-motion)
     ------------------------------------------------------------------------ */
  function setupReveal() {
    const targets = document.querySelectorAll(".reveal");
    const prefersReduced =
      window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;

    if (prefersReduced || !("IntersectionObserver" in window)) {
      targets.forEach((elItem) => elItem.classList.add("is-visible"));
      return;
    }

    const observer = new IntersectionObserver(
      (entries, obs) => {
        entries.forEach((entry) => {
          if (entry.isIntersecting) {
            entry.target.classList.add("is-visible");
            obs.unobserve(entry.target);
          }
        });
      },
      { threshold: 0.06, rootMargin: "0px 0px -20px 0px" }
    );

    targets.forEach((elItem) => observer.observe(elItem));
  }

  /* ------------------------------------------------------------------------
     Initialize
     ------------------------------------------------------------------------ */
  const FALLBACK_MANIFEST = {
    version: "2.0.0",
    release_date: "2026-12-12",
    platforms: {
      windows: {
        name: "Windows / Unified Lab Package",
        asset_name: "ROCK-BANK-LAB-v2.0.0-windows.zip",
        download_url: "https://github.com/ArnabHalder-CS/rock-bank-lab/releases/download/v2.0.0/ROCK-BANK-LAB-v2.0.0-windows.zip",
        size_human: "124.9 KB",
        sha256: "28249f904f066b158db46b6da4f30a9324c4677a4882764d36a59dea740c5189",
        available: true,
        verified: true,
        status: "verified",
        status_label: "VERIFIED RELEASE",
        guide_url: "downloads/docs/ROCK-BANK-LAB-v2.0.0-Windows-Setup-Guide.pdf"
      },
      linux: {
        name: "Linux Native Package",
        asset_name: "ROCK-BANK-LAB-v2.0.0-linux.tar.gz",
        download_url: "https://github.com/ArnabHalder-CS/rock-bank-lab/releases/download/v2.0.0/ROCK-BANK-LAB-v2.0.0-linux.tar.gz",
        size_human: "99.0 KB",
        sha256: "0d80d0edede33fb84f47f3903e4eaff7a7b959ccb724458913ee295b89e9e1a1",
        available: true,
        verified: false,
        status: "packaged",
        status_label: "RELEASE ARCHIVE READY",
        guide_url: "downloads/docs/ROCK-BANK-LAB-v2.0.0-Linux-Setup-Guide.pdf"
      },
      docker: {
        name: "Docker / Docker Compose",
        asset_name: "ROCK-BANK-LAB-v2.0.0-docker.zip",
        download_url: "https://github.com/ArnabHalder-CS/rock-bank-lab/releases/download/v2.0.0/ROCK-BANK-LAB-v2.0.0-docker.zip",
        size_human: "125.1 KB",
        sha256: "474e0608af752ef58f277d190fad59f2cb050aa305ca0d327748a5c679008094",
        available: true,
        verified: false,
        status: "packaged",
        status_label: "RELEASE ARCHIVE READY",
        guide_url: "downloads/docs/ROCK-BANK-LAB-v2.0.0-Docker-Setup-Guide.pdf"
      },
      macos: {
        name: "macOS Package",
        asset_name: "ROCK-BANK-LAB-v2.0.0-macos.zip",
        download_url: "https://github.com/ArnabHalder-CS/rock-bank-lab/releases/download/v2.0.0/ROCK-BANK-LAB-v2.0.0-macos.zip",
        size_human: "124.1 KB",
        sha256: "3c23a2ee68daf8cf1c09ee4ba5df2124b97c760eb40062fce9507dca994d471c",
        available: true,
        verified: false,
        status: "packaged",
        status_label: "RELEASE ARCHIVE READY",
        guide_url: "downloads/docs/ROCK-BANK-LAB-v2.0.0-macOS-Setup-Guide.pdf"
      }
    },
    documentation: {
      installation_guide: { download_url: "downloads/docs/ROCK-BANK-LAB-v2.0.0-Installation-Guide.pdf", size_human: "65.5 KB", verified: true },
      windows_guide: { download_url: "downloads/docs/ROCK-BANK-LAB-v2.0.0-Windows-Setup-Guide.pdf", size_human: "75.1 KB", verified: true },
      linux_guide: { download_url: "downloads/docs/ROCK-BANK-LAB-v2.0.0-Linux-Setup-Guide.pdf", size_human: "68.1 KB", verified: true },
      docker_guide: { download_url: "downloads/docs/ROCK-BANK-LAB-v2.0.0-Docker-Setup-Guide.pdf", size_human: "67.0 KB", verified: true },
      macos_guide: { download_url: "downloads/docs/ROCK-BANK-LAB-v2.0.0-macOS-Setup-Guide.pdf", size_human: "78.5 KB", verified: true },
      commands_guide: { download_url: "downloads/docs/ROCK-BANK-LAB-v2.0.0-Commands-Examples.pdf", size_human: "58.7 KB", verified: true },
      troubleshooting_guide: { download_url: "downloads/docs/ROCK-BANK-LAB-v2.0.0-Troubleshooting-Guide.pdf", size_human: "62.8 KB", verified: true },
      checksums: { download_url: "https://github.com/ArnabHalder-CS/rock-bank-lab/releases/download/v2.0.0/SHA256SUMS.txt", size_human: "1.3 KB", verified: true }
    }
  };

  async function loadReleaseManifest() {
    try {
      const resp = await fetch("release.json", { cache: "no-store" });
      if (!resp.ok) return FALLBACK_MANIFEST;
      return await resp.json();
    } catch {
      return FALLBACK_MANIFEST;
    }
  }

  /* ------------------------------------------------------------------------
     Visitor Rating & Review (Play Store style -> FormSubmit)
     ------------------------------------------------------------------------ */
  function setupFeedbackForm() {
    const form = document.getElementById("feedback-form");
    if (!form) return;

    const ratingInput = document.getElementById("feedback-rating-input");
    const ratingText = document.getElementById("feedback-rating-text");
    const starBtns = Array.from(form.querySelectorAll("[data-rating]"));
    const submitBtn = document.getElementById("feedback-submit");
    const statusBox = document.getElementById("feedback-status");

    const RATING_LABELS = {
      1: "1 / 5 · Poor",
      2: "2 / 5 · Needs work",
      3: "3 / 5 · Good",
      4: "4 / 5 · Very good",
      5: "5 / 5 · Loved it"
    };

    let selectedRating = 5;

    function paintStars(val) {
      starBtns.forEach((b) => {
        const starVal = Number(b.getAttribute("data-rating"));
        b.classList.toggle("is-lit", starVal <= val);
        b.setAttribute("aria-pressed", starVal <= selectedRating ? "true" : "false");
      });
      if (ratingText) ratingText.textContent = RATING_LABELS[val] || `${val} / 5`;
    }

    starBtns.forEach((btn) => {
      const val = Number(btn.getAttribute("data-rating")) || 5;
      btn.addEventListener("mouseenter", () => paintStars(val));
      btn.addEventListener("mouseleave", () => paintStars(selectedRating));
      btn.addEventListener("click", () => {
        selectedRating = val;
        if (ratingInput) ratingInput.value = `${val} / 5 Stars`;
        paintStars(selectedRating);
      });
    });

    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      if (!statusBox || !submitBtn) return;

      const formData = new FormData(form);
      if ((formData.get("_honey") || "").toString().trim() !== "") return;

      submitBtn.disabled = true;
      const origLabel = submitBtn.textContent;
      submitBtn.textContent = "Submitting...";
      statusBox.hidden = true;
      statusBox.className = "feedback-status";

      const payload = {
        rating: formData.get("rating"),
        name: formData.get("name") || "Anonymous Visitor",
        email: formData.get("email") || "Not provided",
        message: formData.get("message"),
        _subject: formData.get("_subject"),
        _template: "table"
      };
      if (formData.get("email")) {
        payload._replyto = formData.get("email");
      }

      try {
        const resp = await fetch("https://formsubmit.co/ajax/beamastermind.l4b@gmail.com", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "Accept": "application/json"
          },
          body: JSON.stringify(payload)
        });
        const dataResp = await resp.json().catch(() => ({}));
        if (resp.ok && (dataResp.success === "true" || dataResp.success === true || !dataResp.message)) {
          statusBox.hidden = false;
          statusBox.classList.add("feedback-status--ok");
          statusBox.textContent = "Thank you! Your rating and review have been submitted.";
          form.reset();
          selectedRating = 5;
          if (ratingInput) ratingInput.value = "5 / 5 Stars";
          paintStars(5);
        } else {
          const rawMsg = (dataResp && dataResp.message) || "";
          if (rawMsg.toLowerCase().includes("activation")) {
            throw new Error("Form setup pending confirmation by the site owner.");
          }
          throw new Error(rawMsg || "Submission failed.");
        }
      } catch (err) {
        statusBox.hidden = false;
        statusBox.classList.add("feedback-status--err");
        statusBox.textContent = `Could not submit right now (${err.message}). Please try again shortly.`;
      } finally {
        submitBtn.disabled = false;
        submitBtn.textContent = origLabel;
      }
    });
  }

  document.addEventListener("DOMContentLoaded", async () => {
    setupOrbitalDiagram();
    renderObjectives();
    setupObjectiveControls();
    const manifest = await loadReleaseManifest();
    renderEnvironments(manifest);
    renderDocumentation(manifest);
    setupFeedbackForm();
    setupModal();
    setupNavigation();
    setupReveal();
  });
})();
