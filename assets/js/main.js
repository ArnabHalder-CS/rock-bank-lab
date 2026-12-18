/* ==========================================================================
   BE A MASTERMIND (ROCK BANK LAB) — Interactive Logic
   Handles tier filtering, keyword search, orbital selector, modal dialogs,
   any-device cloud showcase cards, feedback submission, and mobile drawer.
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
    smartphone: '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><rect x="5" y="2" width="14" height="20" rx="2"/><line x1="12" y1="18" x2="12.01" y2="18"/></svg>',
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
        title: "Multi-Range Lab Workflows",
        sub: "ROCK Bank, CartKart E-Commerce, NexusCorp SSO/APIs & SOC Blue Team."
      },
      "02": {
        tag: "MODULE 02",
        title: "Live Attack & Defense Investigation",
        sub: "Inspect HTTP traffic, GraphQL, SSTI, DMARC headers & authorization in isolated ranges."
      },
      "03": {
        tag: "MODULE 03",
        title: "62 Progressive Academy Modules",
        sub: "Advance across Red Team & SOC Blue Team tracks with live verification."
      },
      "04": {
        tag: "MODULE 04",
        title: "Credentials & Proctored Exams",
        sub: "Earn Book Completion Certs and proctored BAM-CPT / BAM-CSOC role credentials."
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

    const totalCatalogCount = data.tiers.reduce((acc, t) => acc + t.items.length, 0);
    if (countEl) {
      countEl.textContent = `${visibleTotal} / ${totalCatalogCount} shown`;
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
     Slide 5 — Any-Device Cloud Showcase (100% Online, Zero Install)
     ------------------------------------------------------------------------ */
  function renderEnvironments() {
    const list = document.getElementById("env-list");
    if (!list) return;
    list.innerHTML = "";

    data.environments.forEach((env) => {
      const row = el("article", "env-row" + (env.recommended ? " env-row--recommended" : ""));

      const iconWrap = el("div", "env-icon");
      iconWrap.innerHTML = ICONS[env.icon] || ICONS.monitor;

      const body = el("div", "env-body");
      const titleLine = el("div", "env-title-line");
      const h3 = el("h3", "", env.name);
      const badgeClass = env.recommended ? "env-badge env-badge--verified" : "env-badge env-badge--accent";
      titleLine.append(h3, el("span", badgeClass, env.label));

      const desc = el("p", "env-desc", env.description);

      const specs = el("div", "env-specs");
      specs.innerHTML =
        `<span><strong>Supported:</strong> ${env.platform}</span>` +
        `<span><strong>Needs:</strong> ${env.requirements}</span>` +
        `<span><strong>Edition:</strong> ${env.version}</span>`;

      body.append(titleLine, desc, specs);

      const actions = el("div", "env-actions");
      const launchBtn = el("a", env.recommended ? "btn btn--primary btn--sm" : "btn btn--outline-crimson btn--sm", "Launch in Browser →");
      launchBtn.href = env.launchUrl || "https://rockbank-academy.onrender.com/";
      launchBtn.target = "_blank";
      launchBtn.rel = "noopener";
      actions.appendChild(launchBtn);

      row.append(iconWrap, body, actions);
      list.appendChild(row);
    });
  }

  /* ------------------------------------------------------------------------
     Slide 7 — Cloud Guides & Resources
     ------------------------------------------------------------------------ */
  function renderDocumentation() {
    const shelf = document.getElementById("docs-grid");
    if (!shelf) return;
    shelf.innerHTML = "";

    data.docs.forEach((doc) => {
      const shortTag = doc.type.slice(0, 3);
      const item = el("article", "doc-item");

      const top = el("div");
      const head = el("div", "doc-item__head");
      const badgeWrap = el("div", "doc-item__badge-wrap");
      badgeWrap.append(
        el("span", "doc-circle", shortTag),
        el("span", "doc-card__type", doc.type)
      );

      const chip = el("span", "status-chip status-chip--available", "Live Online");
      head.append(badgeWrap, chip);
      top.append(head, el("h3", "", doc.title), el("p", "", doc.desc));

      const actionNode = el("a", "btn btn--outline-crimson btn--sm doc-card__action", doc.ctaLabel || "Open ↗");
      actionNode.href = doc.href || "#top";
      if (doc.external) {
        actionNode.target = "_blank";
        actionNode.rel = "noopener";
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

  /* ------------------------------------------------------------------------
     Visitor Rating & Live Community Reviews (Platform DB + FormSubmit)
     ------------------------------------------------------------------------ */
  const ACADEMY_ORIGIN =
    window.location.hostname === "127.0.0.1" || window.location.hostname === "localhost"
      ? "http://127.0.0.1:5001"
      : "https://rockbank-academy.onrender.com";

  function updateAggregateSchema(avgRating, totalReviews) {
    if (!totalReviews || totalReviews < 1) return;
    let node = document.getElementById("dynamic-aggregate-rating-ld");
    if (!node) {
      node = document.createElement("script");
      node.id = "dynamic-aggregate-rating-ld";
      node.type = "application/ld+json";
      document.head.appendChild(node);
    }
    node.textContent = JSON.stringify({
      "@context": "https://schema.org",
      "@type": "SoftwareApplication",
      "name": "BE A MASTERMIND — ROCK BANK LAB",
      "url": "https://be-a-mastermind.onrender.com/",
      "aggregateRating": {
        "@type": "AggregateRating",
        "ratingValue": String(avgRating),
        "ratingCount": String(totalReviews),
        "bestRating": "5",
        "worstRating": "1"
      }
    });
  }

  function renderLiveReviews(payload) {
    const avgEl = document.getElementById("reviews-avg-num");
    const countEl = document.getElementById("reviews-count-text");
    const listEl = document.getElementById("live-reviews-list");
    if (!payload || !listEl) return;

    const total = Number(payload.total_reviews || 0);
    const avg = Number(payload.average_rating || 0);
    if (avgEl) avgEl.textContent = total > 0 ? avg.toFixed(1) : "5.0";
    if (countEl) {
      countEl.textContent =
        total > 0
          ? `${total} verified review${total === 1 ? "" : "s"} · Live Student Feedback`
          : "Be the first student to leave a verified review below!";
    }

    if (total > 0) updateAggregateSchema(avg.toFixed(1), total);

    listEl.innerHTML = "";
    const reviews = Array.isArray(payload.reviews) ? payload.reviews.slice(0, 6) : [];
    reviews.forEach((rv) => {
      const card = document.createElement("article");
      card.className = "review-card";

      const head = document.createElement("div");
      head.className = "review-card__head";

      const authorWrap = document.createElement("div");
      const nameEl = document.createElement("strong");
      nameEl.className = "review-card__name";
      nameEl.textContent = rv.author_name || "Anonymous Student";
      const roleEl = document.createElement("div");
      roleEl.className = "review-card__role";
      roleEl.textContent = rv.role_label || "Academy Learner";
      authorWrap.appendChild(nameEl);
      authorWrap.appendChild(roleEl);

      const starsEl = document.createElement("span");
      starsEl.className = "review-card__stars";
      const n = Math.max(1, Math.min(5, Number(rv.rating || 5)));
      starsEl.textContent = "★".repeat(n) + "☆".repeat(5 - n);

      head.appendChild(authorWrap);
      head.appendChild(starsEl);

      const bodyEl = document.createElement("p");
      bodyEl.className = "review-card__body";
      bodyEl.textContent = rv.review_text || "";

      card.appendChild(head);
      card.appendChild(bodyEl);
      listEl.appendChild(card);
    });
  }

  async function loadPublicReviews() {
    const listEl = document.getElementById("live-reviews-list");
    if (!listEl) return;
    try {
      const r = await fetch(`${ACADEMY_ORIGIN}/api/public-reviews`, { method: "GET" });
      if (!r.ok) throw new Error("unavailable");
      const data = await r.json();
      renderLiveReviews(data);
    } catch (_) {
      const countEl = document.getElementById("reviews-count-text");
      if (countEl) countEl.textContent = "Submit a rating & review below to share your feedback.";
    }
  }

  function setupShareControls() {
    const copyBtn = document.getElementById("copy-share-link-btn");
    if (!copyBtn) return;
    copyBtn.addEventListener("click", () => {
      const url = copyBtn.getAttribute("data-copy-share") || window.location.href;
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(url).then(() => {
          const prev = copyBtn.textContent;
          copyBtn.textContent = "Copied!";
          setTimeout(() => { copyBtn.textContent = prev; }, 1600);
        });
      }
    });
  }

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

      const reviewPayload = {
        rating: selectedRating,
        name: (formData.get("name") || "").toString().trim() || "Anonymous Visitor",
        message: (formData.get("message") || "").toString().trim()
      };

      const mailPayload = {
        rating: formData.get("rating"),
        name: reviewPayload.name,
        email: formData.get("email") || "Not provided",
        message: reviewPayload.message,
        _subject: formData.get("_subject"),
        _template: "table"
      };
      if (formData.get("email")) {
        mailPayload._replyto = formData.get("email");
      }

      try {
        const apiResp = await fetch(`${ACADEMY_ORIGIN}/api/public-reviews`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(reviewPayload)
        });
        const apiData = await apiResp.json().catch(() => ({}));
        if (!apiResp.ok || !apiData.ok) {
          throw new Error(apiData.error || "Could not save review.");
        }

        // Fire non-blocking FormSubmit notification copy to founder email
        fetch("https://formsubmit.co/ajax/beamastermind.l4b@gmail.com", {
          method: "POST",
          headers: { "Content-Type": "application/json", "Accept": "application/json" },
          body: JSON.stringify(mailPayload)
        }).catch(() => {});

        statusBox.hidden = false;
        statusBox.classList.add("feedback-status--ok");
        statusBox.textContent = "Thank you! Your rating and review are now live on the page.";
        form.reset();
        selectedRating = 5;
        if (ratingInput) ratingInput.value = "5 / 5 Stars";
        paintStars(5);
        loadPublicReviews();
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

  document.addEventListener("DOMContentLoaded", () => {
    setupOrbitalDiagram();
    renderObjectives();
    setupObjectiveControls();
    renderEnvironments();
    renderDocumentation();
    loadPublicReviews();
    setupShareControls();
    setupFeedbackForm();
    setupModal();
    setupNavigation();
    setupReveal();
  });
})();
