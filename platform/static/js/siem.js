(function () {
  var root = document.getElementById("siem-workbench");
  if (!root) return;

  var endpoint = root.getAttribute("data-query-url") || "";
  var csrf = root.getAttribute("data-csrf") || "";
  var form = document.getElementById("spl-query-form");
  var input = document.getElementById("spl-query-input");
  var countEl = document.getElementById("siem-match-count");
  var modeEl = document.getElementById("siem-mode-badge");
  var headEl = document.getElementById("siem-table-head");
  var bodyEl = document.getElementById("siem-table-body");
  var fieldsEl = document.getElementById("siem-fields-list");

  function renderResults(data) {
    if (!data || data.error) return;
    if (countEl) countEl.textContent = String(data.total_matched || 0) + " events";
    if (modeEl) modeEl.textContent = (data.mode || "events").toUpperCase();

    if (headEl && bodyEl) {
      headEl.textContent = "";
      bodyEl.textContent = "";
      var cols = data.columns || [];
      var trHead = document.createElement("tr");
      cols.forEach(function (col) {
        var th = document.createElement("th");
        th.textContent = col;
        trHead.appendChild(th);
      });
      headEl.appendChild(trHead);

      var rows = data.rows || [];
      if (rows.length === 0) {
        var trEmpty = document.createElement("tr");
        var tdEmpty = document.createElement("td");
        tdEmpty.colSpan = Math.max(1, cols.length);
        tdEmpty.className = "muted";
        tdEmpty.textContent = "No events matched your SPL query.";
        trEmpty.appendChild(tdEmpty);
        bodyEl.appendChild(trEmpty);
      } else {
        rows.forEach(function (r) {
          var tr = document.createElement("tr");
          cols.forEach(function (col) {
            var td = document.createElement("td");
            var val = r[col] !== undefined && r[col] !== null ? String(r[col]) : "-";
            td.textContent = val;
            td.style.fontFamily = "var(--mono)";
            td.style.fontSize = "12px";
            tr.appendChild(td);
          });
          bodyEl.appendChild(tr);
        });
      }
    }

    if (fieldsEl && Array.isArray(data.fields)) {
      fieldsEl.textContent = "";
      data.fields.forEach(function (f) {
        var card = document.createElement("div");
        card.style.marginBottom = "10px";
        var title = document.createElement("div");
        title.style.font = "700 12px/1.3 var(--mono)";
        title.style.color = "#38BDF8";
        title.textContent = f.name + " (" + f.unique + ")";
        card.appendChild(title);

        (f.top || []).forEach(function (pair) {
          var btn = document.createElement("button");
          btn.type = "button";
          btn.className = "btn btn-ghost btn-sm";
          btn.style.width = "100%";
          btn.style.justifyContent = "space-between";
          btn.style.marginTop = "4px";
          btn.style.fontSize = "11px";
          btn.style.padding = "4px 8px";
          var valTxt = String(pair[0]);
          btn.textContent = (valTxt.length > 22 ? valTxt.slice(0, 20) + "..." : valTxt) + " (" + pair[1] + ")";
          btn.addEventListener("click", function () {
            if (!input) return;
            var base = (input.value || "*").split("|")[0].trim() || "*";
            input.value = base + " " + f.name + "=" + valTxt;
            runQuery(input.value);
          });
          card.appendChild(btn);
        });
        fieldsEl.appendChild(card);
      });
    }
  }

  function runQuery(q) {
    if (!endpoint) return;
    fetch(endpoint, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-CSRF-Token": csrf,
      },
      body: JSON.stringify({ query: q }),
    })
      .then(function (r) { return r.json(); })
      .then(renderResults)
      .catch(function () {});
  }

  if (form && input) {
    form.addEventListener("submit", function (e) {
      e.preventDefault();
      runQuery(input.value);
    });
  }

  document.querySelectorAll("[data-spl-preset]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var q = btn.getAttribute("data-spl-preset") || "*";
      if (input) input.value = q;
      runQuery(q);
    });
  });
})();
