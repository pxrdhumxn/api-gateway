/* API Gateway — Lightweight Vanilla JS (No external CDNs, safe DOM rendering) */

(function () {
  "use strict";

  function getCookie(name) {
    const cookies = document.cookie ? document.cookie.split(";") : [];
    for (let i = 0; i < cookies.length; i++) {
      const part = cookies[i].trim();
      if (part.startsWith(name + "=")) {
        return decodeURIComponent(part.slice(name.length + 1));
      }
    }
    return "";
  }

  // Mobile sidebar toggle
  const toggleBtn = document.getElementById("sidebarToggle");
  const sidebar = document.getElementById("sidebar");
  if (toggleBtn && sidebar) {
    toggleBtn.addEventListener("click", function () {
      sidebar.classList.toggle("open");
    });
  }

  // Copy buttons (data-copy-target="#selector" or data-copy-text="...")
  document.addEventListener("click", function (ev) {
    const btn = ev.target.closest("[data-copy-target], [data-copy-text]");
    if (!btn) return;
    let text = "";
    const targetSel = btn.getAttribute("data-copy-target");
    if (targetSel) {
      const el = document.querySelector(targetSel);
      text = el ? (el.value !== undefined ? el.value : el.textContent) : "";
    } else {
      text = btn.getAttribute("data-copy-text") || "";
    }
    if (!text) return;
    const orig = btn.textContent;
    const done = function () {
      btn.textContent = "Copied";
      setTimeout(function () { btn.textContent = orig; }, 1400);
    };
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(done).catch(function () {
        btn.textContent = "Copy failed";
        setTimeout(function () { btn.textContent = orig; }, 1400);
      });
    } else {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      try { document.execCommand("copy"); done(); } catch (_) {}
      document.body.removeChild(ta);
    }
  });

  // Overview SVG Traffic Bar Chart
  const chartEl = document.getElementById("trafficChart");
  if (chartEl && chartEl.dataset.summary) {
    try {
      const summary = JSON.parse(chartEl.dataset.summary);
      renderTrafficChart(chartEl, summary.timeseries || []);
    } catch (_) {
      chartEl.textContent = "Chart unavailable.";
    }
  }

  function renderTrafficChart(container, series) {
    if (!series.length) {
      container.innerHTML =
        '<div class="empty-state" style="padding:36px 12px;">' +
        '<h3>No data</h3><p>Send real requests through a configured route to populate traffic charts.</p></div>';
      return;
    }
    const width = 760;
    const height = 220;
    const padL = 42;
    const padR = 16;
    const padT = 16;
    const padB = 34;
    const innerW = width - padL - padR;
    const innerH = height - padT - padB;
    const maxVal = Math.max(1, ...series.map(function (d) { return d.total; }));

    const svgNS = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(svgNS, "svg");
    svg.setAttribute("viewBox", "0 0 " + width + " " + height);
    svg.setAttribute("style", "width:100%;height:220px;display:block;");

    // Horizontal grid lines
    const steps = 4;
    for (let i = 0; i <= steps; i++) {
      const val = Math.round((maxVal * i) / steps);
      const y = padT + innerH - (innerH * i) / steps;
      const line = document.createElementNS(svgNS, "line");
      line.setAttribute("x1", String(padL));
      line.setAttribute("x2", String(width - padR));
      line.setAttribute("y1", String(y));
      line.setAttribute("y2", String(y));
      line.setAttribute("stroke", "#23304a");
      line.setAttribute("stroke-dasharray", i === 0 ? "" : "3 3");
      svg.appendChild(line);

      const label = document.createElementNS(svgNS, "text");
      label.setAttribute("x", String(padL - 8));
      label.setAttribute("y", String(y + 4));
      label.setAttribute("text-anchor", "end");
      label.setAttribute("fill", "#6f82a3");
      label.setAttribute("font-size", "11");
      label.textContent = String(val);
      svg.appendChild(label);
    }

    const slotW = innerW / series.length;
    const barW = Math.max(6, Math.min(36, slotW * 0.62));
    const labelStride = Math.max(1, Math.ceil(series.length / 8));

    series.forEach(function (pt, idx) {
      const cx = padL + slotW * idx + slotW / 2;
      const totalH = (pt.total / maxVal) * innerH;
      const errH = (pt.errors / maxVal) * innerH;
      const okH = Math.max(0, totalH - errH);

      const yOk = padT + innerH - totalH;
      if (okH > 0) {
        const rectOk = document.createElementNS(svgNS, "rect");
        rectOk.setAttribute("x", String(cx - barW / 2));
        rectOk.setAttribute("y", String(yOk));
        rectOk.setAttribute("width", String(barW));
        rectOk.setAttribute("height", String(okH));
        rectOk.setAttribute("rx", "2");
        rectOk.setAttribute("fill", "#3b82f6");
        const title = document.createElementNS(svgNS, "title");
        title.textContent = pt.label + ": " + pt.total + " total, " + pt.errors + " errors";
        rectOk.appendChild(title);
        svg.appendChild(rectOk);
      }
      if (errH > 0) {
        const rectErr = document.createElementNS(svgNS, "rect");
        rectErr.setAttribute("x", String(cx - barW / 2));
        rectErr.setAttribute("y", String(padT + innerH - errH));
        rectErr.setAttribute("width", String(barW));
        rectErr.setAttribute("height", String(errH));
        rectErr.setAttribute("rx", "2");
        rectErr.setAttribute("fill", "#ef4444");
        const title = document.createElementNS(svgNS, "title");
        title.textContent = pt.label + ": " + pt.errors + " errors out of " + pt.total;
        rectErr.appendChild(title);
        svg.appendChild(rectErr);
      }

      if (idx % labelStride === 0 || idx === series.length - 1) {
        const xLbl = document.createElementNS(svgNS, "text");
        xLbl.setAttribute("x", String(cx));
        xLbl.setAttribute("y", String(height - 10));
        xLbl.setAttribute("text-anchor", "middle");
        xLbl.setAttribute("fill", "#6f82a3");
        xLbl.setAttribute("font-size", "11");
        xLbl.textContent = pt.label;
        svg.appendChild(xLbl);
      }
    });

    container.textContent = "";
    container.appendChild(svg);
  }

  // Interactive Playground (keeps API key strictly in JS memory only!)
  const pgRoot = document.getElementById("playgroundApp");
  if (pgRoot && pgRoot.dataset.routes) {
    let routesMeta = [];
    try { routesMeta = JSON.parse(pgRoot.dataset.routes); } catch (_) {}

    // Memory-only storage for the entered API key; never saved to localStorage/sessionStorage/HTML.
    let activeApiKey = "";

    const routeSelect = document.getElementById("pgRoute");
    const methodSelect = document.getElementById("pgMethod");
    const pathInput = document.getElementById("pgPath");
    const queryInput = document.getElementById("pgQuery");
    const keyInput = document.getElementById("pgApiKey");
    const clearKeyBtn = document.getElementById("pgClearKey");
    const bodyInput = document.getElementById("pgBody");
    const headersInput = document.getElementById("pgHeaders");
    const sendBtn = document.getElementById("pgSend");
    const statusEl = document.getElementById("pgStatus");
    const durationEl = document.getElementById("pgDuration");
    const cacheEl = document.getElementById("pgCache");
    const respHeadersEl = document.getElementById("pgRespHeaders");
    const respBodyEl = document.getElementById("pgRespBody");
    const errorEl = document.getElementById("pgError");
    const curlEl = document.getElementById("pgCurl");
    const psEl = document.getElementById("pgPowerShell");
    const pyEl = document.getElementById("pgPython");
    const urlPreviewEl = document.getElementById("pgUrlPreview");

    function selectedRoute() {
      const id = Number(routeSelect.value);
      return routesMeta.find(function (r) { return r.id === id; }) || null;
    }

    function updateSnippets() {
      const r = selectedRoute();
      if (!r) return;
      const method = methodSelect.value || "GET";
      const rem = (pathInput.value || "").replace(/^\/+/, "");
      const qry = (queryInput.value || "").replace(/^\?+/, "");
      const fullUrl = r.public_url + rem + (qry ? "?" + qry : "");
      if (urlPreviewEl) urlPreviewEl.textContent = fullUrl;

      // Never embed real API key in generated snippets unless placeholder used.
      const keyPlaceholder = "<YOUR_API_KEY>";
      const bodyText = (bodyInput.value || "").trim();
      const hasBody = bodyText && method !== "GET" && method !== "HEAD";

      if (curlEl) {
        let cmd = "curl -i -X " + method + ' "' + fullUrl + '" \\\n  -H "X-API-Key: ' + keyPlaceholder + '"';
        if (hasBody) {
          cmd += ' \\\n  -H "Content-Type: application/json" \\\n  -d \'' + bodyText.replace(/'/g, "'\\''") + "'";
        }
        curlEl.textContent = cmd;
      }
      if (psEl) {
        let cmd = '$headers = @{ "X-API-Key" = "' + keyPlaceholder + '" }\n';
        cmd += "Invoke-WebRequest -Method " + method + ' -Uri "' + fullUrl + '" -Headers $headers';
        if (hasBody) {
          cmd += ' -ContentType "application/json" -Body \'' + bodyText.replace(/'/g, "''") + "'";
        }
        psEl.textContent = cmd;
      }
      if (pyEl) {
        let cmd = "import requests\n\n";
        cmd += "resp = requests.request(\n";
        cmd += '    "' + method + '",\n';
        cmd += '    "' + fullUrl + '",\n';
        cmd += '    headers={"X-API-Key": "' + keyPlaceholder + '"},\n';
        if (hasBody) {
          cmd += "    data=" + JSON.stringify(bodyText) + ",\n";
        }
        cmd += "    timeout=10,\n)\nprint(resp.status_code, resp.text)";
        pyEl.textContent = cmd;
      }
    }

    function syncMethods() {
      const r = selectedRoute();
      if (!r) return;
      const current = methodSelect.value;
      methodSelect.textContent = "";
      r.methods.forEach(function (m) {
        const opt = document.createElement("option");
        opt.value = m;
        opt.textContent = m;
        methodSelect.appendChild(opt);
      });
      if (r.methods.indexOf(current) >= 0) methodSelect.value = current;
      updateSnippets();
    }

    if (keyInput) {
      keyInput.addEventListener("input", function () {
        activeApiKey = keyInput.value.trim();
      });
    }
    if (clearKeyBtn) {
      clearKeyBtn.addEventListener("click", function () {
        activeApiKey = "";
        if (keyInput) keyInput.value = "";
      });
    }
    if (routeSelect) routeSelect.addEventListener("change", syncMethods);
    [methodSelect, pathInput, queryInput, bodyInput].forEach(function (el) {
      if (el) el.addEventListener("input", updateSnippets);
    });

    if (routeSelect) syncMethods();

    if (sendBtn) {
      sendBtn.addEventListener("click", async function () {
        const r = selectedRoute();
        if (!r) return;
        errorEl.style.display = "none";
        errorEl.textContent = "";

        let customHeaders = {};
        const rawHdr = (headersInput.value || "").trim();
        if (rawHdr) {
          try {
            customHeaders = JSON.parse(rawHdr);
            if (typeof customHeaders !== "object" || Array.isArray(customHeaders)) {
              throw new Error("Headers must be a JSON object.");
            }
          } catch (e) {
            errorEl.style.display = "block";
            errorEl.textContent = "Invalid headers JSON: " + e.message;
            return;
          }
        }

        sendBtn.disabled = true;
        sendBtn.textContent = "Sending...";
        respBodyEl.textContent = "Waiting for response...";
        respHeadersEl.textContent = "";
        statusEl.textContent = "...";
        statusEl.className = "badge badge-neutral";

        try {
          const res = await fetch("/api/v1/playground/execute/", {
            method: "POST",
            credentials: "same-origin",
            headers: {
              "Content-Type": "application/json",
              "X-CSRFToken": getCookie("csrftoken"),
            },
            body: JSON.stringify({
              route_id: r.id,
              method: methodSelect.value,
              remaining_path: (pathInput.value || "").trim(),
              query_string: (queryInput.value || "").trim(),
              api_key: activeApiKey,
              headers: customHeaders,
              body: bodyInput.value || "",
            }),
          });
          const data = await res.json();
          if (!res.ok) {
            errorEl.style.display = "block";
            errorEl.textContent = data.detail || "Request failed with HTTP " + res.status;
            statusEl.textContent = "Error " + res.status;
            statusEl.className = "badge badge-red";
            respBodyEl.textContent = "";
            return;
          }

          if (data.error) {
            errorEl.style.display = "block";
            errorEl.textContent = data.error;
          }

          const code = data.status_code || 0;
          statusEl.textContent = "HTTP " + code;
          statusEl.className =
            "badge " + (code >= 500 ? "badge-red" : code >= 400 ? "badge-amber" : "badge-green");
          durationEl.textContent = (data.duration_ms !== undefined ? data.duration_ms + " ms" : "-");

          // Extract X-Cache header safely
          const hdrs = data.headers || [];
          const cachePair = hdrs.find(function (p) { return p[0].toLowerCase() === "x-cache"; });
          cacheEl.textContent = cachePair ? "Cache: " + cachePair[1] : "Cache: -";

          // Safe textContent rendering (prevents XSS from upstream responses)
          respHeadersEl.textContent = hdrs.map(function (p) { return p[0] + ": " + p[1]; }).join("\n") || "(none)";
          let formatted = data.body || "";
          try {
            formatted = JSON.stringify(JSON.parse(formatted), null, 2);
          } catch (_) {}
          if (data.body_truncated) {
            formatted += "\n\n... [response preview truncated at 256 KiB]";
          }
          respBodyEl.textContent = formatted || "(empty body)";
        } catch (err) {
          errorEl.style.display = "block";
          errorEl.textContent = "Network error: " + err.message;
          statusEl.textContent = "Failed";
          statusEl.className = "badge badge-red";
        } finally {
          sendBtn.disabled = false;
          sendBtn.textContent = "Send Request";
        }
      });
    }
  }
})();
