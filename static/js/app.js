/* VeritasMail: Plain-English Live Streamer, Upload Parser & Expandable Technical Details */

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function bindPointerButtons(root = document) {
  root.querySelectorAll(".pointer-btn[data-line]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const lineNum = btn.getAttribute("data-line");
      document.querySelectorAll(".eml-line.highlighted").forEach((el) => el.classList.remove("highlighted"));
      const target = document.getElementById(`eml-line-${lineNum}`);
      if (target) {
        target.classList.add("highlighted");
        target.scrollIntoView({ behavior: "smooth", block: "center" });
      }
    });
  });
}

function bduBar(op) {
  const b = (op.b * 100).toFixed(1);
  const d = (op.d * 100).toFixed(1);
  const u = (op.u * 100).toFixed(1);
  return `<div class="bdu-bar">
    <div class="seg-b" style="width:${b}%" title="Risky b=${op.b}"></div>
    <div class="seg-d" style="width:${d}%" title="Safe d=${op.d}"></div>
    <div class="seg-u" style="width:${u}%" title="Unknown u=${op.u}"></div>
  </div>`;
}

function renderFullResult(res) {
  const mount = document.getElementById("liveResultMount");
  if (!mount) return;
  mount.classList.remove("hidden");

  const b100 = res.block_100;
  const b200 = res.block_200;
  const b300 = res.block_300_trust;
  const b400 = res.block_400_fusion;
  const b500 = res.block_500_report;

  const bannerGrad =
    b500.badge === "block"
      ? "from-rose-600 to-red-600"
      : b500.badge === "quarantine"
      ? "from-amber-500 to-orange-600"
      : "from-emerald-600 to-teal-600";

  const stageCardsHtml = (b500.plain_stages || [])
    .map((st) => {
      const borderCls =
        st.tone === "bad" ? "border-rose-200" : st.tone === "warn" ? "border-amber-200" : "border-emerald-200";
      const badgeCls =
        st.tone === "bad"
          ? "bg-rose-100 text-rose-800"
          : st.tone === "warn"
          ? "bg-amber-100 text-amber-800"
          : "bg-emerald-100 text-emerald-800";
      const badgeText = st.tone === "bad" ? "Warning" : st.tone === "warn" ? "Caution" : "Looks OK";
      return `<div class="bg-white border ${borderCls} rounded-2xl p-5 shadow-sm">
        <div class="flex items-center justify-between gap-2 mb-3">
          <h3 class="font-bold text-slate-900 text-base">${escapeHtml(st.title)}</h3>
          <span class="px-2.5 py-0.5 rounded-full text-[11px] font-bold ${badgeCls}">${badgeText}</span>
        </div>
        <div class="space-y-2 text-xs leading-relaxed">
          <div><strong class="text-slate-700">What we checked:</strong> <span class="text-slate-600">${escapeHtml(st.what_checked)}</span></div>
          <div><strong class="text-slate-700">What we found:</strong> <span class="text-slate-900 font-medium">${escapeHtml(st.what_found)}</span></div>
          <div><strong class="text-slate-700">Why it matters:</strong> <span class="text-slate-600">${escapeHtml(st.why_matters)}</span></div>
        </div>
      </div>`;
    })
    .join("");

  const unresolvedOriginHtml =
    b300.origin_status === "UNRESOLVED_ORIGIN"
      ? `<div class="p-4 rounded-2xl bg-amber-50 border border-amber-200 space-y-2">
          <div class="text-xs font-bold text-amber-900">Unknown Sending Service &mdash; Save to Your Rules:</div>
          <form class="quickKbInfraForm flex flex-wrap gap-2">
            <input type="text" name="asn" value="${escapeHtml(b200.block_201.origin_asn || "")}" placeholder="Network ID (optional)" class="px-2.5 py-1.5 text-xs bg-white border border-amber-300 rounded-lg" />
            <input type="text" name="provider" placeholder="Service Name (e.g. Company Mail)" required class="px-2.5 py-1.5 text-xs bg-white border border-amber-300 rounded-lg" />
            <select name="tenant_type" class="px-2.5 py-1.5 text-xs bg-white border border-amber-300 rounded-lg"><option value="shared_saas">Shared Service</option><option value="private">Private Server</option></select>
            <input type="text" name="relay_signatures" value="${escapeHtml(b200.block_201.return_path_domain)}" placeholder="Domain name" class="px-2.5 py-1.5 text-xs bg-white border border-amber-300 rounded-lg" />
            <button type="submit" class="px-3 py-1.5 rounded-lg text-xs font-bold bg-amber-600 text-white hover:bg-amber-700">Save Rule</button>
          </form>
        </div>`
      : "";

  const linesHtml = b100.indexed_lines
    .map(
      (ln) => `<div class="eml-line" id="eml-line-${ln.line_num}">
        <span class="w-14 shrink-0 text-slate-400 select-none tabular-nums">${escapeHtml(ln.line_id)}</span>
        <span class="whitespace-pre-wrap break-all">${escapeHtml(ln.text)}</span>
      </div>`
    )
    .join("");

  const dnsRows = b200.dns_audit
    .map(
      (d) => `<tr>
        <td class="py-2 pr-2"><button type="button" class="pointer-btn font-mono text-blue-600 font-semibold hover:underline" data-line="${d.line_num}">${escapeHtml(d.pointer_id)}</button></td>
        <td class="py-2 pr-2 font-semibold text-slate-800">${escapeHtml(d.domain)} <span class="ml-1 px-1.5 py-0.5 rounded text-[10px] ${d.cache_hit ? "bg-slate-100 text-slate-600" : "bg-emerald-100 text-emerald-700"}">${d.cache_hit ? "cached" : "live"}</span></td>
        <td class="py-2 pr-2 font-mono text-[11px] text-slate-600">${escapeHtml((d.a || []).concat(d.aaaa || []).join(", ") || "none")}</td>
        <td class="py-2 pr-2 font-mono text-[11px] text-slate-600">${(d.mx || []).length} / ${(d.ns || []).length}</td>
        <td class="py-2 pr-2 font-mono text-[11px]">${d.spf ? '<span class="text-emerald-700 font-bold">SPF</span>' : "—"} ${d.dmarc ? '<span class="text-emerald-700 font-bold">DMARC</span>' : ""} ${d.dkim_txt ? '<span class="text-emerald-700 font-bold">DKIM</span>' : ""}</td>
        <td class="py-2 text-amber-700 text-[11px]">${escapeHtml((d.anomalies || []).join("; ") || "None")}</td>
      </tr>`
    )
    .join("");

  const opCards = b300.opinions
    .map(
      (o) => `<div class="bg-slate-50 border border-slate-200 rounded-xl p-3">
        <div class="flex items-start justify-between gap-2 text-xs">
          <strong class="text-slate-900">${escapeHtml(o.label)}</strong>
          <button type="button" class="pointer-btn font-mono text-blue-600 font-semibold hover:underline shrink-0" data-line="${o.line_num}">${escapeHtml(o.pointer_id)}</button>
        </div>
        <div class="text-[11px] text-slate-500 mt-0.5 mb-2">${escapeHtml(o.opinion_type)}</div>
        <div class="flex justify-between text-[11px] font-mono mb-1"><span>Initial OP</span><span>(${o.opinion.b.toFixed(2)}, ${o.opinion.d.toFixed(2)}, ${o.opinion.u.toFixed(2)})</span></div>
        ${bduBar(o.opinion)}
        <div class="flex justify-between text-[11px] font-mono mt-2 mb-1"><span>Adjusted OP'</span><span>(${o.discounted_opinion.b.toFixed(2)}, ${o.discounted_opinion.d.toFixed(2)}, ${o.discounted_opinion.u.toFixed(2)})</span></div>
        ${bduBar(o.discounted_opinion)}
        <div class="mt-2 text-[11px] text-slate-600">${escapeHtml(o.discount_note)}</div>
      </div>`
    )
    .join("");

  const savedCaseLink = res._id
    ? `<a href="/cases/${res._id}" class="inline-block mt-3 px-3.5 py-1.5 rounded-lg text-xs font-bold bg-white/20 hover:bg-white/30 text-white">Open Saved Check &rarr;</a>`
    : `<span class="inline-block mt-3 px-3 py-1 rounded-full text-xs bg-white/20 text-white">Preview Only (Database Offline)</span>`;

  const urlCheckboxes = (b200.block_204.urls || [])
    .map(
      (u) => `<label class="flex items-center gap-2 text-slate-700">
        <input type="checkbox" class="review-indicator-cb rounded" value="${escapeHtml(u.indicator)}" checked />
        <span class="font-mono break-all">${escapeHtml(u.indicator)}</span>
      </label>`
    )
    .join("");

  const hashCheckboxes = (b200.block_204.hashes || [])
    .map(
      (h) => `<label class="flex items-center gap-2 text-slate-700">
        <input type="checkbox" class="review-indicator-cb rounded" value="${escapeHtml(h.indicator)}" checked />
        <span class="font-mono break-all">File (${escapeHtml(h.filename)}): ${escapeHtml(h.indicator.slice(0, 24))}...</span>
      </label>`
    )
    .join("");

  const senderCheckbox =
    b200.block_201.from_domain && b200.block_201.from_domain !== "unknown"
      ? `<label class="flex items-center gap-2 text-slate-700 pt-1 border-t border-slate-200">
          <input type="checkbox" class="review-trust-sender-cb rounded" />
          <span>Also trust sender domain <strong>${escapeHtml(b200.block_201.from_domain)}</strong> (when approving)</span>
        </label>`
      : "";

  const reviewPanelHtml = res._id
    ? `<div class="bg-white border border-slate-200 rounded-2xl p-5 shadow-sm space-y-3 review-panel" data-case-id="${escapeHtml(res._id)}">
        <div class="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <div class="flex items-center gap-2">
              <h3 class="font-bold text-slate-900 text-sm">Teach VeritasMail for Future Checks</h3>
              <span id="reviewStatusBadge" class="hidden px-2.5 py-0.5 rounded-full text-xs font-bold"></span>
            </div>
            <p class="text-xs text-slate-500">Approve to trust these links/files in future emails, or Reject to block them automatically.</p>
          </div>
          <div class="flex flex-wrap items-center gap-2">
            <button type="button" class="review-action-btn px-4 py-2 rounded-xl text-xs font-bold bg-emerald-600 hover:bg-emerald-700 text-white shadow-sm" data-decision="approved">
              Approve &amp; Trust Links
            </button>
            <button type="button" class="review-action-btn px-4 py-2 rounded-xl text-xs font-bold bg-rose-600 hover:bg-rose-700 text-white shadow-sm" data-decision="rejected">
              Reject &amp; Block Links
            </button>
          </div>
        </div>
        <div class="review-toast hidden px-3.5 py-2.5 rounded-xl text-xs font-semibold"></div>
        <details class="text-xs">
          <summary class="cursor-pointer font-semibold text-slate-600 hover:text-slate-900">Choose which links, files, or sender domain to remember</summary>
          <div class="mt-3 space-y-2 p-3 bg-slate-50 border border-slate-200 rounded-xl">
            ${urlCheckboxes || '<div class="text-slate-500">No links found.</div>'}
            ${hashCheckboxes}
            ${senderCheckbox}
            <input type="text" class="review-note-input w-full mt-2 px-3 py-1.5 text-xs bg-white border border-slate-300 rounded-lg" placeholder="Optional note..." />
          </div>
        </details>
      </div>`
    : "";

  mount.innerHTML = `
    <!-- Plain-English Verdict Banner -->
    <div class="rounded-2xl p-6 text-white shadow-md bg-gradient-to-r ${bannerGrad} flex flex-col lg:flex-row lg:items-center justify-between gap-6">
      <div>
        <div class="text-xs font-semibold uppercase tracking-wider opacity-90">Recommended Action</div>
        <h2 class="text-3xl font-extrabold mt-1">${escapeHtml(b500.friendly_action || b500.gateway_action)}</h2>
        <p class="text-sm opacity-95 mt-1.5 max-w-2xl">${escapeHtml(b500.rationale)}</p>
        ${savedCaseLink}
      </div>
      <div class="grid grid-cols-2 gap-3 shrink-0">
        <div class="bg-white/15 backdrop-blur rounded-xl px-4 py-3">
          <div class="text-[11px] opacity-90">How Risky This Looks</div>
          <div class="font-mono text-2xl font-bold tabular-nums">${b500.risk_score_100} <span class="text-sm font-normal">/ 100</span></div>
          <div class="text-[11px] opacity-90 mt-0.5">${escapeHtml(b500.risk_label)}</div>
        </div>
        <div class="bg-white/15 backdrop-blur rounded-xl px-4 py-3">
          <div class="text-[11px] opacity-90">Likely Risk Range</div>
          <div class="font-mono text-xl font-bold tabular-nums mt-0.5">${b500.ci_low_pct}% &ndash; ${b500.ci_high_pct}%</div>
          <div class="text-[11px] opacity-90 mt-0.5">Estimated range</div>
        </div>
      </div>
    </div>

    <!-- Plain-English Range & Mixed Clues Summary -->
    <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
      <div class="bg-white border border-slate-200 rounded-2xl p-5 shadow-sm">
        <h3 class="font-bold text-slate-900 text-sm mb-1">Likely Risk Range Explained</h3>
        <p class="text-xs text-slate-600 leading-relaxed">${escapeHtml(b500.likely_range_text)}</p>
      </div>
      <div class="bg-white border border-slate-200 rounded-2xl p-5 shadow-sm">
        <h3 class="font-bold text-slate-900 text-sm mb-1">Do the Clues Agree? (Mixed Clues)</h3>
        <p class="text-xs text-slate-600 leading-relaxed">${escapeHtml(b500.mixed_clues_text)}</p>
      </div>
    </div>

    ${reviewPanelHtml}
    ${unresolvedOriginHtml}

    <!-- 5 Plain-English Stage Cards (What we checked / What we found / Why it matters) -->
    <div class="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
      ${stageCardsHtml}
    </div>

    <!-- Expandable Technical Details -->
    <details class="bg-white border border-slate-200 rounded-2xl p-5 shadow-sm">
      <summary class="cursor-pointer font-bold text-sm text-slate-800">
        Show technical details (raw email lines, live DNS records &amp; exact math scores)
      </summary>
      <div class="mt-5 space-y-6">
        <div class="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <div class="border border-slate-200 rounded-xl overflow-hidden">
            <div class="px-4 py-2.5 bg-slate-50 border-b border-slate-200 text-xs font-bold text-slate-700">Raw Email Lines (${b100.total_lines})</div>
            <div class="p-2 font-mono text-xs text-slate-700 overflow-y-auto max-h-80">${linesHtml}</div>
          </div>

          <div class="border border-slate-200 rounded-xl p-4 overflow-x-auto">
            <div class="text-xs font-bold text-slate-700 mb-2">Live Website &amp; Domain Records (DNS)</div>
            <table class="w-full text-left border-collapse text-xs">
              <thead><tr class="border-b border-slate-200 text-slate-500 font-bold"><th class="py-1.5 pr-2">Ptr</th><th class="py-1.5 pr-2">Domain</th><th class="py-1.5 pr-2">IPs</th><th class="py-1.5 pr-2">MX/NS</th><th class="py-1.5 pr-2">Records</th><th class="py-1.5">Notes</th></tr></thead>
              <tbody class="divide-y divide-slate-100">${dnsRows}</tbody>
            </table>
          </div>
        </div>

        <div class="space-y-3">
          <div class="text-xs font-bold text-slate-700">
            Underlying Math: ${escapeHtml(b400.selected_operator)} &bull; OP_FINAL=(${b400.op_final.b.toFixed(3)}, ${b400.op_final.d.toFixed(3)}, ${b400.op_final.u.toFixed(3)}) &bull; p=${b400.threat_score_p.toFixed(3)} &bull; Conflict C=${b400.conflict_metric.toFixed(3)}
          </div>
          <div class="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">${opCards}</div>
        </div>
      </div>
    </details>
  `;

  bindPointerButtons(mount);
  bindReviewPanels(mount);

  const qForm = mount.querySelector(".quickKbInfraForm");
  if (qForm) {
    qForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const fd = new FormData(qForm);
      const payload = Object.fromEntries(fd.entries());
      payload.rule_kind = "infra";
      const resp = await fetch("/api/kb/quick-rule", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const json = await resp.json();
      alert(json.message || json.error || "Saved to Saved Rules");
    });
  }
}

function bindReviewPanels(root = document) {
  root.querySelectorAll(".review-panel .review-action-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const panel = btn.closest(".review-panel");
      const caseId = panel.getAttribute("data-case-id");
      const decision = btn.getAttribute("data-decision");
      const indicators = Array.from(panel.querySelectorAll(".review-indicator-cb:checked")).map((cb) => cb.value);
      const trustSenderCb = panel.querySelector(".review-trust-sender-cb");
      const noteInput = panel.querySelector(".review-note-input");
      const toast = panel.querySelector(".review-toast");
      const badge = document.getElementById("reviewStatusBadge");

      btn.disabled = true;
      try {
        const resp = await fetch(`/api/cases/${caseId}/review`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            decision,
            indicators,
            trust_sender: trustSenderCb ? trustSenderCb.checked : false,
            note: noteInput ? noteInput.value : "",
          }),
        });
        const json = await resp.json();
        if (!resp.ok) throw new Error(json.error || "Review failed");

        if (json.updated_result && document.getElementById("liveResultMount")) {
          renderFullResult(json.updated_result);
          const newToast = document.querySelector("#liveResultMount .review-toast");
          const newBadge = document.getElementById("reviewStatusBadge");
          if (newToast) {
            newToast.classList.remove("hidden", "bg-rose-100", "text-rose-800", "bg-emerald-100", "text-emerald-800");
            newToast.classList.add(decision === "approved" ? "bg-emerald-100" : "bg-rose-100", decision === "approved" ? "text-emerald-800" : "text-rose-800");
            newToast.textContent = json.message;
          }
          if (newBadge) {
            newBadge.classList.remove("hidden", "bg-emerald-100", "text-emerald-800", "bg-rose-100", "text-rose-800");
            newBadge.classList.add(decision === "approved" ? "bg-emerald-100" : "bg-rose-100", decision === "approved" ? "text-emerald-800" : "text-rose-800");
            newBadge.textContent = decision === "approved" ? "Approved by You" : "Rejected by You";
          }
        } else {
          if (toast) {
            toast.classList.remove("hidden", "bg-rose-100", "text-rose-800", "bg-emerald-100", "text-emerald-800");
            toast.classList.add(decision === "approved" ? "bg-emerald-100" : "bg-rose-100", decision === "approved" ? "text-emerald-800" : "text-rose-800");
            toast.textContent = json.message;
          }
          setTimeout(() => window.location.reload(), 600);
        }
      } catch (err) {
        if (toast) {
          toast.classList.remove("hidden");
          toast.classList.add("bg-rose-100", "text-rose-800");
          toast.textContent = err.message;
        }
      } finally {
        btn.disabled = false;
      }
    });
  });

  root.querySelectorAll(".quick-review-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const caseId = btn.getAttribute("data-case-id");
      const decision = btn.getAttribute("data-decision");
      btn.disabled = true;
      try {
        const resp = await fetch(`/api/cases/${caseId}/review`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ decision }),
        });
        const json = await resp.json();
        if (!resp.ok) throw new Error(json.error || "Failed");
        window.location.reload();
      } catch (err) {
        alert(err.message);
        btn.disabled = false;
      }
    });
  });
}

document.addEventListener("DOMContentLoaded", () => {
  bindPointerButtons(document);
  bindReviewPanels(document);

  // Past Checks filter & search
  const searchInput = document.getElementById("caseSearchInput");
  const filterBtns = document.querySelectorAll(".verdict-filter");
  let activeVerdict = "ALL";

  const applyCaseFilters = () => {
    const q = (searchInput?.value || "").trim().toLowerCase();
    document.querySelectorAll(".case-row").forEach((row) => {
      const vMatch = activeVerdict === "ALL" || row.getAttribute("data-verdict") === activeVerdict;
      const tMatch = !q || row.getAttribute("data-title").includes(q);
      row.style.display = vMatch && tMatch ? "" : "none";
    });
  };

  if (searchInput) searchInput.addEventListener("input", applyCaseFilters);
  filterBtns.forEach((btn) => {
    btn.addEventListener("click", () => {
      activeVerdict = btn.getAttribute("data-filter");
      filterBtns.forEach((b) => b.classList.remove("bg-slate-900", "text-white"));
      btn.classList.add("bg-slate-900", "text-white");
      applyCaseFilters();
    });
  });

  // Case Detail Raw JSON toggle
  const toggleJsonBtn = document.getElementById("toggleJsonBtn");
  const rawJsonPanel = document.getElementById("rawJsonPanel");
  if (toggleJsonBtn && rawJsonPanel) {
    toggleJsonBtn.addEventListener("click", () => rawJsonPanel.classList.toggle("hidden"));
  }

  // Dropzone + Parsing Loading UI + Auto-Populating Fields
  const dropzone = document.getElementById("emlDropzone");
  const emlFileInput = document.getElementById("emlFile");
  const rawEmlArea = document.getElementById("rawEml");
  const caseTitleInput = document.getElementById("caseTitle");
  const lineCounter = document.getElementById("emlLineCounter");
  const parseStatus = document.getElementById("fileParseStatus");
  const parseText = document.getElementById("fileParseText");

  const updateLineCount = () => {
    if (!rawEmlArea || !lineCounter) return;
    const val = rawEmlArea.value;
    const count = val ? val.split(/\r?\n/).length : 0;
    lineCounter.textContent = `${count} lines`;
  };

  if (rawEmlArea) {
    rawEmlArea.addEventListener("input", updateLineCount);
  }

  const handleSelectedFile = (file) => {
    if (!file || !rawEmlArea) return;
    parseStatus.classList.remove("hidden", "bg-emerald-100", "text-emerald-800", "border-emerald-200");
    parseStatus.classList.add("bg-blue-100", "text-blue-800", "border-blue-200");
    parseText.textContent = `Reading ${file.name} (${file.size.toLocaleString()} bytes)...`;

    const reader = new FileReader();
    reader.onload = (ev) => {
      const content = String(ev.target.result || "");
      rawEmlArea.value = content;
      updateLineCount();

      const subjMatch = content.match(/^Subject:\s*(.+)$/im);
      if (caseTitleInput) {
        caseTitleInput.value = subjMatch ? `${subjMatch[1].trim()} (${file.name})` : file.name;
      }
      emlFileInput.value = "";

      setTimeout(() => {
        parseStatus.classList.remove("bg-blue-100", "text-blue-800", "border-blue-200");
        parseStatus.classList.add("bg-emerald-100", "text-emerald-800", "border-emerald-200");
        const sp = parseStatus.querySelector(".spinner-sm");
        if (sp) sp.style.display = "none";
        parseText.textContent = `Loaded ${file.name} (${content.split(/\r?\n/).length} lines) — ready to check.`;
      }, 200);
    };
    reader.readAsText(file);
  };

  if (dropzone && emlFileInput) {
    dropzone.addEventListener("click", () => emlFileInput.click());
    dropzone.addEventListener("dragover", (e) => {
      e.preventDefault();
      dropzone.classList.add("border-violet-500", "bg-violet-50");
    });
    dropzone.addEventListener("dragleave", () => {
      dropzone.classList.remove("border-violet-500", "bg-violet-50");
    });
    dropzone.addEventListener("drop", (e) => {
      e.preventDefault();
      dropzone.classList.remove("border-violet-500", "bg-violet-50");
      if (e.dataTransfer.files && e.dataTransfer.files[0]) {
        handleSelectedFile(e.dataTransfer.files[0]);
      }
    });
    emlFileInput.addEventListener("change", () => {
      if (emlFileInput.files && emlFileInput.files[0]) {
        handleSelectedFile(emlFileInput.files[0]);
      }
    });
  }

  // SSE Live Investigation Runner
  const form = document.getElementById("investigateForm");
  if (!form) return;

  const friendlyStageNames = {
    "100": "Reading the email and listing all links & attachments...",
    "200": "Checking sender addresses, message wording, and live websites...",
    "401": "Weighing each clue individually...",
    "300": "Checking if the email came from a shared bulk-sending service...",
    "400": "Combining all clues together...",
    "500": "Writing your plain-English summary...",
  };

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const runBtn = document.getElementById("runBtn");
    const logEl = document.getElementById("streamLog");
    const badge = document.getElementById("streamStatusBadge");
    const mount = document.getElementById("liveResultMount");

    runBtn.disabled = true;
    logEl.innerHTML = "";
    mount.classList.add("hidden");
    mount.innerHTML = "";
    badge.textContent = "Checking...";
    badge.className = "px-2.5 py-1 rounded-full text-xs font-semibold bg-blue-100 text-blue-700";

    const stageTimes = {};
    document.querySelectorAll(".stage-pill").forEach((p) => {
      p.className = "stage-pill px-3 py-2 rounded-xl border border-slate-200 bg-slate-50 text-xs font-semibold text-slate-600 flex justify-between";
      const msEl = p.querySelector(".stage-ms");
      if (msEl) msEl.textContent = "";
    });

    const appendLog = (msg) => {
      const div = document.createElement("div");
      div.textContent = `• ${msg}`;
      logEl.appendChild(div);
      logEl.scrollTop = logEl.scrollHeight;
    };

    try {
      const startResp = await fetch("/api/investigate/start", { method: "POST", body: new FormData(form) });
      const startJson = await startResp.json();
      if (!startResp.ok) throw new Error(startJson.error || "Could not start the email check");

      const jobId = startJson.job_id;
      const es = new EventSource(`/api/investigate/stream/${jobId}`);

      es.addEventListener("stage_start", (ev) => {
        const d = JSON.parse(ev.data);
        const now = performance.now();
        document.querySelectorAll(".stage-pill.active-stage").forEach((p) => {
          p.classList.remove("active-stage", "bg-blue-100", "border-blue-300", "text-blue-800");
          p.classList.add("bg-emerald-50", "border-emerald-200", "text-emerald-800");
          const blk = p.getAttribute("data-block");
          const msEl = p.querySelector(".stage-ms");
          if (msEl && stageTimes[blk]) msEl.textContent = `${Math.round(now - stageTimes[blk])}ms`;
        });
        const pill = document.querySelector(`.stage-pill[data-block="${d.block}"]`);
        if (pill) {
          stageTimes[d.block] = now;
          pill.classList.add("active-stage", "bg-blue-100", "border-blue-300", "text-blue-800");
        }
        appendLog(friendlyStageNames[d.block] || d.label);
      });

      es.addEventListener("dns_domain_checked", (ev) => {
        const d = JSON.parse(ev.data);
        appendLog(`  Checked website ${d.domain} (${d.anomalies.length ? `${d.anomalies.length} note(s)` : "looks reachable"})`);
      });

      es.addEventListener("discount_applied", (ev) => {
        const d = JSON.parse(ev.data);
        if (d.zero_day_locked) {
          appendLog(`  Unseen link/file marked as "unknown" instead of safe.`);
        } else {
          appendLog(`  Lowered trust in ${d.source_id} because it came from a shared sending service.`);
        }
      });

      es.addEventListener("fusion_complete", (ev) => {
        const d = JSON.parse(ev.data);
        appendLog(`  Calculated overall Risk Level: ${Math.round(d.threat_score_p * 100)} out of 100.`);
      });

      const finish = async () => {
        es.close();
        document.querySelectorAll(".stage-pill").forEach((p) => {
          p.classList.remove("active-stage", "bg-blue-100", "border-blue-300", "text-blue-800");
          p.classList.add("bg-emerald-50", "border-emerald-200", "text-emerald-800");
        });
        const stResp = await fetch(`/api/investigate/status/${jobId}`);
        const stJson = await stResp.json();
        if (stJson.result) {
          const r5 = stJson.result.block_500_report;
          badge.textContent = r5.friendly_action || r5.gateway_action;
          badge.className = "px-2.5 py-1 rounded-full text-xs font-bold bg-emerald-100 text-emerald-800";
          renderFullResult(stJson.result);
        }
        runBtn.disabled = false;
      };

      es.addEventListener("done", finish);
      es.addEventListener("error", async () => {
        const stResp = await fetch(`/api/investigate/status/${jobId}`);
        const stJson = await stResp.json();
        if (stJson.status === "done") await finish();
        else if (stJson.status === "error") {
          es.close();
          badge.textContent = "Error";
          badge.className = "px-2.5 py-1 rounded-full text-xs font-bold bg-rose-100 text-rose-800";
          appendLog(`Something went wrong: ${stJson.error}`);
          runBtn.disabled = false;
        }
      });
    } catch (err) {
      badge.textContent = "Error";
      badge.className = "px-2.5 py-1 rounded-full text-xs font-bold bg-rose-100 text-rose-800";
      appendLog(err.message);
      runBtn.disabled = false;
    }
  });
});
