/**
 * alerts.js — Alert Table Management
 * AI-Powered Network Intrusion Detection System
 */

"use strict";

// ── Search / Filter ────────────────────────────────────────────────────────────
const searchInput = document.getElementById("search-input");
if (searchInput) {
  searchInput.addEventListener("input", function () {
    const term = this.value.toLowerCase();
    const rows = document.querySelectorAll(".alert-row");
    rows.forEach(row => {
      const type = (row.dataset.type || "").toLowerCase();
      const src  = (row.dataset.src  || "").toLowerCase();
      const text = row.textContent.toLowerCase();
      row.style.display = (text.includes(term) || type.includes(term) || src.includes(term))
        ? "" : "none";
    });
  });
}

// ── Acknowledge Alert ──────────────────────────────────────────────────────────
window.ackAlert = function(alertId, btn) {
  fetch(`/api/alerts/${alertId}`, {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ acknowledged: true })
  })
  .then(r => r.json())
  .then(() => {
    // Update status chip in the row
    const row = btn.closest(".alert-row");
    if (row) {
      const chip = row.querySelector(".status-chip");
      if (chip) {
        chip.className = "status-chip acked";
        chip.textContent = "Acked";
      }
    }
    btn.style.opacity = "0.3";
    btn.disabled = true;
  })
  .catch(err => console.error("Ack failed:", err));
};

// ── Delete Alert ───────────────────────────────────────────────────────────────
window.delAlert = function(alertId, btn) {
  fetch(`/api/alerts/${alertId}`, { method: "DELETE" })
  .then(r => r.json())
  .then(() => {
    const row = btn.closest(".alert-row");
    if (row) {
      row.style.transition = "opacity 0.3s, transform 0.3s";
      row.style.opacity = "0";
      row.style.transform = "translateX(20px)";
      setTimeout(() => row.remove(), 320);
    }
  })
  .catch(err => console.error("Delete failed:", err));
};

// ── Real-time new alert append ─────────────────────────────────────────────────
window.addEventListener("nids:alert", (e) => {
  const alert = e.detail;
  const tbody = document.getElementById("alerts-tbody");
  if (!tbody) return;

  const dt = alert.timestamp
    ? alert.timestamp.substring(0, 19).replace("T", " ")
    : new Date().toLocaleString();

  const sev = (alert.severity || "LOW").toLowerCase();
  const proto = (alert.protocol || "TCP").toLowerCase();
  const conf = Math.round((alert.confidence || 0) * 100);

  const row = document.createElement("tr");
  row.className = "alert-row";
  row.dataset.id   = alert.id || "";
  row.dataset.type = alert.attack_type || "";
  row.dataset.src  = alert.src_ip || "";
  row.style.animation = "feedSlide 0.3s ease";

  row.innerHTML = `
    <td><span class="severity-badge ${sev}">${alert.severity}</span></td>
    <td class="font-mono text-sm">${alert.attack_type}</td>
    <td class="font-mono text-cyan">${alert.src_ip}</td>
    <td class="font-mono">${alert.dst_ip}</td>
    <td><span class="proto-badge ${proto}">${alert.protocol}</span></td>
    <td>
      <div class="conf-bar-wrap">
        <div class="conf-bar" style="width:${conf}%"></div>
        <span>${conf}%</span>
      </div>
    </td>
    <td class="text-muted font-mono text-sm">${dt}</td>
    <td><span class="status-chip new">New</span></td>
    <td>
      <div class="action-btns">
        <button class="action-btn ack-btn" title="Acknowledge">✓</button>
        <button class="action-btn del-btn" title="Delete">✕</button>
      </div>
    </td>`;

  // Attach listeners to dynamic buttons
  const ackBtn = row.querySelector(".ack-btn");
  const delBtn = row.querySelector(".del-btn");

  if (ackBtn) ackBtn.onclick = () => {
    if (alert.id) window.ackAlert(alert.id, ackBtn);
  };
  if (delBtn) delBtn.onclick = () => {
    if (alert.id) window.delAlert(alert.id, delBtn);
  };

  tbody.prepend(row);
});
