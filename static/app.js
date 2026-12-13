let latestRunId = null;

function showAlert(msg, type = "success") {
  const box = document.getElementById("alert-box");
  box.textContent = msg;
  box.className = `alert ${type}`;
  setTimeout(() => box.classList.add("hidden"), 6000);
}

function switchTab(tabId) {
  document.querySelectorAll(".tab-panel").forEach(p => p.classList.remove("active"));
  document.querySelectorAll(".nav-btn").forEach(b => b.classList.remove("active"));
  document.getElementById(tabId).classList.add("active");
  document.querySelector(`.nav-btn[data-tab="${tabId}"]`).classList.add("active");
  if (tabId === "tab-vault") loadAuditAndVault();
}

document.querySelectorAll(".nav-btn").forEach(btn => {
  btn.addEventListener("click", () => switchTab(btn.dataset.tab));
});

document.getElementById("pol-k_target").addEventListener("input", e => {
  document.getElementById("lbl-k").textContent = e.target.value;
});
document.getElementById("pol-epsilon").addEventListener("input", e => {
  document.getElementById("lbl-eps").textContent = parseFloat(e.target.value).toFixed(1);
});

function renderSource(data) {
  document.getElementById("kpi-raw-count").textContent = data.count;
  const direct = data.schema.filter(c => c.category.includes("Direct")).length;
  const qi = data.schema.filter(c => c.category.includes("Quasi")).length;
  const sa = data.schema.filter(c => c.category.includes("Sensitive")).length;
  document.getElementById("kpi-direct-count").textContent = direct;
  document.getElementById("kpi-qi-count").textContent = qi;
  document.getElementById("kpi-sa-count").textContent = sa;

  const schemaBody = document.getElementById("pii-schema-body");
  schemaBody.innerHTML = data.schema.map(c => {
    const cls = c.category.includes("Direct") ? "badge-danger"
      : c.category.includes("Quasi") ? "badge-warning"
      : c.category.includes("Sensitive") ? "badge-info" : "badge-neutral";
    return `<tr>
      <td class="mono">${c.column}</td>
      <td>${c.label}</td>
      <td><span class="badge ${cls}">${c.category}</span></td>
      <td>${c.sensitivity}</td>
      <td>${c.detection_method}</td>
      <td class="mono">${c.sample_value}</td>
      <td>${c.recommended_technique}</td>
    </tr>`;
  }).join("");

  const rawBody = document.getElementById("raw-preview-body");
  rawBody.innerHTML = data.preview.map(r => `<tr>
    <td class="mono">${r.record_code}</td>
    <td>${r.full_name}</td>
    <td class="mono">${r.cccd}</td>
    <td class="mono">${r.email}</td>
    <td class="mono">${r.phone}</td>
    <td class="mono">${r.bank_account}</td>
    <td>${r.age}</td>
    <td>${r.gender}</td>
    <td>${r.district}, ${r.city}</td>
    <td>${r.income}</td>
    <td>${r.diagnosis}</td>
  </tr>`).join("");
}

async function fetchSource() {
  const res = await fetch("/api/source");
  const data = await res.json();
  renderSource(data);
}

function getPolicyFromForm() {
  return {
    masking: {
      full_name: document.getElementById("pol-full_name").value,
      cccd: document.getElementById("pol-cccd").value,
      email: document.getElementById("pol-email").value,
      phone: document.getElementById("pol-phone").value,
      bank_account: document.getElementById("pol-bank_account").value,
    },
    anonymization: {
      k_target: parseInt(document.getElementById("pol-k_target").value, 10),
      age_level: parseInt(document.getElementById("pol-age_level").value, 10),
      location_level: parseInt(document.getElementById("pol-location_level").value, 10),
      auto_generalize: document.getElementById("pol-auto_generalize").checked,
      allow_suppression: document.getElementById("pol-allow_suppression").checked,
    },
    differential_privacy: {
      enabled: document.getElementById("pol-dp_enabled").checked,
      epsilon: parseFloat(document.getElementById("pol-epsilon").value),
      sensitivity: 5.0,
    },
  };
}

function renderETLResult(data) {
  latestRunId = data.run_id;
  document.getElementById("compare-run-id").textContent = data.run_id;
  document.getElementById("btn-export-csv").href = `/api/export/csv?run_id=${data.run_id}`;
  document.getElementById("btn-export-json").href = `/api/export/json?run_id=${data.run_id}`;

  const badge = document.getElementById("status-badge");
  const m = data.metrics;
  badge.textContent = m.after.k_satisfied
    ? `Đạt ${m.after.k_min}-Anonymity`
    : `Cảnh báo: k=${m.after.k_min}`;
  badge.className = `badge ${m.after.k_satisfied ? "badge-success" : "badge-warning"}`;

  // Processed preview table
  const procBody = document.getElementById("processed-preview-body");
  procBody.innerHTML = data.processed_preview.map(r => `<tr>
    <td class="mono">${r.record_code}</td>
    <td class="mono">${r.full_name}</td>
    <td class="mono">${r.cccd}</td>
    <td class="mono">${r.email}</td>
    <td class="mono">${r.phone}</td>
    <td class="mono">${r.bank_account}</td>
    <td>${r.age_group}</td>
    <td>${r.gender}</td>
    <td>${r.location}</td>
    <td>${r.income_dp}</td>
    <td>${r.diagnosis}</td>
    <td>${r.suppressed ? '<span class="badge badge-warning">Suppressed</span>' : '<span class="badge badge-success">Hợp lệ</span>'}</td>
  </tr>`).join("");

  // Diff first record
  if (data.raw_preview.length && data.processed_preview.length) {
    const raw0 = data.raw_preview[0];
    const p0 = data.processed_preview[0];
    const pol = data.policy;
    const rows = [
      ["Họ và tên", raw0.full_name, p0.full_name, `Data Masking (${pol.masking.full_name})`],
      ["Số CCCD", raw0.cccd, p0.cccd, `Data Masking (${pol.masking.cccd})`],
      ["Email", raw0.email, p0.email, `Data Masking (${pol.masking.email})`],
      ["Số điện thoại", raw0.phone, p0.phone, `Data Masking (${pol.masking.phone})`],
      ["Số thẻ ngân hàng", raw0.bank_account, p0.bank_account, `Data Masking (${pol.masking.bank_account})`],
      ["Tuổi (QI)", raw0.age, p0.age_group, `Generalization (Mức ${m.after.final_age_level})`],
      ["Địa chỉ (QI)", `${raw0.district}, ${raw0.city}`, p0.location, `Generalization (Mức ${m.after.final_location_level})`],
      ["Thu nhập (triệu VNĐ)", raw0.income, p0.income_dp, pol.differential_privacy.enabled ? `Laplace DP (ε=${pol.differential_privacy.epsilon})` : "Giữ nguyên"],
      ["Chẩn đoán bệnh", raw0.diagnosis, p0.diagnosis, `Bảo vệ qua ${m.after.k_min}-Anonymity & ${m.after.l_min}-Diversity`],
    ];
    document.getElementById("diff-body").innerHTML = rows.map(r => `<tr>
      <td><strong>${r[0]}</strong></td>
      <td class="mono">${r[1]}</td>
      <td class="mono">${r[2]}</td>
      <td>${r[3]}</td>
    </tr>`).join("");
  }

  // Metrics tab
  document.getElementById("m-k-achieved").textContent = `${m.after.k_min} (Mục tiêu ${data.anon_summary.k_target})`;
  document.getElementById("m-l-min").textContent = m.after.l_min;
  document.getElementById("m-risk-reduction").textContent = `-${m.after.risk_reduction_pct}%`;
  document.getElementById("m-utility").textContent = `${m.after.utility_retention_pct}%`;

  const mRows = [
    ["Kích thước lớp tương đương nhỏ nhất (k_min)", m.before.k_min, m.after.k_min],
    ["Số bản ghi duy nhất dễ tái định danh (k=1)", `${m.before.unique_records} (${m.before.unique_ratio_pct}%)`, `${m.after.unique_records} (${m.after.unique_ratio_pct}%)`],
    ["Rủi ro tấn công tối đa (Prosecutor Risk = 1/k)", `${m.before.prosecutor_risk_pct}%`, `${m.after.prosecutor_risk_pct}%`],
    ["Rủi ro tái định danh trung bình (Avg Risk)", `${m.before.avg_reid_risk_pct}%`, `${m.after.avg_reid_risk_pct}%`],
    ["Số bản ghi ngoại lai bị Suppression", "0", `${m.suppressed_records} / ${m.total_records}`],
    ["Thu nhập trung bình (triệu VNĐ)", m.before.income_mean, `${m.after.income_mean} (Lệch ${m.after.income_mean_error_pct}%)`],
    ["Độ lệch chuẩn Thu nhập", m.before.income_std, m.after.income_std],
    ["Độ mất mát thông tin (NCP)", "0%", `${m.after.info_loss_pct}%`],
  ];
  document.getElementById("metrics-table-body").innerHTML = mRows.map(r => `<tr>
    <td>${r[0]}</td><td>${r[1]}</td><td><strong>${r[2]}</strong></td>
  </tr>`).join("");

  document.getElementById("eq-classes-body").innerHTML = m.equivalence_classes.map(c => `<tr>
    <td>${c.age_group}</td>
    <td>${c.gender}</td>
    <td>${c.location}</td>
    <td><strong>${c.size}</strong></td>
    <td>${c.reid_risk_pct}%</td>
  </tr>`).join("");
}

async function runETL(goToCompare = true) {
  const policy = getPolicyFromForm();
  const res = await fetch("/api/run-etl", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ policy }),
  });
  const data = await res.json();
  if (!res.ok) {
    showAlert(data.error || "Lỗi khi chạy ETL", "error");
    return;
  }
  renderETLResult(data);
  showAlert(`Chạy ETL thành công (${data.run_id}): đạt ${data.metrics.after.k_min}-Anonymity, giảm ${data.metrics.after.risk_reduction_pct}% rủi ro tái định danh.`);
  if (goToCompare) switchTab("tab-compare");
}

async function loadAuditAndVault() {
  const res = await fetch("/api/audit");
  const data = await res.json();
  document.getElementById("vault-list-body").innerHTML = data.tokens.map(t => `<tr>
    <td><span class="token-link" onclick="selectToken('${t.token}')">${t.token}</span></td>
    <td>${t.field_name}</td>
    <td class="mono">${t.encrypted_value.slice(0, 26)}...</td>
  </tr>`).join("") || '<tr><td colspan="3">Chưa có token nào (hãy chạy ETL với chế độ Tokenization).</td></tr>';

  document.getElementById("audit-body").innerHTML = data.logs.map(l => `<tr>
    <td class="mono">${l.timestamp}</td>
    <td class="mono">${l.run_id}</td>
    <td>${l.action}</td>
    <td>${l.record_count}</td>
    <td>${l.k_achieved || "-"}</td>
    <td>${l.epsilon || "-"}</td>
    <td>${l.risk_before ? `${l.risk_before}% → ${l.risk_after}%` : "-"}</td>
  </tr>`).join("");
}

window.selectToken = function (tok) {
  document.getElementById("vault-token").value = tok;
};

document.getElementById("btn-load-sample").addEventListener("click", async () => {
  const count = parseInt(document.getElementById("sample-count").value, 10) || 60;
  const res = await fetch("/api/load-sample", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ count }),
  });
  const data = await res.json();
  if (res.ok) {
    renderSource(data);
    showAlert(`Đã sinh và nạp thành công ${data.count} bản ghi dữ liệu mẫu.`);
  } else {
    showAlert(data.error || "Lỗi nạp dữ liệu mẫu", "error");
  }
});

document.getElementById("csv-file-input").addEventListener("change", async e => {
  const file = e.target.files[0];
  if (!file) return;
  const text = await file.text();
  const res = await fetch("/api/upload-csv", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ csv_text: text }),
  });
  const data = await res.json();
  if (res.ok) {
    renderSource(data);
    showAlert(`Đã nạp thành công ${data.count} bản ghi từ file ${file.name}.`);
  } else {
    showAlert(data.error || "File CSV không hợp lệ", "error");
  }
  e.target.value = "";
});

document.getElementById("btn-run-etl").addEventListener("click", () => runETL(true));
document.getElementById("btn-run-quick").addEventListener("click", () => runETL(true));

document.getElementById("btn-detokenize").addEventListener("click", async () => {
  const token = document.getElementById("vault-token").value.trim();
  const admin_key = document.getElementById("vault-key").value.trim();
  const out = document.getElementById("vault-result");
  const res = await fetch("/api/detokenize", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ token, admin_key }),
  });
  const data = await res.json();
  out.classList.remove("hidden");
  if (res.ok) {
    const r = data.result;
    out.style.background = "#ecfdf5";
    out.style.borderColor = "#a7f3d0";
    out.innerHTML = `<strong>Giải mã hợp lệ (${r.cipher_suite}):</strong><br/>Token: <code>${r.token}</code> &rarr; Giá trị gốc (${r.field_name}): <strong><code>${r.original_value}</code></strong>`;
  } else {
    out.style.background = "#fef2f2";
    out.style.borderColor = "#fecaca";
    out.innerHTML = `<strong>Từ chối / Lỗi:</strong> ${data.error}`;
  }
  loadAuditAndVault();
});

fetchSource();
