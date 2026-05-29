/* main.js — SecureAuth frontend */

// ── Password show/hide toggle ──────────────────────────────────
function togglePassword(fieldId, btn) {
  const field = document.getElementById(fieldId);
  if (!field) return;
  const isHidden = field.type === "password";
  field.type = isHidden ? "text" : "password";
  btn.textContent = isHidden ? "🙈" : "👁";
}

// ── Password strength checker ──────────────────────────────────
function checkStrength(password) {
  const fill  = document.getElementById("pw-strength-fill");
  const label = document.getElementById("pw-strength-label");
  if (!fill || !label) return;

  let score = 0;
  const checks = {
    "req-len":     password.length >= 8,
    "req-upper":   /[A-Z]/.test(password),
    "req-lower":   /[a-z]/.test(password),
    "req-digit":   /\d/.test(password),
    "req-special": /[!@#$%^&*()_+\-=\[\]{};':"\\|,.<>\/?]/.test(password),
  };

  // Update requirement indicators
  for (const [id, passed] of Object.entries(checks)) {
    const el = document.getElementById(id);
    if (el) {
      el.classList.toggle("req-ok", passed);
    }
    if (passed) score++;
  }

  // Bonus for length
  if (password.length >= 12) score++;
  if (password.length >= 16) score++;

  const levels = [
    { max: 1, color: "#f85149", label: "Very Weak",  width: "15%" },
    { max: 3, color: "#f85149", label: "Weak",        width: "30%" },
    { max: 4, color: "#e3b341", label: "Fair",        width: "55%" },
    { max: 5, color: "#e3b341", label: "Good",        width: "70%" },
    { max: 6, color: "#3fb950", label: "Strong",      width: "85%" },
    { max: 9, color: "#3fb950", label: "Very Strong", width: "100%" },
  ];

  const level = levels.find(l => score <= l.max) || levels[levels.length - 1];
  fill.style.width      = level.width;
  fill.style.background = level.color;
  label.textContent     = password.length > 0 ? level.label : "";
  label.style.color     = level.color;
}

// ── Auto-dismiss flash messages after 5 seconds ────────────────
document.addEventListener("DOMContentLoaded", () => {
  document.querySelectorAll(".alert").forEach(alert => {
    setTimeout(() => {
      alert.style.opacity = "0";
      alert.style.transition = "opacity .4s";
      setTimeout(() => alert.remove(), 400);
    }, 5000);
  });
});
