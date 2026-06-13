/* =========================================================
   Password Strength Analyzer — analyzer.js
   All logic runs client-side. No data leaves the browser.
   ========================================================= */

// ── Common passwords list (top 50 most used) ──────────────
const COMMON_PASSWORDS = new Set([
  "password","123456","12345678","qwerty","abc123","monkey","1234567",
  "letmein","trustno1","dragon","baseball","iloveyou","master","sunshine",
  "ashley","bailey","passw0rd","shadow","123123","654321","superman",
  "qazwsx","michael","football","password1","1q2w3e4r","qwertyuiop",
  "mustang","access","hello","batman","princess","login","solo","starwars",
  "welcome","password123","admin","pass","test","1234","12345","111111",
  "000000","qwerty123","admin123","root","toor","pass123"
]);

// ── Repeated-pattern detector ─────────────────────────────
function hasRepeatedPatterns(pw) {
  // Catches "aaa", "abababab", "1234123412341234", etc.
  if (/(.)\1{2,}/.test(pw)) return true;                 // 3+ same chars
  if (/(..+)\1{2,}/.test(pw)) return true;               // repeating group
  const sequences = "abcdefghijklmnopqrstuvwxyz0123456789";
  for (let i = 0; i < pw.length - 3; i++) {
    const slice = pw.slice(i, i + 4).toLowerCase();
    if (sequences.includes(slice)) return true;            // 4-char ascending
    if (sequences.includes(slice.split("").reverse().join(""))) return true;
  }
  return false;
}

// ── Entropy calculator ────────────────────────────────────
function calcEntropy(pw) {
  let pool = 0;
  if (/[a-z]/.test(pw)) pool += 26;
  if (/[A-Z]/.test(pw)) pool += 26;
  if (/[0-9]/.test(pw)) pool += 10;
  if (/[^a-zA-Z0-9]/.test(pw)) pool += 32;
  return pool === 0 ? 0 : Math.round(pw.length * Math.log2(pool));
}

// ── Crack-time estimator ──────────────────────────────────
function estimateCrackTime(entropy) {
  // Assumes 10 billion guesses/sec (fast offline attack)
  const guesses = Math.pow(2, entropy);
  const seconds = guesses / 1e10;
  if (seconds < 1)         return "less than a second";
  if (seconds < 60)        return Math.round(seconds) + " seconds";
  if (seconds < 3600)      return Math.round(seconds / 60) + " minutes";
  if (seconds < 86400)     return Math.round(seconds / 3600) + " hours";
  if (seconds < 2592000)   return Math.round(seconds / 86400) + " days";
  if (seconds < 31536000)  return Math.round(seconds / 2592000) + " months";
  if (seconds < 1e9)       return Math.round(seconds / 31536000) + " years";
  if (seconds < 1e12)      return "centuries";
  return "practically forever";
}

// ── Check all requirements ────────────────────────────────
function checkRequirements(pw) {
  return {
    length:    pw.length >= 8,
    uppercase: /[A-Z]/.test(pw),
    lowercase: /[a-z]/.test(pw),
    number:    /[0-9]/.test(pw),
    special:   /[^a-zA-Z0-9]/.test(pw),
    length16:  pw.length >= 16,
    noCommon:  !COMMON_PASSWORDS.has(pw.toLowerCase()),
    noRepeat:  !hasRepeatedPatterns(pw),
  };
}

// ── Score password (0–4) ──────────────────────────────────
function scorePassword(pw, checks) {
  if (pw.length === 0) return -1;
  const entropy = calcEntropy(pw);
  let score = 0;
  if (entropy >= 28) score++;
  if (entropy >= 36) score++;
  if (entropy >= 60) score++;
  if (entropy >= 80) score++;
  // Penalise common / patterned passwords
  if (!checks.noCommon || !checks.noRepeat) score = Math.max(0, score - 1);
  return Math.min(score, 4);
}

const STRENGTH_META = [
  { label: "Very Weak",   cls: "very-weak",   color: "#f43f5e", pct: 10 },
  { label: "Weak",        cls: "weak",         color: "#f97316", pct: 30 },
  { label: "Fair",        cls: "fair",         color: "#fbbf24", pct: 55 },
  { label: "Strong",      cls: "strong",       color: "#34d399", pct: 78 },
  { label: "Very Strong", cls: "very-strong",  color: "#4f8ef7", pct: 100 },
];

// ── Password generator ────────────────────────────────────
const CHARS = {
  upper:   "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
  lower:   "abcdefghijklmnopqrstuvwxyz",
  digits:  "0123456789",
  special: "!@#$%^&*()-_=+[]{}|;:,.<>?",
};
const ALL_CHARS = CHARS.upper + CHARS.lower + CHARS.digits + CHARS.special;

function secureRandom(max) {
  const arr = new Uint32Array(1);
  crypto.getRandomValues(arr);
  return arr[0] % max;
}

function generatePassword(length = 20) {
  // Guarantee at least one from each category
  let pw = [
    CHARS.upper[secureRandom(CHARS.upper.length)],
    CHARS.lower[secureRandom(CHARS.lower.length)],
    CHARS.digits[secureRandom(CHARS.digits.length)],
    CHARS.special[secureRandom(CHARS.special.length)],
  ];
  for (let i = pw.length; i < length; i++) {
    pw.push(ALL_CHARS[secureRandom(ALL_CHARS.length)]);
  }
  // Fisher-Yates shuffle
  for (let i = pw.length - 1; i > 0; i--) {
    const j = secureRandom(i + 1);
    [pw[i], pw[j]] = [pw[j], pw[i]];
  }
  return pw.join("");
}

function generateSuggestions(count = 4) {
  return Array.from({ length: count }, () => generatePassword(20));
}

// ── SHA-256 hash (for local reuse checking) ───────────────
async function sha256(text) {
  const enc = new TextEncoder();
  const buf = await crypto.subtle.digest("SHA-256", enc.encode(text));
  return Array.from(new Uint8Array(buf))
    .map(b => b.toString(16).padStart(2, "0"))
    .join("");
}

// =========================================================
//  UI
// =========================================================

const passwordInput   = document.getElementById("passwordInput");
const toggleBtn       = document.getElementById("toggleVisibility");
const strengthCard    = document.getElementById("strengthCard");
const checksCard      = document.getElementById("checksCard");
const suggestionsCard = document.getElementById("suggestionsCard");
const meterFill       = document.getElementById("meterFill");
const strengthBadge   = document.getElementById("strengthBadge");
const crackTime       = document.getElementById("crackTime");
const entropyDisplay  = document.getElementById("entropyDisplay");
const entropyValue    = document.getElementById("entropyValue");
const checklist       = document.getElementById("checklist");
const suggestionsList = document.getElementById("suggestionsList");
const regenerateBtn   = document.getElementById("regenerateBtn");
const saveBtn         = document.getElementById("saveBtn");
const clearBtn        = document.getElementById("clearBtn");
const historyStatus   = document.getElementById("historyStatus");
const historyList     = document.getElementById("historyList");

// ── Toggle password visibility ────────────────────────────
toggleBtn.addEventListener("click", () => {
  const isHidden = passwordInput.type === "password";
  passwordInput.type = isHidden ? "text" : "password";
  toggleBtn.textContent = isHidden ? "🙈" : "👁";
});

// ── Main analysis ─────────────────────────────────────────
passwordInput.addEventListener("input", () => {
  const pw = passwordInput.value;

  if (pw.length === 0) {
    strengthCard.style.display    = "none";
    checksCard.style.display      = "none";
    suggestionsCard.style.display = "none";
    entropyDisplay.style.display  = "none";
    return;
  }

  const checks  = checkRequirements(pw);
  const score   = scorePassword(pw, checks);
  const entropy = calcEntropy(pw);
  const meta    = STRENGTH_META[score];

  // Show cards
  strengthCard.style.display    = "";
  checksCard.style.display      = "";
  suggestionsCard.style.display = "";
  entropyDisplay.style.display  = "";

  // Entropy
  entropyValue.textContent = entropy;

  // Meter
  meterFill.style.width      = meta.pct + "%";
  meterFill.style.background = meta.color;

  // Badge
  strengthBadge.textContent = meta.label;
  strengthBadge.className   = "strength-badge " + meta.cls;

  // Crack time
  crackTime.textContent = `Estimated time to crack: ${estimateCrackTime(entropy)} (offline, fast attack)`;

  // Checklist
  checklist.querySelectorAll(".check-item").forEach(li => {
    const key = li.dataset.check;
    li.classList.toggle("pass", !!checks[key]);
  });

  // Suggestions (only regenerate if card was just shown or on explicit click)
  if (!suggestionsList.hasChildNodes() || suggestionsList.dataset.fresh === "false") {
    renderSuggestions();
    suggestionsList.dataset.fresh = "true";
  }
});

// ── Suggestions ───────────────────────────────────────────
function renderSuggestions() {
  const suggestions = generateSuggestions(4);
  suggestionsList.innerHTML = "";
  suggestions.forEach(s => {
    const item = document.createElement("div");
    item.className = "suggestion-item";

    const span = document.createElement("span");
    span.textContent = s;

    const btn = document.createElement("button");
    btn.className   = "copy-btn";
    btn.textContent = "Copy";
    btn.addEventListener("click", () => {
      navigator.clipboard.writeText(s).then(() => {
        btn.textContent = "Copied!";
        btn.classList.add("copied");
        setTimeout(() => { btn.textContent = "Copy"; btn.classList.remove("copied"); }, 2000);
      });
    });

    item.append(span, btn);
    suggestionsList.appendChild(item);
  });
}

regenerateBtn.addEventListener("click", renderSuggestions);

// ── Password history (local, hashed) ─────────────────────
let passwordHashes = JSON.parse(localStorage.getItem("pwHashes") || "[]");

function renderHistory() {
  historyList.innerHTML = "";
  passwordHashes.forEach(h => {
    const li = document.createElement("li");
    li.textContent = h;
    historyList.appendChild(li);
  });
}

renderHistory();

saveBtn.addEventListener("click", async () => {
  const pw = passwordInput.value;
  if (!pw) {
    historyStatus.className = "history-status warn";
    historyStatus.textContent = "Enter a password first.";
    return;
  }
  const hash = await sha256(pw);
  if (passwordHashes.includes(hash)) {
    historyStatus.className = "history-status warn";
    historyStatus.textContent = "⚠ This password has been used before!";
    return;
  }
  passwordHashes.push(hash);
  localStorage.setItem("pwHashes", JSON.stringify(passwordHashes));
  historyStatus.className = "history-status ok";
  historyStatus.textContent = "✓ Password hash saved.";
  renderHistory();
});

clearBtn.addEventListener("click", () => {
  passwordHashes = [];
  localStorage.removeItem("pwHashes");
  historyStatus.className = "history-status info";
  historyStatus.textContent = "History cleared.";
  renderHistory();
});

// ── Check reuse whenever user types ──────────────────────
passwordInput.addEventListener("input", async () => {
  const pw = passwordInput.value;
  if (!pw || passwordHashes.length === 0) return;
  const hash = await sha256(pw);
  if (passwordHashes.includes(hash)) {
    historyStatus.className = "history-status warn";
    historyStatus.textContent = "⚠ You've used this password before — pick a new one!";
  } else {
    historyStatus.className = "";
    historyStatus.textContent = "";
  }
});
