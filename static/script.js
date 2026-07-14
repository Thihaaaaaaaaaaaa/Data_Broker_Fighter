// ============================================================================
// Exposure Check — frontend
// No framework, no build step. Talks to /api/check-email and
// /api/check-password (same-origin proxies to XposedOrNot). The password
// path never sends a real password anywhere — it's hashed locally first.
// ============================================================================

function escapeHtml(str) {
  const div = document.createElement("div");
  div.textContent = str == null ? "" : String(str);
  return div.innerHTML;
}

function formatNumber(n) {
  const num = Number(n);
  return Number.isFinite(num) ? num.toLocaleString("en-US") : String(n);
}

function replayStampAnimation(stampEl) {
  stampEl.style.animation = "none";
  // Force reflow so the animation restarts on repeated checks.
  void stampEl.offsetWidth;
  stampEl.style.animation = "";
}

// ----------------------------------------------------------------------------
// Case number (cosmetic — purely client-side, no server round trip needed)
// ----------------------------------------------------------------------------

function generateCaseNumber() {
  const d = new Date();
  const y = d.getFullYear();
  const m = String(d.getMonth() + 1).padStart(2, "0");
  const day = String(d.getDate()).padStart(2, "0");
  const rand = Math.floor(Math.random() * 0xffff)
    .toString(16)
    .toUpperCase()
    .padStart(4, "0");
  return `${y}${m}${day}-${rand}`;
}

// ----------------------------------------------------------------------------
// Exhibit A — Email breach check
// ----------------------------------------------------------------------------

function renderEmailVerdict(data) {
  const stampEl = document.getElementById("email-stamp");
  const stampTextEl = document.getElementById("email-stamp-text");
  const detailEl = document.getElementById("email-verdict-detail");
  const verdictEl = document.getElementById("email-verdict");
  const listEl = document.getElementById("email-breach-list");

  stampEl.classList.remove("is-exposed");
  replayStampAnimation(stampEl);

  if (!data.found) {
    stampTextEl.textContent = "CLEAR";
    detailEl.textContent = "No matching records in the checked breach index.";
    listEl.innerHTML = "";
  } else {
    stampEl.classList.add("is-exposed");
    stampTextEl.textContent = "ON FILE";
    const n = data.breaches.length;
    const riskText = data.riskLabel ? ` · RISK: ${data.riskLabel.toUpperCase()}` : "";
    const pasteText = data.pasteCount
      ? ` Also appears in ${data.pasteCount} paste dump(s).`
      : "";
    detailEl.textContent = `${n} breach${n === 1 ? "" : "es"} on file${riskText}.${pasteText}`;

    listEl.innerHTML = data.breaches
      .map((b) => {
        const domainBit = b.domain
          ? ` <span style="color:var(--ink-soft);font-weight:400;">— ${escapeHtml(b.domain)}</span>`
          : "";
        const recordsBit = b.records ? ` · ${formatNumber(b.records)} records` : "";
        const descBit = b.description
          ? `<p class="evidence-desc">${escapeHtml(b.description)}</p>`
          : "";
        const tags = (b.exposedData || [])
          .map((tag) => `<span class="evidence-tag">${escapeHtml(tag)}</span>`)
          .join("");
        return `
          <article class="evidence-card">
            <div class="evidence-card-head">
              <h3>${escapeHtml(b.name)}${domainBit}</h3>
              <span class="evidence-date">${escapeHtml(b.date)}${recordsBit}</span>
            </div>
            ${descBit}
            <div class="evidence-tags">${tags}</div>
          </article>
        `;
      })
      .join("");
  }

  verdictEl.hidden = false;
}

function initEmailForm() {
  const form = document.getElementById("email-form");
  const input = document.getElementById("email-input");
  const errorEl = document.getElementById("email-error");
  const loadingEl = document.getElementById("email-loading");
  const verdictEl = document.getElementById("email-verdict");
  const submitBtn = document.getElementById("email-submit");

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const email = input.value.trim();

    errorEl.hidden = true;
    verdictEl.hidden = true;
    loadingEl.hidden = false;
    submitBtn.disabled = true;

    try {
      const res = await fetch(`/api/check-email?email=${encodeURIComponent(email)}`);
      const data = await res.json();

      if (!res.ok || !data.ok) {
        errorEl.textContent = data.error || "Something went wrong. Try again.";
        errorEl.hidden = false;
        return;
      }

      renderEmailVerdict(data);
    } catch (err) {
      errorEl.textContent = "Couldn't reach the check service. Check your connection and try again.";
      errorEl.hidden = false;
    } finally {
      loadingEl.hidden = true;
      submitBtn.disabled = false;
    }
  });
}

// ----------------------------------------------------------------------------
// Exhibit B — Password exposure check (hashed client-side, k-anonymity)
// ----------------------------------------------------------------------------

function renderPasswordVerdict(data) {
  const stampEl = document.getElementById("password-stamp");
  const stampTextEl = document.getElementById("password-stamp-text");
  const detailEl = document.getElementById("password-verdict-detail");
  const verdictEl = document.getElementById("password-verdict");

  stampEl.classList.remove("is-exposed");
  replayStampAnimation(stampEl);

  if (!data.found) {
    stampTextEl.textContent = "CLEAR";
    detailEl.textContent = "Not found in the checked exposed-password index.";
  } else {
    stampEl.classList.add("is-exposed");
    stampTextEl.textContent = "EXPOSED";
    const count = data.count ? formatNumber(data.count) : "multiple";
    const wl = data.inWordlist ? " It also appears in a common-password wordlist." : "";
    detailEl.textContent = `Seen ${count} time(s) across indexed breaches.${wl} Change it anywhere it's reused.`;
  }

  verdictEl.hidden = false;
}

function initPasswordForm() {
  const form = document.getElementById("password-form");
  const input = document.getElementById("password-input");
  const errorEl = document.getElementById("password-error");
  const loadingEl = document.getElementById("password-loading");
  const verdictEl = document.getElementById("password-verdict");
  const submitBtn = document.getElementById("password-submit");

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const pw = input.value;

    errorEl.hidden = true;
    verdictEl.hidden = true;

    if (!pw) {
      errorEl.textContent = "Enter a password to check.";
      errorEl.hidden = false;
      return;
    }

    if (typeof keccak512 !== "function") {
      errorEl.textContent =
        "The local hashing library didn't load — check your connection and reload the page.";
      errorEl.hidden = false;
      return;
    }

    loadingEl.hidden = false;
    submitBtn.disabled = true;

    // Hashing happens entirely in this browser. Only a 10-character prefix
    // of the hash is ever sent anywhere.
    const fullHash = keccak512(pw);
    const prefix = fullHash.substring(0, 10);
    input.value = "";

    try {
      const res = await fetch(`/api/check-password?prefix=${prefix}`);
      const data = await res.json();

      if (!res.ok || !data.ok) {
        errorEl.textContent = data.error || "Something went wrong. Try again.";
        errorEl.hidden = false;
        return;
      }

      renderPasswordVerdict(data);
    } catch (err) {
      errorEl.textContent = "Couldn't reach the check service. Check your connection and try again.";
      errorEl.hidden = false;
    } finally {
      loadingEl.hidden = true;
      submitBtn.disabled = false;
    }
  });
}

// ----------------------------------------------------------------------------
// Exhibit C — Data broker directory + listing finder
// ----------------------------------------------------------------------------

const BROKERS = [
  {
    name: "Whitepages",
    blurb: "The highest-traffic people-search result for most name searches.",
    url: "https://www.whitepages.com/suppression_requests",
  },
  {
    name: "Spokeo",
    blurb: "Aggregates listings from 120+ sources into one profile.",
    url: "https://www.spokeo.com/optout",
  },
  {
    name: "BeenVerified",
    blurb: "One opt-out here also covers sister sites PeopleLooker and PeopleSmart.",
    url: "https://www.beenverified.com/f/optout/search",
  },
  {
    name: "TruePeopleSearch",
    blurb: "Free public search — no login needed to view a listing.",
    url: "https://www.truepeoplesearch.com/removal",
  },
  {
    name: "FastPeopleSearch",
    blurb: "Sister site to TruePeopleSearch, same removal process.",
    url: "https://www.fastpeoplesearch.com/removal",
  },
  {
    name: "Nuwber",
    blurb: "Regularly surfaces on page one of results for name searches.",
    url: "https://nuwber.com/removal",
  },
  {
    name: "Radaris",
    blurb: "One of the more aggressive profile aggregators.",
    url: "https://radaris.com/ng/control/privacy",
    note: "Requires creating a free account first.",
  },
  {
    name: "PeopleFinder",
    blurb: "Straightforward, form-based removal.",
    url: "https://www.peoplefinder.com/optout.php",
  },
  {
    name: "PeopleConnect family",
    blurb: "Covers Intelius, Instant Checkmate, TruthFinder, and USSearch at once.",
    url: "https://suppression.peopleconnect.us",
    note: "One request suppresses all four sister sites.",
  },
  {
    name: "MyLife",
    blurb: 'Publishes "reputation profiles" pulled from public records.',
    url: "https://www.mylife.com/",
    note: "Removal here tends to take longer than most.",
  },
  {
    name: "LexisNexis",
    blurb: "Feeds background checks used by employers and insurers.",
    url: "https://www.lexisnexis.com/privacy/request-to-opt-out",
    note: "Requires ID verification.",
  },
  {
    name: "Acxiom",
    blurb: "A wholesale data aggregator many people-search sites resell from.",
    url: "https://isapps.acxiom.com/optout/optout.aspx",
    note: "Opting out here can reduce re-listing elsewhere.",
  },
];

function renderBrokerDirectory() {
  const el = document.getElementById("broker-directory");
  el.innerHTML = BROKERS.map(
    (b) => `
      <article class="broker-card">
        <h4>${escapeHtml(b.name)}</h4>
        <p>${escapeHtml(b.blurb)}</p>
        ${b.note ? `<p class="broker-note">${escapeHtml(b.note)}</p>` : ""}
        <a class="broker-optout" href="${b.url}" target="_blank" rel="noopener">OPT OUT →</a>
      </article>
    `
  ).join("");
}

function initBrokerFinder() {
  const nameInput = document.getElementById("broker-name");
  const locationInput = document.getElementById("broker-location");
  const button = document.getElementById("broker-generate");
  const outputEl = document.getElementById("broker-links-output");

  button.addEventListener("click", () => {
    const name = nameInput.value.trim();
    const location = locationInput.value.trim();

    if (!name) {
      nameInput.focus();
      return;
    }

    const nameDash = name.replace(/\s+/g, "-");
    const nameQ = encodeURIComponent(name);
    const locQ = encodeURIComponent(location);

    const links = [
      {
        label: "TruePeopleSearch",
        url: `https://www.truepeoplesearch.com/results?name=${nameQ}${
          location ? `&citystatezip=${locQ}` : ""
        }`,
      },
      {
        label: "Whitepages",
        url: `https://www.whitepages.com/name/${encodeURIComponent(nameDash)}`,
      },
      {
        label: "Spokeo",
        url: `https://www.spokeo.com/search?q=${nameQ}${location ? `%20${locQ}` : ""}`,
      },
      {
        label: "FastPeopleSearch",
        url: `https://www.fastpeoplesearch.com/name/${encodeURIComponent(nameDash)}`,
      },
    ];

    outputEl.innerHTML = links
      .map(
        (l) =>
          `<a class="finder-link-btn" href="${l.url}" target="_blank" rel="noopener">${escapeHtml(
            l.label
          )} →</a>`
      )
      .join("");
    outputEl.hidden = false;
  });
}

// ----------------------------------------------------------------------------
// Init
// ----------------------------------------------------------------------------

document.addEventListener("DOMContentLoaded", () => {
  const caseNumberEl = document.getElementById("case-number");
  if (caseNumberEl) caseNumberEl.textContent = generateCaseNumber();

  initEmailForm();
  initPasswordForm();
  renderBrokerDirectory();
  initBrokerFinder();
});
