(function () {
  "use strict";

  const HISTORY_KEY = "linkguard.recentChecks.v1";
  const HISTORY_LIMIT = 5;
  const suspiciousKeywords = ["login", "verify", "free"];
  const knownBrands = [
    { name: "PayPal", domain: "paypal.com" },
    { name: "Google", domain: "google.com" },
    { name: "Microsoft", domain: "microsoft.com" },
    { name: "Apple", domain: "apple.com" },
    { name: "Amazon", domain: "amazon.com" },
    { name: "Facebook", domain: "facebook.com" },
    { name: "Instagram", domain: "instagram.com" },
    { name: "Netflix", domain: "netflix.com" },
    { name: "Bank of America", domain: "bankofamerica.com" }
  ];

  const form = document.querySelector("#scan-form");
  const input = document.querySelector("#url-input");
  const error = document.querySelector("#form-error");
  const report = document.querySelector("#report");
  const backendStatus = document.querySelector("#backend-status");
  const submitButton = form.querySelector('button[type="submit"]');
  const historyList = document.querySelector("#history-list");
  const historyCount = document.querySelector("#history-count");
  const clearHistoryButton = document.querySelector("#clear-history");
  let history = [];

  function riskClass(level) {
    return "risk-" + level.toLowerCase();
  }

  function normalizeAndParse(value) {
    const trimmed = value.trim();
    if (!trimmed) {
      throw new Error("Paste a link to check.");
    }

    const schemeMatch = /^([a-zA-Z][a-zA-Z\d+.-]*):/.exec(trimmed);
    const hasHostPort = /^[^/?#]+:\d+(?:[/?#]|$)/.test(trimmed);
    if (schemeMatch && !trimmed.slice(schemeMatch[0].length).startsWith("//") && !hasHostPort) {
      throw new Error("Only web links using http or https can be checked.");
    }

    const hasScheme = Boolean(schemeMatch && !hasHostPort);
    const candidate = hasScheme ? trimmed : "https://" + trimmed;
    let parsed;

    try {
      parsed = new URL(candidate);
    } catch (parseError) {
      throw new Error("That doesn’t look like a valid URL. Check it and try again.");
    }

    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      throw new Error("Only web links using http or https can be checked.");
    }

    if (!parsed.hostname || (!parsed.hostname.includes(".") && !isIpAddress(parsed.hostname))) {
      throw new Error("Enter a complete web address, such as example.com.");
    }

    return { parsed: parsed, hasScheme: hasScheme, original: trimmed };
  }

  function isIpAddress(hostname) {
    const host = hostname.replace(/^\[|\]$/g, "");
    if (host.indexOf(":") !== -1) {
      return true;
    }
    return /^(?:\d{1,3}\.){3}\d{1,3}$/.test(host);
  }

  function findBrandMismatch(hostname) {
    const host = hostname.toLowerCase().replace(/\.$/, "");
    return knownBrands.find(function (brand) {
      const brandLabel = brand.domain.split(".")[0];
      const mentionsBrand = host.split(".").some(function (label) {
        return label.includes(brandLabel);
      });
      const officialDomain = host === brand.domain || host.endsWith("." + brand.domain);
      return mentionsBrand && !officialDomain;
    });
  }

  function analyzeUrl(entry) {
    const parsed = entry.parsed;
    const hostname = parsed.hostname.toLowerCase().replace(/\.$/, "");
    const flags = [];
    let score = 0;

    function addFlag(title, explanation, points) {
      flags.push({ title: title, explanation: explanation });
      score += points;
    }

    if (entry.original.length > 100) {
      addFlag(
        "Unusually long URL",
        "This link is " + entry.original.length + " characters long. Long addresses can hide the real destination or make misleading details harder to spot.",
        15
      );
    }

    if (!isIpAddress(hostname)) {
      const labels = hostname.split(".").filter(Boolean);
      const subdomainCount = Math.max(0, labels.length - 2);
      if (subdomainCount > 3) {
        addFlag(
          "Many subdomains",
          "The address has " + subdomainCount + " subdomain levels. Extra layers can disguise which site actually controls the address.",
          15
        );
      }
    }

    if (isIpAddress(hostname)) {
      addFlag(
        "IP address instead of a domain",
        "This link points directly to an IP address rather than a recognizable domain name, which is uncommon for legitimate sign-in pages.",
        30
      );
    }

    const searchableUrl = (hostname + parsed.pathname + parsed.search + parsed.hash).toLowerCase();
    const foundKeywords = suspiciousKeywords.filter(function (keyword) {
      return searchableUrl.includes(keyword);
    });
    if (foundKeywords.length) {
      addFlag(
        "Suspicious wording",
        "The URL contains " + foundKeywords.map(function (word) {
          return "“" + word + "”";
        }).join(", ") + ". These words are sometimes used to create urgency or attract clicks; context matters.",
        20
      );
    }

    const brandMismatch = findBrandMismatch(hostname);
    if (brandMismatch) {
      addFlag(
        "Possible brand impersonation",
        "“" + brandMismatch.name + "” appears in this address, but the domain is not " + brandMismatch.domain + " or a subdomain of it. Check the domain carefully.",
        30
      );
    }

    if (!entry.hasScheme) {
      addFlag(
        "HTTPS not specified",
        "No protocol was included in the pasted link, so its use of HTTPS cannot be confirmed from the text provided.",
        15
      );
    } else if (parsed.protocol !== "https:") {
      addFlag(
        "Not using HTTPS",
        "This link uses HTTP, which does not encrypt the connection between your browser and the website.",
        15
      );
    }

    score = Math.min(score, 100);
    const level = score >= 45 ? "High" : score >= 20 ? "Medium" : "Low";

    return {
      url: parsed.href,
      hostname: hostname,
      score: score,
      level: level,
      flags: flags,
      checkedAt: Date.now()
    };
  }

  function updateRisk(result) {
    result.score = Math.min(result.score, 100);
    result.level = result.score >= 45 ? "High" : result.score >= 20 ? "Medium" : "Low";
  }

  async function checkBlocklist(hostname) {
    let response;
    try {
      response = await fetch("/api/check", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ domain: hostname })
      });
    } catch (requestError) {
      throw new Error("Local blocklist check unavailable. Start the app with the Python server; browser-only checks are shown.");
    }

    let data;
    try {
      data = await response.json();
    } catch (parseError) {
      throw new Error("The local blocklist service returned an invalid response.");
    }

    if (!response.ok) {
      throw new Error(data && typeof data.error === "string" ? data.error : "The local blocklist check failed.");
    }
    if (!data || typeof data.blocked !== "boolean" || (data.blocked && typeof data.match !== "string")) {
      throw new Error("The local blocklist service returned an invalid response.");
    }

    return data;
  }

  function appendText(parent, tagName, className, text) {
    const element = document.createElement(tagName);
    if (className) {
      element.className = className;
    }
    element.textContent = text;
    parent.appendChild(element);
    return element;
  }

  function renderReport(result) {
    report.replaceChildren();

    const section = document.createElement("section");
    section.className = "report-result";
    section.setAttribute("aria-label", "Scan report");

    const top = document.createElement("div");
    top.className = "report-top";
    const urlBlock = document.createElement("div");
    appendText(urlBlock, "div", "report-label", "Scanned address");
    appendText(urlBlock, "div", "scanned-url", result.url);
    top.appendChild(urlBlock);

    const badge = document.createElement("div");
    badge.className = "risk-badge " + riskClass(result.level);
    badge.setAttribute("aria-label", result.level + " risk, score " + result.score + " out of 100");
    appendText(badge, "strong", "", result.level + " risk");
    appendText(badge, "span", "", result.score + " / 100");
    top.appendChild(badge);
    section.appendChild(top);

    const track = document.createElement("div");
    track.className = "score-track";
    track.setAttribute("role", "meter");
    track.setAttribute("aria-label", "Risk score");
    track.setAttribute("aria-valuemin", "0");
    track.setAttribute("aria-valuemax", "100");
    track.setAttribute("aria-valuenow", String(result.score));
    const fill = document.createElement("div");
    fill.className = "score-fill " + riskClass(result.level);
    fill.style.width = result.score + "%";
    track.appendChild(fill);
    section.appendChild(track);

    const caption = document.createElement("div");
    caption.className = "score-caption";
    appendText(caption, "span", "", "LOW");
    appendText(caption, "span", "", "RISK SCORE");
    appendText(caption, "span", "", "HIGH");
    section.appendChild(caption);

    const summary = result.flags.length
      ? "We found " + result.flags.length + " warning " + (result.flags.length === 1 ? "sign" : "signs") + ". A higher score means more of these common signals were present."
      : result.blocklistChecked
        ? "No browser-based warning signs or local blocklist match were detected. This does not confirm the site is legitimate or safe."
        : "No browser-based warning signs were detected, but the local blocklist was not checked.";
    appendText(section, "p", "report-summary", summary);

    if (result.flags.length) {
      appendText(section, "h3", "flags-heading", "What we noticed");
      const list = document.createElement("ul");
      list.className = "flag-list";
      result.flags.forEach(function (flag) {
        const item = document.createElement("li");
        item.className = "flag-item";
        appendText(item, "span", "flag-marker", "!");
        const copy = document.createElement("div");
        appendText(copy, "strong", "", flag.title);
        appendText(copy, "p", "", flag.explanation);
        item.appendChild(copy);
        list.appendChild(item);
      });
      section.appendChild(list);
    } else {
      const clear = document.createElement("div");
      clear.className = "all-clear";
      appendText(clear, "span", "all-clear-mark", "✓");
      appendText(clear, "span", "", "No common red flags found in this URL. Stay cautious with unexpected links, even when they look familiar.");
      section.appendChild(clear);
    }

    report.appendChild(section);
  }

  function formatTime(timestamp) {
    const date = new Date(timestamp);
    return date.toLocaleTimeString([], { hour: "numeric", minute: "2-digit" });
  }

  function renderHistory() {
    historyList.replaceChildren();
    historyCount.textContent = String(history.length);
    clearHistoryButton.hidden = history.length === 0;

    if (!history.length) {
      appendText(historyList, "p", "history-empty", "Your recent checks will show up here.");
      return;
    }

    history.forEach(function (item) {
      const button = document.createElement("button");
      button.type = "button";
      button.className = "history-item";
      button.setAttribute("aria-label", "Check " + item.url + " again. " + item.level + " risk.");
      const dot = document.createElement("span");
      dot.className = "history-status " + riskClass(item.level);
      dot.setAttribute("aria-hidden", "true");
      button.appendChild(dot);
      appendText(button, "span", "history-url", item.url);
      appendText(button, "span", "history-risk", item.level + " · " + item.score);
      appendText(button, "span", "history-time", formatTime(item.checkedAt));
      button.addEventListener("click", function () {
        input.value = item.url;
        scan(item.url);
      });
      historyList.appendChild(button);
    });
  }

  function showStorageNotice(message) {
    const notice = document.querySelector("#storage-notice");
    if (notice) {
      notice.textContent = message;
      return;
    }
    const element = document.createElement("p");
    element.id = "storage-notice";
    element.className = "form-error";
    element.setAttribute("role", "status");
    element.textContent = message;
    document.querySelector(".trust-footnote").before(element);
  }

  function saveHistory() {
    try {
      window.localStorage.setItem(HISTORY_KEY, JSON.stringify(history));
    } catch (storageError) {
      showStorageNotice("History could not be saved in this browser. You can still check links.");
    }
  }

  function loadHistory() {
    try {
      const saved = window.localStorage.getItem(HISTORY_KEY);
      if (!saved) {
        return;
      }
      const parsed = JSON.parse(saved);
      if (!Array.isArray(parsed)) {
        throw new Error("Saved history is not a list.");
      }
      history = parsed.filter(function (item) {
        return item
          && typeof item.url === "string"
          && typeof item.level === "string"
          && ["Low", "Medium", "High"].includes(item.level)
          && Number.isFinite(item.score)
          && Number.isFinite(item.checkedAt);
      }).slice(0, HISTORY_LIMIT);
    } catch (storageError) {
      history = [];
      showStorageNotice("Saved history could not be read. New checks will still work.");
    }
  }

  async function scan(value) {
    error.textContent = "";
    backendStatus.hidden = true;
    backendStatus.textContent = "";
    let entry;
    let result;
    try {
      entry = normalizeAndParse(value);
      result = analyzeUrl(entry);
    } catch (scanError) {
      error.textContent = scanError.message;
      input.focus();
      return;
    }

    submitButton.disabled = true;
    try {
      const blocklistResult = await checkBlocklist(entry.parsed.hostname);
      result.blocklistChecked = true;
      if (blocklistResult.blocked) {
        result.flags.push({
          title: "Listed in local blocklist",
          explanation: "This hostname matches the local blocklist entry “" + blocklistResult.match + "”. Avoid opening this link.",
          points: 50
        });
        result.score += 50;
        updateRisk(result);
      }
    } catch (blocklistError) {
      backendStatus.textContent = blocklistError.message;
      backendStatus.hidden = false;
    } finally {
      submitButton.disabled = false;
    }

    result.checkedAt = Date.now();
    renderReport(result);
    history = [result].concat(history.filter(function (item) {
      return item.url !== result.url;
    })).slice(0, HISTORY_LIMIT);
    renderHistory();
    saveHistory();
  }

  form.addEventListener("submit", function (event) {
    event.preventDefault();
    scan(input.value);
  });

  clearHistoryButton.addEventListener("click", function () {
    history = [];
    renderHistory();
    try {
      window.localStorage.removeItem(HISTORY_KEY);
    } catch (storageError) {
      showStorageNotice("History was cleared from this page, but browser storage could not be updated.");
    }
  });

  loadHistory();
  renderHistory();
}());
