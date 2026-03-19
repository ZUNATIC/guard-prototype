const DEFAULT_BLOCKED_DOMAINS = [
  "web.whatsapp.com",
  "chat.openai.com",
  "mail.google.com",
  "outlook.live.com"
];

let effectiveConfig = null;
let activeClassificationsCache = {}; // { hash: classification }
const fileHashesCache = new WeakMap(); // WeakMap<File, string> to store pre-computed hashes

function loadConfig() {
  return new Promise((resolve) => {
    chrome.storage.sync.get(["config"], (data) => {
      const cfg = data.config || {};

      let finalUrl = cfg.alertApiUrl;
      if (!finalUrl || finalUrl.includes("example.com")) {
        finalUrl = "http://localhost:4000/api/alert";
      }

      effectiveConfig = {
        mode: cfg.mode || "block_non_allowed",
        protectionEnabled:
          typeof cfg.protectionEnabled === "boolean"
            ? cfg.protectionEnabled
            : true,
        allowedDomains: cfg.allowedDomains || ["yourcompany.com"],
        blockedDomains: cfg.blockedDomains || DEFAULT_BLOCKED_DOMAINS,
        alertApiUrl: finalUrl
      };
      resolve(effectiveConfig);
    });
  });
}

function getHostname() {
  try {
    return window.location.hostname;
  } catch {
    return "";
  }
}

function isDomainMonitored(hostname) {
  if (!effectiveConfig) return false;
  const { mode, protectionEnabled, allowedDomains, blockedDomains } =
    effectiveConfig;

  if (protectionEnabled === false) return false;
  if (blockedDomains.includes(hostname)) return true;

  if (mode === "block_non_allowed") {
    const allowed = allowedDomains.some((d) =>
      hostname === d || hostname.endsWith(`.${d}`)
    );
    return !allowed;
  }
  return blockedDomains.includes(hostname);
}

function initClassificationSync() {
  chrome.storage.local.get(["cachedClassifications"], (data) => {
    if (data.cachedClassifications) {
      activeClassificationsCache = data.cachedClassifications;
      console.log("ExfilGuard: Initialized classification cache with", Object.keys(activeClassificationsCache).length, "entries");
    }
  });

  chrome.storage.onChanged.addListener((changes, area) => {
    if (area === "local" && changes.cachedClassifications) {
      activeClassificationsCache = changes.cachedClassifications.newValue || {};
      console.log("ExfilGuard: Classification cache updated.");
    }
  });
}

/**
 * Computes SHA-256 hash of a file.
 */
async function computeFileHash(file) {
  const arrayBuffer = await file.arrayBuffer();
  const hashBuffer = await crypto.subtle.digest('SHA-256', arrayBuffer);
  const hashArray = Array.from(new Uint8Array(hashBuffer));
  const hashHex = hashArray.map(b => b.toString(16).padStart(2, '0')).join('');
  return hashHex;
}

/**
 * Computes SHA-256 hash and caches it.
 */
async function getFileHashCached(file) {
  if (fileHashesCache.has(file)) return fileHashesCache.get(file);
  const hash = await computeFileHash(file);
  fileHashesCache.set(file, hash);
  return hash;
}

/**
 * Validates files and reports to backend.
 */
async function validateAndReport(files, hostname, source) {
  const results = await Promise.all(Array.from(files).map(async f => {
    const hash = await getFileHashCached(f);
    const tag = activeClassificationsCache[hash] || "Untagged";
    return { name: f.name, hash, isPublic: tag === "Public" };
  }));

  const forbidden = results.filter(r => !r.isPublic);
  if (forbidden.length > 0) {
    console.warn(`ExfilGuard: Blocking ${source} upload on ${hostname}. Forbidden files detected.`);
    sendBlockedAlert(`Upload contained non-Public files to ${hostname} (${source})`, results.map(r => ({ name: r.name, hash: r.hash })));
    return false;
  }
  return true;
}

function sendBlockedAlert(reason, files) {
  const payload = {
    url: window.location.href,
    hostname: getHostname(),
    reason,
    fileNames: files.map(f => f.name),
    files: files
  };
  console.log("ExfilGuard: Sending alert to background", payload);
  chrome.runtime.sendMessage({ type: "UPLOAD_BLOCKED", payload });
}

function hookFileInputs() {
  const hostname = getHostname();
  if (!isDomainMonitored(hostname)) return;

  document.addEventListener("submit", async (e) => {
    if (e.isExfilGuardVerified) return;
    const form = e.target;
    if (!(form instanceof HTMLFormElement)) return;

    const fileInputs = form.querySelectorAll('input[type="file"]');
    const allFiles = [];
    fileInputs.forEach(input => {
      if (input.files) allFiles.push(...Array.from(input.files));
    });

    if (allFiles.length > 0) {
      e.preventDefault();
      e.stopImmediatePropagation?.();

      const isAllowed = await validateAndReport(allFiles, hostname, "Form Submit");
      if (isAllowed) {
        const newEvent = new Event("submit", { bubbles: true, cancelable: true });
        newEvent.isExfilGuardVerified = true;
        form.dispatchEvent(newEvent);
      } else {
        const fileInfos = await Promise.all(allFiles.map(async f => ({ name: f.name, hash: await getFileHashCached(f) })));
        alert("Upload blocked by Insider Threat Protection policy.\n\nReason: Confidential data detected.");
        sendBlockedAlert(`Form submission blocked on ${hostname}`, fileInfos);
      }
    }
  }, true);

  document.addEventListener("change", async (e) => {
    if (e.isExfilGuardVerified) return;
    const target = e.target;
    if (!(target instanceof HTMLInputElement) || target.type !== "file") return;

    if (target.files && target.files.length > 0) {
      e.stopImmediatePropagation?.();
      const files = Array.from(target.files);
      const isAllowed = await validateAndReport(files, hostname, "File Selection");

      if (isAllowed) {
        const newEvent = new Event("change", { bubbles: true, cancelable: true });
        newEvent.isExfilGuardVerified = true;
        target.dispatchEvent(newEvent);
      } else {
        target.value = "";
        alert("ExfilGuard: Selection blocked. Confidential data detected.");
      }
    }
  }, true);

  document.addEventListener("drop", async (e) => {
    if (e.isExfilGuardVerified) return;
    const dt = e.dataTransfer;
    if (!dt || !dt.files || dt.files.length === 0) return;

    e.preventDefault();
    e.stopImmediatePropagation?.();

    const isAllowed = await validateAndReport(dt.files, hostname, "Drag/Drop");
    if (!isAllowed) {
      alert("ExfilGuard: Drop blocked. Confidential data detected.");
    } else {
      alert("ExfilGuard: Verified. Please perform the action again to proceed.");
    }
  }, true);

  document.addEventListener("paste", async (e) => {
    if (e.isExfilGuardVerified) return;
    const cd = e.clipboardData;
    if (!cd || !cd.files || cd.files.length === 0) return;

    e.preventDefault();
    e.stopImmediatePropagation?.();

    const isAllowed = await validateAndReport(cd.files, hostname, "Paste");
    if (!isAllowed) {
      alert("ExfilGuard: Paste blocked. Confidential data detected.");
    } else {
      alert("ExfilGuard: Verified. Please paste again.");
    }
  }, true);
}

function hookNetwork() {
  const hostname = getHostname();
  if (!isDomainMonitored(hostname)) return;

  const OriginalXHRSend = XMLHttpRequest.prototype.send;
  XMLHttpRequest.prototype.send = function (body) {
    if (body instanceof FormData) {
      const files = [];
      body.forEach(v => { if (v instanceof File) files.push(v); });

      if (files.length > 0) {
        const forbidden = files.filter(f => {
          const hash = fileHashesCache.get(f);
          return !hash || (activeClassificationsCache[hash] || "Untagged") !== "Public";
        });

        if (forbidden.length > 0) {
          alert("ExfilGuard: Alert! Unverified or confidential files found in request. Blocking.");
          return;
        }
      }
    } else if (body instanceof Blob || body instanceof ArrayBuffer) {
      if ((body.size || body.byteLength) > 100000) {
        alert("ExfilGuard: Blocked unverified large binary payload.");
        return;
      }
    }
    return OriginalXHRSend.call(this, body);
  };

  const OriginalFetch = window.fetch;
  window.fetch = function (input, init = {}) {
    const body = init && init.body;
    if (body instanceof FormData) {
      const files = [];
      body.forEach(v => { if (v instanceof File) files.push(v); });

      if (files.length > 0) {
        const forbidden = files.filter(f => {
          const hash = fileHashesCache.get(f);
          return !hash || (activeClassificationsCache[hash] || "Untagged") !== "Public";
        });
        if (forbidden.length > 0) {
          alert("ExfilGuard: Blocking Fetch upload. Confidential data detected.");
          return Promise.reject(new Error("Blocked by ExfilGuard"));
        }
      }
    }
    return OriginalFetch(input, init);
  };
}

(async function init() {
  try {
    await loadConfig();
    initClassificationSync();
    hookFileInputs();
    hookNetwork();
    console.log("ExfilGuard: Protection layers active on", getHostname());
  } catch (e) {
    console.error("ExfilGuard: Init error", e);
  }
})();
