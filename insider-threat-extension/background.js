// Default config in case nothing is in storage yet
const DEFAULT_CONFIG = {
  mode: "block_non_allowed", // or "block_list_only"
  protectionEnabled: true,
  allowedDomains: ["yourcompany.com"],
  blockedDomains: [
    "web.whatsapp.com",
    "chat.openai.com",
    "mail.google.com",
    "outlook.live.com"
  ],
  alertApiUrl: "http://localhost:4000/api/alert",
  adminEmail: "security@yourcompany.com"
};

async function getConfig() {
  return new Promise((resolve) => {
    chrome.storage.sync.get(["config"], (data) => {
      const cfg = data.config || {};

      // We forcibly override the alertApiUrl to be localhost so old cached
      // "example.com" URLs don't break the application.
      let finalUrl = cfg.alertApiUrl;
      if (!finalUrl || finalUrl.includes("example.com")) {
        finalUrl = "http://localhost:4000/api/alert";
      }

      resolve({
        ...DEFAULT_CONFIG,
        ...cfg,
        alertApiUrl: finalUrl,
        adminEmail: cfg.adminEmail || DEFAULT_CONFIG.adminEmail
      });
    });
  });
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.type === "UPLOAD_BLOCKED") {
    handleUploadBlocked(message.payload, sender);
    sendResponse({ ok: true });
  } else if (message.type === "CHECK_CLASSIFICATION") {
    // Perform fetch in the background to bypass page CORS (Legacy async method)
    // Now expects message.hash instead of message.url (refactoring for security)
    const hash = message.hash;
    getConfig().then(config => {
      const baseUrl = config.alertApiUrl.replace('/api/alert', '');
      const url = `${baseUrl}/api/classification/${hash}`;
      fetch(url)
        .then(r => r.json())
        .then(data => sendResponse(data))
        .catch(err => {
          console.error("Fetch classification error:", err);
          sendResponse({ ok: false });
        });
    });
  }
  // Keep message channel open for async if needed
  return true;
});

// Continuously sync file classifications to local cache for instantaneous blocking
async function syncClassifications() {
  try {
    const config = await getConfig();
    const baseUrl = config.alertApiUrl.replace('/api/alert', '');
    const url = `${baseUrl}/api/classifications`;

    const response = await fetch(url);
    if (!response.ok) return;

    const data = await response.json();
    if (data && data.classifications) {
      chrome.storage.local.set({ cachedClassifications: data.classifications });
    }
  } catch (err) {
    // Silent fail if backend is down
  }
}

// Sync immediately and then every 3 seconds
syncClassifications();
setInterval(syncClassifications, 3000);

async function handleUploadBlocked(payload, sender) {
  try {
    const config = await getConfig();
    console.log("ExfilGuard Background: Preparing to send alert to", config.alertApiUrl);

    if (!config.alertApiUrl) {
      console.error("ExfilGuard Background: Aborting alert. No API URL configured.", config);
      return;
    }

    const tab = sender.tab || {};
    const body = {
      eventType: "UPLOAD_BLOCKED",
      timestamp: new Date().toISOString(),
      url: payload.url || tab.url || "",
      hostname: payload.hostname || "",
      reason: payload.reason || "",
      fileNames: payload.fileNames || [],
      files: payload.files || [],
      pageTitle: tab.title || "",
      adminEmail: config.adminEmail
    };

    console.log("ExfilGuard Background: Fetching...", body);
    const response = await fetch(config.alertApiUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body)
    });

    console.log("ExfilGuard Background: Response status:", response.status);
    if (!response.ok) {
      const text = await response.text();
      console.error("ExfilGuard Background: Server rejected alert:", text);
    }
  } catch (err) {
    console.error("ExfilGuard Background: Failed to send alert network error:", err);
  }
}