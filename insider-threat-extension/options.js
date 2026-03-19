const DEFAULT_CONFIG = {
  mode: "block_non_allowed",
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

// Keep track of last saved config so we can detect changes
let lastConfig = { ...DEFAULT_CONFIG };

function restoreOptions() {
  chrome.storage.sync.get(["config"], (data) => {
    const cfg = { ...DEFAULT_CONFIG, ...(data.config || {}) };
    lastConfig = cfg;

    document.getElementById("protectionEnabled").checked =
      cfg.protectionEnabled !== false;
    document.getElementById("mode").value = cfg.mode;
    document.getElementById("allowedDomains").value =
      (cfg.allowedDomains || []).join("\n");
    document.getElementById("blockedDomains").value =
      (cfg.blockedDomains || []).join("\n");
    document.getElementById("alertApiUrl").value = cfg.alertApiUrl || "";
    document.getElementById("adminEmail").value = cfg.adminEmail || "";
  });
}

function saveOptions() {
  const mode = document.getElementById("mode").value;
  const protectionEnabledCheckbox =
    document.getElementById("protectionEnabled");
  let newProtectionEnabled = protectionEnabledCheckbox.checked;

  const allowedDomains = document
    .getElementById("allowedDomains")
    .value.split("\n")
    .map((s) => s.trim())
    .filter(Boolean);
  const blockedDomains = document
    .getElementById("blockedDomains")
    .value.split("\n")
    .map((s) => s.trim())
    .filter(Boolean);
  const alertApiUrl = document.getElementById("alertApiUrl").value.trim();
  const adminEmail = document.getElementById("adminEmail").value.trim();

  const oldProtectionEnabled =
    typeof lastConfig.protectionEnabled === "boolean"
      ? lastConfig.protectionEnabled
      : true;

  // If protection state is being changed, require admin password ("root" for now)
  if (newProtectionEnabled !== oldProtectionEnabled) {
    const pwd = window.prompt(
      "Enter admin password to change protection state:"
    );
    if (pwd !== "root") {
      alert("Incorrect password. Protection setting not changed.");
      protectionEnabledCheckbox.checked = oldProtectionEnabled;
      newProtectionEnabled = oldProtectionEnabled;
    }
  }

  const config = {
    mode,
    protectionEnabled: newProtectionEnabled,
    allowedDomains,
    blockedDomains,
    alertApiUrl,
    adminEmail
  };

  chrome.storage.sync.set({ config }, () => {
    lastConfig = config;
    const status = document.getElementById("status");
    status.textContent = "Policy updated successfully.";
    setTimeout(() => (status.textContent = ""), 2500);
  });
}

document.addEventListener("DOMContentLoaded", restoreOptions);
document.getElementById("saveBtn").addEventListener("click", saveOptions);