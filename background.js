chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
  if (changeInfo.status === "complete" && tab.url && tab.url.startsWith("http")) {
    const url = new URL(tab.url);
    const hostname = url.hostname;

    // Skip local/internal IPs
    if (
      hostname === "localhost" ||
      hostname.startsWith("127.") ||
      hostname.startsWith("192.168.") ||
      hostname.match(/^\d+\.\d+\.\d+\.\d+$/)
    ) {
      console.log("🛑 Skipping internal address:", hostname);
      return;
    }

    console.log("🔍 Auto-scanning:", hostname);

    // Show scanning notification
    chrome.notifications.create("checking", {
      type: "basic",
      iconUrl: chrome.runtime.getURL("icon.png"),
      title: "Secure Surf",
      message: "Scanning current website...",
      priority: 0
    });

    try {
      const response = await fetch(`http://172.16.14.42:5000/check?domain=${hostname}`);
      const text = await response.text();
      console.log("🧾 Raw response:", text);

      const data = JSON.parse(text);

      // Final notification
      const icon = data.verdict === "malicious" ? "icon-warning.png" : "icon-safe.png";
      const message =
        data.verdict === "malicious"
          ? "⚠️ Malicious Website Detected"
          : "✅ This Website is Safe";

      chrome.notifications.clear("checking");

      chrome.notifications.create("secureSurfNotify", {
        type: "basic",
        iconUrl: chrome.runtime.getURL(icon),
        title: "Secure Surf Verdict",
        message: message,
        priority: 2
      }, (id) => {
        console.log("✅ Notification shown:", id);
      });

      // Save to popup
      chrome.storage.local.set({
        lastScan: {
          domain: hostname,
          verdict: data.verdict,
          time: new Date().toLocaleTimeString()
        }
      });

    } catch (error) {
      console.error("🌐 Fetch error:", error);

      chrome.notifications.clear("checking");

      chrome.notifications.create("secureSurfError", {
        type: "basic",
        iconUrl: chrome.runtime.getURL("icon-warning.png"),
        title: "Secure Surf Error",
        message: "❌ Failed to contact backend.",
        priority: 1
      });
    }
  }
});
