document.addEventListener("DOMContentLoaded", () => {
    const verdictEl = document.getElementById("verdict");
  
    chrome.storage?.local?.get("lastScan", (result) => {
      const scan = result?.lastScan;
  
      if (scan) {
        verdictEl.textContent =
          scan.verdict === "malicious"
            ? " Malicious Website"
            : " Safe Website";
  
        verdictEl.className = `verdict ${scan.verdict}`;
      } else {
        verdictEl.textContent = "No scan data.";
      }
    });
  });
  