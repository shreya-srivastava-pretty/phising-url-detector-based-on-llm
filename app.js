async function checkURL() {
  let url = document.getElementById("url-input").value.trim();
  if (!url) return;

  // Add https:// if user didn't type it
  if (!url.startsWith("http://") && !url.startsWith("https://")) {
    url = "https://" + url;
  }

  showMessage("Checking...", "#555");

  const response = await fetch("/api/check", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ url })
  });

  const result = await response.json();

  if (result.phishing) {
    const userTrusts = await showWarningAndAskTrust(result.reason);
    if (!userTrusts) {
      showMessage("Blocked. URL was flagged as phishing.", "#b91c1c");
      return;
    }
  }

  if (!result.exists) {
    showMessage("This website doesn't exist. It may have been taken down or the URL is wrong.", "#b45309");
    return;
  }

  showMessage("All clear! Opening the site...", "#15803d");
  window.open(url, "_blank");  // url now always has https://
}

function showMessage(text, color) {
  const el = document.getElementById("message");
  el.textContent = text;
  el.style.color = color;
  el.style.display = "block";
}

function closeModal() {
  document.getElementById("warning-modal").classList.remove("active");
}

function showWarningAndAskTrust(reason) {
  document.getElementById("warning-reason").textContent = reason;
  document.getElementById("warning-modal").classList.add("active");

  return new Promise(resolve => {
    document.getElementById("btn-trust").onclick = () => { closeModal(); resolve(true); };
    document.getElementById("btn-abort").onclick = () => { closeModal(); resolve(false); };
  });
}
