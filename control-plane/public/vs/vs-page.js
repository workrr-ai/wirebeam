// CSP-safe copy helper for Wirebeam comparison landing pages (/vs/*).
document.querySelectorAll("[data-copy-text]").forEach((btn) => {
  btn.addEventListener("click", async () => {
    const text = btn.getAttribute("data-copy-text") || "";
    if (!text) return;
    const orig = btn.textContent;
    try {
      await navigator.clipboard.writeText(text);
      btn.textContent = "Copied!";
      btn.classList.add("copied");
      setTimeout(() => {
        btn.textContent = orig;
        btn.classList.remove("copied");
      }, 1800);
    } catch {
      btn.textContent = orig;
    }
  });
});
