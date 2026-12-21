// Runs before the first paint, so a saved theme does not flash. A file, because the CSP forbids inline scripts.
(() => {
  let saved = null;
  try {
    saved = localStorage.getItem("theme");
  } catch {}
  const dark = matchMedia("(prefers-color-scheme: dark)").matches;
  document.documentElement.dataset.theme =
    saved === "light" || saved === "dark" ? saved : dark ? "dark" : "light";
})();
