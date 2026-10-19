// Applies the saved theme before first paint. Same-origin script: allowed by the strict CSP (no inline script).
(function () {
  var root = document.documentElement;
  try {
    var saved = localStorage.getItem("vel-theme");
    var dark = saved === "dark" || ((!saved || saved === "system") && window.matchMedia("(prefers-color-scheme: dark)").matches);
    root.setAttribute("data-theme", dark ? "dark" : "light");
  } catch {
    root.setAttribute("data-theme", "light");
  }
})();
