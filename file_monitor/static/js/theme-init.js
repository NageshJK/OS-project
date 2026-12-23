(() => {
  try {
    const saved = localStorage.getItem("fileguard-theme");
    const prefersLight =
      window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches;
    const theme = saved === "light" || saved === "dark" ? saved : prefersLight ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", theme);
  } catch (_) {
    document.documentElement.setAttribute("data-theme", "dark");
  }
})();
