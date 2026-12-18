/* Applies the saved colour theme before first paint (CSP: external file). */
(function () {
  try {
    var saved = window.localStorage.getItem("cehpoint-theme");
    if (saved === "light" || saved === "dark") {
      document.documentElement.setAttribute("data-theme", saved);
    }
  } catch (error) {
    /* storage unavailable: keep the default dark theme */
  }
})();
