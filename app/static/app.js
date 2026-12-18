/* Small progressive enhancements; the console works without JS. */
(function () {
  "use strict";

  document.addEventListener("click", function (event) {
    var target = event.target.closest("[data-confirm]");
    if (!target) return;
    if (!window.confirm(target.getAttribute("data-confirm"))) {
      event.preventDefault();
      event.stopPropagation();
    }
  });

  document.addEventListener("submit", function (event) {
    var form = event.target;
    var message = form.getAttribute("data-confirm");
    if (message && !window.confirm(message)) {
      event.preventDefault();
      return;
    }
    var button = form.querySelector("button[type=submit]");
    if (button && form.getAttribute("data-busy") !== "off") {
      button.disabled = true;
      var label = button.getAttribute("data-busy-label");
      if (label) button.textContent = label;
    }
  });

  document.querySelectorAll("select[data-autosubmit]").forEach(function (select) {
    select.addEventListener("change", function () {
      if (select.form) select.form.submit();
    });
  });

  document.querySelectorAll("[data-copy]").forEach(function (button) {
    button.addEventListener("click", function () {
      var text = button.getAttribute("data-copy");
      if (!text) return;
      navigator.clipboard.writeText(text).then(function () {
        var old = button.textContent;
        button.textContent = "Copied";
        window.setTimeout(function () { button.textContent = old; }, 1400);
      });
    });
  });

  /* Colour theme: dark by default, remembered per browser. */
  function currentTheme() {
    return document.documentElement.getAttribute("data-theme") === "light"
      ? "light"
      : "dark";
  }

  document.querySelectorAll("[data-theme-toggle]").forEach(function (button) {
    button.addEventListener("click", function () {
      var next = currentTheme() === "light" ? "dark" : "light";
      if (next === "light") {
        document.documentElement.setAttribute("data-theme", "light");
      } else {
        document.documentElement.removeAttribute("data-theme");
      }
      try {
        window.localStorage.setItem("cehpoint-theme", next);
      } catch (error) {
        /* storage unavailable: theme still applies for this page */
      }
      var label = next === "light" ? "Switch to dark theme" : "Switch to light theme";
      document.querySelectorAll("[data-theme-toggle]").forEach(function (other) {
        other.setAttribute("aria-label", label);
        other.title = label;
      });
    });
  });

  /* Mobile navigation drawer. */
  var root = document.documentElement;

  function setNav(open) {
    if (open) {
      root.setAttribute("data-nav", "open");
    } else {
      root.removeAttribute("data-nav");
    }
    root.classList.toggle("nav-open", !!open);
    document.querySelectorAll(".sidebar").forEach(function (rail) {
      rail.classList.toggle("is-open", open);
    });
    document.querySelectorAll(".scrim").forEach(function (scrim) {
      scrim.classList.toggle("is-open", open);
    });
    document.querySelectorAll("[data-nav-toggle]").forEach(function (button) {
      button.setAttribute("aria-expanded", open ? "true" : "false");
    });
  }

  document.querySelectorAll("[data-nav-toggle]").forEach(function (button) {
    button.addEventListener("click", function () {
      setNav(!root.hasAttribute("data-nav"));
    });
  });

  document.querySelectorAll("[data-nav-close]").forEach(function (el) {
    el.addEventListener("click", function () {
      setNav(false);
    });
  });

  document.addEventListener("keydown", function (event) {
    if (event.key === "Escape" && root.hasAttribute("data-nav")) setNav(false);
  });
})();
