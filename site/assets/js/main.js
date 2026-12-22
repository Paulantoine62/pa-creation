/* P.A. Création — script unique (menu mobile, lightbox, formulaire, révélations) */
(function () {
  "use strict";

  /* ====== RÉGLAGES À PERSONNALISER ====== */
  var CONTACT_EMAIL = "contact.pacreation@gmail.com"; // ← votre adresse e-mail (formulaire de devis)
  /* ======================================= */

  /* --- Menu mobile --- */
  var toggle = document.querySelector(".nav-toggle");
  var nav = document.getElementById("site-nav");
  if (toggle && nav) {
    toggle.addEventListener("click", function () {
      var open = nav.classList.toggle("open");
      toggle.setAttribute("aria-expanded", open ? "true" : "false");
    });
    nav.addEventListener("click", function (e) {
      if (e.target.tagName === "A") nav.classList.remove("open");
    });
  }

  /* --- En-tête compact au défilement --- */
  var header = document.querySelector(".site-header");
  if (header) {
    var onScroll = function () { header.classList.toggle("scrolled", window.scrollY > 40); };
    window.addEventListener("scroll", onScroll, { passive: true });
    onScroll();
  }

  /* --- Année du pied de page --- */
  var yearEl = document.getElementById("year");
  if (yearEl) yearEl.textContent = new Date().getFullYear();

  /* --- Révélation douce au défilement --- */
  if ("IntersectionObserver" in window && !window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
    var io = new IntersectionObserver(function (entries) {
      entries.forEach(function (en) {
        if (en.isIntersecting) { en.target.classList.add("is-visible"); io.unobserve(en.target); }
      });
    }, { threshold: 0.12 });
    document.querySelectorAll(".reveal").forEach(function (el) { io.observe(el); });
  } else {
    document.querySelectorAll(".reveal").forEach(function (el) { el.classList.add("is-visible"); });
  }

  /* --- Lightbox des réalisations --- */
  var figures = Array.prototype.slice.call(document.querySelectorAll(".masonry figure[data-full]"));
  if (figures.length) {
    var box = document.createElement("div");
    box.className = "lightbox";
    box.setAttribute("role", "dialog");
    box.setAttribute("aria-modal", "true");
    box.setAttribute("aria-label", "Galerie photo en grand");
    box.innerHTML =
      '<img alt="">' +
      '<button class="lightbox__close" aria-label="Fermer">&#10005;</button>' +
      '<button class="lightbox__nav lightbox__nav--prev" aria-label="Photo précédente">&#10094;</button>' +
      '<button class="lightbox__nav lightbox__nav--next" aria-label="Photo suivante">&#10095;</button>' +
      '<p class="lightbox__cap"></p>';
    document.body.appendChild(box);

    var img = box.querySelector("img");
    var cap = box.querySelector(".lightbox__cap");
    var current = 0;

    function show(i) {
      current = (i + figures.length) % figures.length;
      var f = figures[current];
      img.src = f.getAttribute("data-full");
      img.alt = f.querySelector("img").alt;
      cap.textContent = img.alt;
    }
    function open(i) { show(i); box.classList.add("open"); document.body.style.overflow = "hidden"; }
    function close() { box.classList.remove("open"); document.body.style.overflow = ""; }

    figures.forEach(function (f, i) {
      f.setAttribute("tabindex", "0");
      f.addEventListener("click", function () { open(i); });
      f.addEventListener("keydown", function (e) { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); open(i); } });
    });
    box.querySelector(".lightbox__close").addEventListener("click", close);
    box.querySelector(".lightbox__nav--prev").addEventListener("click", function () { show(current - 1); });
    box.querySelector(".lightbox__nav--next").addEventListener("click", function () { show(current + 1); });
    box.addEventListener("click", function (e) { if (e.target === box) close(); });
    document.addEventListener("keydown", function (e) {
      if (!box.classList.contains("open")) return;
      if (e.key === "Escape") close();
      if (e.key === "ArrowLeft") show(current - 1);
      if (e.key === "ArrowRight") show(current + 1);
    });
  }

  /* --- Formulaire de devis : ouvre le logiciel de messagerie (site statique) --- */
  var form = document.getElementById("devis-form");
  if (form) {
    form.addEventListener("submit", function (e) {
      e.preventDefault();
      var d = new FormData(form);
      var lines = [
        "Prénoms des futurs mariés : " + (d.get("noms") || "—"),
        "Téléphone : " + (d.get("tel") || "—"),
        "E-mail : " + (d.get("email") || "—"),
        "Date du mariage : " + (d.get("date") || "—"),
        "Ville ou lieu : " + (d.get("lieu") || "—"),
        "",
        d.get("message") || ""
      ];
      var subject = "Demande de devis mariage — " + (d.get("noms") || "P.A. Création");
      window.location.href = "mailto:" + CONTACT_EMAIL +
        "?subject=" + encodeURIComponent(subject) +
        "&body=" + encodeURIComponent(lines.join("\n"));
      var note = document.getElementById("form-note");
      if (note) note.textContent = "Votre logiciel de messagerie va s'ouvrir avec le message pré-rempli. S'il ne s'ouvre pas, écrivez-moi directement à " + CONTACT_EMAIL + ".";
    });
  }
})();
