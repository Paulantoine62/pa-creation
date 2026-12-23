/* P.A. Création — script unique (menu mobile, lightbox, formulaire, révélations) */
(function () {
  "use strict";

  /* ====== RÉGLAGES À PERSONNALISER ====== */
  var CONTACT_EMAIL = "contact@pacreation.fr"; // ← votre adresse e-mail (formulaire de devis)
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

  /* --- La galerie s'ouvre toujours dans un nouvel onglet ---
     (certains navigateurs intégrés à Instagram/WhatsApp ignorent target="_blank") */
  document.addEventListener("click", function (e) {
    var a = e.target && e.target.closest ? e.target.closest('a[href*="://galerie."]') : null;
    if (!a) return;
    var w = window.open(a.href, "_blank");
    if (w) { try { w.opener = null; } catch (err) {} e.preventDefault(); }
  });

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
    // piège à robots : champ invisible que seul un bot remplira
    var hp = document.createElement("input");
    hp.type = "text"; hp.name = "hp"; hp.tabIndex = -1; hp.autocomplete = "off";
    hp.setAttribute("aria-hidden", "true"); hp.style.position = "absolute"; hp.style.left = "-9999px";
    form.appendChild(hp);
    form.addEventListener("submit", function (e) {
      e.preventDefault();
      var d = new FormData(form);
      var isEn = (document.documentElement.lang || "fr").indexOf("en") === 0;
      var btn = form.querySelector('button[type="submit"], button:not([type])');
      if (btn) { btn.disabled = true; btn.textContent = isEn ? "Sending…" : "Envoi…"; }
      function mailtoFallback() {
        var L = isEn
          ? ["Names of the couple: ", "Phone: ", "Email: ", "Wedding date: ", "City or venue: "]
          : ["Prénoms des futurs mariés : ", "Téléphone : ", "E-mail : ", "Date du mariage : ", "Ville ou lieu : "];
        var lines = [
          L[0] + (d.get("noms") || "—"), L[1] + (d.get("tel") || "—"), L[2] + (d.get("email") || "—"),
          L[3] + (d.get("date") || "—"), L[4] + (d.get("lieu") || "—"), "", d.get("message") || ""
        ];
        var subject = (isEn ? "Wedding quote request — " : "Demande de devis mariage — ") + (d.get("noms") || "P.A. Création");
        window.location.href = "mailto:" + CONTACT_EMAIL + "?subject=" + encodeURIComponent(subject) + "&body=" + encodeURIComponent(lines.join("\n"));
        var note2 = document.getElementById("form-note");
        if (note2) note2.textContent = isEn
          ? "Your mail app should open with a prefilled message. If it does not, write directly to " + CONTACT_EMAIL + "."
          : "Votre logiciel de messagerie va s'ouvrir avec le message pré-rempli. S'il ne s'ouvre pas, écrivez-moi directement à " + CONTACT_EMAIL + ".";
      }
      function success() {
        form.innerHTML = isEn
          ? '<p style="font-size:1.1rem;font-weight:700;color:var(--accent,#c9a24b)">✓ Thank you!</p><p>Your request has been sent — I will get back to you personally very soon, usually within 24 hours.</p>'
          : '<p style="font-size:1.1rem;font-weight:700;color:var(--accent,#c9a24b)">✓ Merci !</p><p>Votre demande est bien partie — je vous réponds personnellement très vite, en général sous 24 h. Si votre mariage est proche, un WhatsApp au 06 72 51 52 68 va encore plus vite.</p>';
      }
      fetch("https://" + "galerie" + "." + "pa" + "creation" + ".fr/demande", {
        method: "POST",
        mode: "no-cors",
        headers: { "Content-Type": "application/x-www-form-urlencoded;charset=UTF-8" },
        body: new URLSearchParams(d).toString()
      }).then(success).catch(mailtoFallback);
    });
  }

  /* ====== Bouton flottant WhatsApp (toutes les pages) ====== */
  var WHATSAPP_URL = "https://wa.me/33672515268?text=" +
    encodeURIComponent("Bonjour Paul, je vous contacte depuis votre site pour mon mariage :");
  var wa = document.createElement("a");
  wa.className = "wa-float";
  wa.href = WHATSAPP_URL;
  wa.target = "_blank";
  wa.rel = "noopener";
  wa.setAttribute("aria-label", "Me contacter sur WhatsApp (06 72 51 52 68)");
  wa.innerHTML =
    '<svg viewBox="0 0 32 32" width="26" height="26" aria-hidden="true" fill="#fff">' +
    '<path d="M16 3C9.4 3 4 8.3 4 14.9c0 2.6.9 5 2.4 7L4 29l7.3-2.3c1.5.8 3.1 1.2 4.7 1.2 6.6 0 12-5.3 12-11.9C28 8.3 22.6 3 16 3zm0 21.8c-1.5 0-3-.4-4.3-1.1l-.3-.2-4.3 1.4 1.4-4.2-.2-.3a10.5 10.5 0 0 1-1.7-5.5C6.6 9.8 10.8 5.7 16 5.7s9.4 4.2 9.4 9.3-4.2 9.8-9.4 9.8zm5.3-7c-.3-.1-1.7-.9-2-1-.3-.1-.5-.1-.7.1-.2.3-.8 1-.9 1.2-.2.2-.3.2-.6.1a8.5 8.5 0 0 1-4.2-3.7c-.3-.5.3-.5.9-1.6.1-.2 0-.4 0-.5l-1-2.3c-.2-.6-.5-.5-.7-.5h-.6c-.2 0-.5.1-.8.4-.3.3-1 1-1 2.5s1.1 2.9 1.2 3.1c.2.2 2.1 3.3 5.2 4.6 1.9.8 2.7.9 3.6.8.6-.1 1.7-.7 1.9-1.4.2-.7.2-1.2.2-1.4-.1-.1-.3-.2-.5-.4z"/></svg>' +
    '<span>WhatsApp</span>';
  document.body.appendChild(wa);
})();

/* ---------- Ecran de chargement « bocal » : le logo se remplit comme on remplirait un bocal ---------- */
(function () {
  var jar = document.getElementById("pa-jar");
  if (!jar || jar.dataset.go) return;
  jar.dataset.go = "1";
  var fill = jar.querySelector(".pa-jar__fill"), p = 6, t0 = Date.now(), fin = false;
  function set(v) { fill.style.setProperty("--p", v + "%"); }
  function done() {
    if (fin) return; fin = true;
    clearInterval(iv); set(100);
    setTimeout(function () {
      jar.classList.add("pa-jar--hide");
      setTimeout(function () { jar.remove(); }, 520);
    }, 260);
  }
  var iv = setInterval(function () {
    p = Math.min(92, p + Math.max(1, (93 - p) * 0.05) + 0.7);
    set(p);
    if (Date.now() - t0 > 5000) done(); // securite : jamais plus de 5 s
  }, 70);
  if (document.readyState === "complete") setTimeout(done, 350);
  else window.addEventListener("load", function () { setTimeout(done, 300); });
})();
