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

  /* --- Lightbox des realisations : fonctionne aussi avec les photos chargees en ligne --- */
  var box = null, current = 0;
  function figList() { return Array.prototype.slice.call(document.querySelectorAll(".masonry figure[data-full], figure.zoomable[data-full]")); }
  function ensureBox() {
    if (box) return;
    box = document.createElement("div");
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
    box.querySelector(".lightbox__close").addEventListener("click", close);
    box.querySelector(".lightbox__nav--prev").addEventListener("click", function () { show(current - 1); });
    box.querySelector(".lightbox__nav--next").addEventListener("click", function () { show(current + 1); });
    box.addEventListener("click", function (e) { if (e.target === box) close(); });
    document.addEventListener("keydown", function (e) {
      if (!box || !box.classList.contains("open")) return;
      if (e.key === "Escape") close();
      if (e.key === "ArrowLeft") show(current - 1);
      if (e.key === "ArrowRight") show(current + 1);
    });
  }
  function show(i) {
    var fs = figList();
    if (!fs.length) return;
    current = (i + fs.length) % fs.length;
    var f = fs[current];
    var img = box.querySelector("img");
    var cap = box.querySelector(".lightbox__cap");
    img.src = f.getAttribute("data-full");
    img.alt = "";
    cap.textContent = ""; /* pas de legende affichee sur les photos */
    cap.style.display = "none";
  }
  function open(i) { ensureBox(); show(i); box.classList.add("open"); document.body.style.overflow = "hidden"; }
  function close() { box.classList.remove("open"); document.body.style.overflow = ""; }
  document.addEventListener("click", function (e) {
    var f = e.target && e.target.closest ? e.target.closest(".masonry figure[data-full], figure.zoomable[data-full]") : null;
    if (!f) return;
    e.preventDefault();
    open(figList().indexOf(f));
  });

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
      var oblig = ["prenom1", "nom1", "prenom2", "nom2", "adresse"];
      var manquant = oblig.some(function (n) { return !(d.get(n) || "").trim(); });
      if (manquant) {
        var note0 = document.getElementById("form-note");
        if (note0) note0.innerHTML = isEn
          ? "Please fill in both first names, both last names and your address — they are required for the quote."
          : "Merci de compléter les deux prénoms, les deux noms et votre adresse : ce sont des informations obligatoires pour établir le devis.";
        return;
      }
      if (btn) { btn.disabled = true; btn.textContent = isEn ? "Sending…" : "Envoi…"; }
      d.append("v", "2");
      function mailtoFallback() {
        var L = isEn
          ? ["Names of the couple: ", "Phone: ", "Email: ", "Wedding date: ", "City or venue: "]
          : ["Prénoms des futurs mariés : ", "Téléphone : ", "E-mail : ", "Date du mariage : ", "Ville ou lieu : "];
        var lines = [
          L[0] + ((d.get("prenom1") || "") + " " + (d.get("nom1") || "") + " & " + (d.get("prenom2") || "") + " " + (d.get("nom2") || "")).trim(),
          "Adresse : " + (d.get("adresse") || "—"),
          L[1] + (d.get("tel") || "—"), L[2] + (d.get("email") || "—"),
          L[3] + (d.get("date") || "—"), L[4] + (d.get("lieu") || "—"), "", d.get("message") || ""
        ];
        var subject = (isEn ? "Wedding quote request — " : "Demande de devis mariage — ") + ((d.get("prenom1") || "") + " & " + (d.get("prenom2") || "")).trim() || "P.A. Création";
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

  /* ====== Pile de boutons : Instagram, Appeler, SMS (au-dessus de WhatsApp) ====== */
  var stack = document.createElement("div");
  stack.className = "fab-stack";
  stack.innerHTML =
    '<a class="fab fab--ig" href="https://www.instagram.com/pacreation.photographe" target="_blank" rel="noopener" title="@pacreation.photographe" aria-label="Voir ma page Instagram @pacreation.photographe">' +
    '<svg viewBox="0 0 24 24" width="22" height="22" fill="none" stroke="#fff" stroke-width="1.9" aria-hidden="true"><rect x="3" y="3" width="18" height="18" rx="5"/><circle cx="12" cy="12" r="4.2"/><circle cx="17.2" cy="6.8" r="1.15" fill="#fff" stroke="none"/></svg></a>' +
    '<a class="fab fab--tel" href="tel:+33672515268" title="Appeler le 06 72 51 52 68" aria-label="Appeler le 06 72 51 52 68">' +
    '<svg viewBox="0 0 24 24" width="21" height="21" fill="#fff" aria-hidden="true"><path d="M6.6 10.8a15.6 15.6 0 0 0 6.6 6.6l2.2-2.2c.3-.3.7-.4 1-.2 1.2.4 2.4.6 3.6.6.6 0 1 .4 1 1V20c0 .6-.4 1-1 1C10.8 21 3 13.2 3 4c0-.6.4-1 1-1h3.5c.6 0 1 .4 1 1 0 1.3.2 2.5.6 3.6.1.4 0 .8-.2 1l-2.3 2.2z"/></svg></a>' +
    '<a class="fab fab--sms" href="sms:+33672515268" title="Envoyer un SMS au 06 72 51 52 68" aria-label="Envoyer un SMS au 06 72 51 52 68">' +
    '<svg viewBox="0 0 24 24" width="21" height="21" fill="#fff" aria-hidden="true"><path d="M12 3C6.5 3 2 6.9 2 11.7c0 2.7 1.4 5 3.7 6.6-.2.9-.8 2.3-2 3.4 2.5-.2 4.4-1.2 5.5-2 .9.2 1.8.3 2.8.3 5.5 0 10-3.9 10-8.7S17.5 3 12 3z"/></svg></a>' +
    '<a class="fab fab--mail" href="mailto:contact@' + 'pa' + 'creation.fr" title="Écrire à contact@' + 'pa' + 'creation.fr" aria-label="Envoyer un e-mail à contact@' + 'pa' + 'creation.fr">' +
    '<svg viewBox="0 0 24 24" width="21" height="21" fill="none" stroke="#fff" stroke-width="1.9" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="5" width="18" height="14" rx="2.5"/><path d="M3.5 6.5 12 13l8.5-6.5"/></svg></a>';
  document.body.appendChild(stack);
})();

/* ---------- Bande photo « filante » : sur telephone elle defile doucement, le doigt reprend la main ---------- */
(function () {
  var mq = document.querySelector(".marquee");
  if (!mq) return;
  var track = mq.querySelector(".marquee__track");
  if (!track) return;
  var touch = ("ontouchstart" in window) || navigator.maxTouchPoints > 0;
  var reduce = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  if (!touch || reduce) return;
  mq.classList.add("touch");
  var paused = false, resumeTimer = null;
  mq.addEventListener("touchstart", function () {
    paused = true;
    if (resumeTimer) clearTimeout(resumeTimer);
  }, { passive: true });
  mq.addEventListener("touchend", function () {
    if (resumeTimer) clearTimeout(resumeTimer);
    resumeTimer = setTimeout(function () { paused = false; }, 2500); /* le client garde la main 2,5 s apres son dernier geste */
  }, { passive: true });
  function half() { return track.scrollWidth / 2; }
  function step() {
    if (!paused && document.visibilityState === "visible") {
      mq.scrollLeft += 0.6;
      if (mq.scrollLeft >= half()) mq.scrollLeft -= half(); /* boucle sans accroc */
    }
    requestAnimationFrame(step);
  }
  requestAnimationFrame(step);
})();

/* ---------- Contenu pilote depuis l'espace photographe : fil de photos + bandeau d'actu ---------- */
(function () {
  var API = "https://galerie." + "pa" + "creation" + ".fr";
  var mq = document.querySelector(".marquee__track");
  if (mq) {
    fetch(API + "/site/photos.json", { cache: "no-store" }).then(function (r) { return r.ok ? r.json() : null; }).then(function (j) {
      if (!j || !j.photos || !j.photos.length) return;
      var html = j.photos.map(function (p) { return '<img src="' + p.u + '" alt="' + (p.c || "Photo recente P.A. Creation") + '" loading="lazy">'; }).join("");
      mq.innerHTML = html + html; /* deux copies pour la boucle */
    }).catch(function () { /* hors ligne : les photos embarquees restent en place */ });
  }
  fetch(API + "/site/news.json", { cache: "no-store" }).then(function (r) { return r.ok ? r.json() : null; }).then(function (j) {
    if (!j) return;
    var en = location.pathname.indexOf("/en/") === 0;
    var txt = en ? j.en : j.fr;
    if (!txt) return;
    var b = document.createElement("div");
    b.className = "actu-band";
    b.textContent = txt;
    var h = document.querySelector(".site-header");
    if (h && h.parentNode) h.parentNode.insertBefore(b, h.nextSibling);
  }).catch(function () { });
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

/* ---------- Compteur de frequentation : une petite image invisible vers l'application
   P.A. Galerie. Aucune donnee personnelle : juste la page vue, une fois par affichage. ---------- */
(function () {
  try {
    var api = "https://galerie." + "pa" + "creation" + ".fr";
    var px = document.createElement("img");
    px.src = api + "/visit.gif?p=" + encodeURIComponent(location.pathname);
    px.alt = ""; px.width = 1; px.height = 1; px.loading = "lazy"; px.style.cssText = "position:absolute;width:1px;height:1px;opacity:0;pointer-events:none";
    (document.body || document.documentElement).appendChild(px);
  } catch (e) { /* silencieux */ }
})();

/* ---------- Pas de bulle du navigateur sur les photos : le texte alternatif reste
   dans la page (Google, lecteurs d'ecran) mais ne s'affiche plus au survol. ---------- */
(function () {
  document.addEventListener("mouseover", function (e) {
    var t = e.target;
    if (t && t.tagName === "IMG" && t.getAttribute("alt")) {
      t.setAttribute("data-alt-keep", t.getAttribute("alt"));
      t.removeAttribute("alt");
    }
  });
  document.addEventListener("mouseout", function (e) {
    var t = e.target;
    if (t && t.tagName === "IMG" && t.hasAttribute("data-alt-keep")) {
      t.setAttribute("alt", t.getAttribute("data-alt-keep"));
      t.removeAttribute("data-alt-keep");
    }
  });
})();

/* ---------- Galerie des realisations : chargee depuis le stockage en ligne ----------
   Les photos ne sont plus dans le site : elles viennent de l'espace photographe
   (galerie.pacreation.fr), dans un ordre mele a chaque visite. ---------- */
(function () {
  var gal = document.querySelector(".masonry[data-from]");
  if (!gal && !document.querySelector(".photo-grid[data-from]")) return;
  var api = "https://galerie." + "pa" + "creation" + ".fr";
  var alt0 = "Photographie de mariage par P.A. Creation";
  function esc(s) { return String(s).replace(/&/g, "&amp;").replace(/"/g, "&quot;").replace(/</g, "&lt;"); }
  fetch(api + "/site/portfolio.json", { cache: "no-store" }).then(function (r) { return r.ok ? r.json() : null; }).then(function (j) {
    if (!j || !j.photos || !j.photos.length) return;
    function fig(p) {
      var a = p.a || alt0;
      return '<figure data-full="' + p.u + '"><img src="' + p.u + '" alt="' + esc(a) + ' — P.A. Création" loading="lazy" decoding="async"></figure>';
    }
    if (gal) {
      /* vagues de 60 photos : trop d'images d'un coup font planter le chargement sur telephone */
      var i = 0, WAVE = 60;
      var btn = document.createElement("p");
      btn.className = "center";
      btn.style.marginTop = "1.4rem";
      gal.parentNode.insertBefore(btn, gal.nextSibling);
      function wave() {
        var slice = j.photos.slice(i, i + WAVE);
        i += WAVE;
        gal.insertAdjacentHTML("beforeend", slice.map(fig).join(""));
        if (i < j.photos.length) {
          btn.innerHTML = '<button type="button" class="btn btn--ghost" style="padding:.8rem 1.6rem">Voir plus de photos</button>';
          btn.firstChild.addEventListener("click", function () {
            btn.firstChild.disabled = true;
            btn.firstChild.textContent = "Chargement…";
            setTimeout(wave, 30);
          });
        } else {
          btn.innerHTML = "";
        }
      }
      wave();
    }
    var grid = document.querySelector(".photo-grid[data-from]");
    if (grid) {
      var link = grid.getAttribute("data-link") || "realisations.html";
      grid.innerHTML = j.photos.slice(0, 8).map(function (p) {
        var a = p.a || alt0;
        return '<a href="' + link + '"><img src="' + p.u + '" alt="' + esc(a) + ' — P.A. Création" loading="lazy" decoding="async"></a>';
      }).join("");
    }
  }).catch(function () { /* hors ligne : rien a afficher */ });
})();

/* logo de chargement tant que la photo de couverture n'est pas la */
(function(){
  document.querySelectorAll(".hero").forEach(function(h){
    var img = h.querySelector("img.hero__img");
    if (!img) return;
    h.classList.add("chargement");
    function ok(){ h.classList.add("charge"); }
    if (img.complete && img.naturalWidth > 0) { ok(); return; }
    img.addEventListener("load", ok);
    img.addEventListener("error", function(){ h.classList.remove("chargement"); });
    setTimeout(function(){ if (img.complete) ok(); }, 6000);
  });
})();
