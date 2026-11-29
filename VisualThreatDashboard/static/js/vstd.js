/* ============================================================================
   VSTD Platform — Interaction layer
   Toast system, scroll reveals, magnetic buttons, tilt cards, counters,
   top progress bar and mobile navigation. All behaviour is progressive:
   if anything is missing the page still works, and motion is disabled for
   users who ask for reduced motion.
   ========================================================================= */
(function () {
    "use strict";

    var reduceMotion = window.matchMedia &&
        window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    var finePointer = window.matchMedia &&
        window.matchMedia("(hover: hover) and (pointer: fine)").matches;

    /* ── Top loading progress bar ─────────────────────────────────────────── */
    var bar = document.createElement("div");
    bar.className = "load-bar";
    document.addEventListener("DOMContentLoaded", function () {
        document.body.appendChild(bar);
        requestAnimationFrame(function () { bar.style.width = "72%"; });
        setTimeout(function () { bar.style.width = "100%"; }, 260);
        setTimeout(function () { bar.classList.add("done"); }, 700);
    });

    /* ── Toast notifications (global) ─────────────────────────────────────── */
    function ensureToastContainer() {
        var c = document.getElementById("toastContainer");
        if (!c) {
            c = document.createElement("div");
            c.id = "toastContainer";
            c.className = "toast-container-custom";
            document.body.appendChild(c);
        }
        return c;
    }

    function showToast(message, type) {
        type = type || "info";
        var container = ensureToastContainer();
        var toast = document.createElement("div");
        toast.className = "custom-toast " + type;
        toast.setAttribute("role", "status");

        var icon = "bi-info-circle-fill";
        if (type === "success") icon = "bi-check-circle-fill";
        if (type === "warning") icon = "bi-exclamation-triangle-fill";
        if (type === "danger") icon = "bi-x-octagon-fill";

        toast.innerHTML =
            '<i class="bi ' + icon + ' t-icon"></i>' +
            '<div class="t-msg"></div>';
        toast.querySelector(".t-msg").textContent = String(message == null ? "" : message);

        container.appendChild(toast);
        setTimeout(function () { toast.classList.add("show"); }, 30);
        setTimeout(function () {
            toast.classList.remove("show");
            setTimeout(function () { toast.remove(); }, 400);
        }, 4200);
    }
    window.showToast = showToast;

    /* ── Mobile sidebar ───────────────────────────────────────────────────── */
    function initSidebar() {
        var nav = document.getElementById("sidebarNav");
        var overlay = document.getElementById("sidebarOverlay");
        var toggle = document.getElementById("sidebarToggleBtn");
        if (!nav || !overlay || !toggle) return;

        function close() {
            nav.classList.remove("show");
            overlay.classList.remove("show");
        }
        toggle.addEventListener("click", function () {
            nav.classList.toggle("show");
            overlay.classList.toggle("show");
        });
        overlay.addEventListener("click", close);
        nav.querySelectorAll("a").forEach(function (a) {
            a.addEventListener("click", function () {
                if (window.innerWidth < 992) close();
            });
        });
        window.addEventListener("keydown", function (e) {
            if (e.key === "Escape") close();
        });
    }

    /* ── Scroll reveals ───────────────────────────────────────────────────── */
    function initReveal() {
        var items = document.querySelectorAll(".reveal");
        if (!items.length) return;

        if (reduceMotion || !("IntersectionObserver" in window)) {
            items.forEach(function (el) { el.classList.add("is-visible"); });
            return;
        }

        var io = new IntersectionObserver(function (entries) {
            entries.forEach(function (entry) {
                if (entry.isIntersecting) {
                    entry.target.classList.add("is-visible");
                    io.unobserve(entry.target);
                }
            });
        }, { threshold: 0.12, rootMargin: "0px 0px -8% 0px" });

        items.forEach(function (el) { io.observe(el); });
    }

    /* Called after a template injects new markup (e.g. table rows). */
    window.refreshReveal = function (scope) {
        if (reduceMotion || !("IntersectionObserver" in window)) return;
        var root = scope || document;
        root.querySelectorAll(".reveal:not(.is-visible)").forEach(function (el) {
            el.classList.add("is-visible");
        });
    };

    /* ── Magnetic buttons ─────────────────────────────────────────────────── */
    function initMagnetic() {
        if (reduceMotion || !finePointer) return;
        document.querySelectorAll(".magnetic").forEach(function (el) {
            var strength = parseFloat(el.getAttribute("data-magnet")) || 6;
            el.addEventListener("pointermove", function (e) {
                var r = el.getBoundingClientRect();
                var x = (e.clientX - (r.left + r.width / 2)) / (r.width / 2);
                var y = (e.clientY - (r.top + r.height / 2)) / (r.height / 2);
                el.style.setProperty("--mx", (x * strength).toFixed(2) + "px");
                el.style.setProperty("--my", (y * strength).toFixed(2) + "px");
            });
            el.addEventListener("pointerleave", function () {
                el.style.setProperty("--mx", "0px");
                el.style.setProperty("--my", "0px");
            });
        });
    }

    /* ── Tilt cards ───────────────────────────────────────────────────────── */
    function initTilt() {
        if (reduceMotion || !finePointer) return;
        document.querySelectorAll(".tilt").forEach(function (el) {
            var max = parseFloat(el.getAttribute("data-tilt")) || 5;
            el.addEventListener("pointermove", function (e) {
                var r = el.getBoundingClientRect();
                var px = (e.clientX - r.left) / r.width;
                var py = (e.clientY - r.top) / r.height;
                var ry = (px - 0.5) * (max * 2);
                var rx = (0.5 - py) * (max * 2);
                el.style.transform =
                    "perspective(900px) rotateX(" + rx.toFixed(2) + "deg) rotateY(" + ry.toFixed(2) + "deg)";
            });
            el.addEventListener("pointerleave", function () {
                el.style.transform = "perspective(900px) rotateX(0) rotateY(0)";
            });
        });
    }

    /* ── Animated counters ────────────────────────────────────────────────── */
    function countTo(el) {
        var target = parseFloat(el.getAttribute("data-count"));
        if (isNaN(target)) return;
        var suffix = el.getAttribute("data-suffix") || "";
        var dur = 1100;
        var start = null;
        function frame(ts) {
            if (start === null) start = ts;
            var p = Math.min((ts - start) / dur, 1);
            var eased = 1 - Math.pow(1 - p, 3);
            el.textContent = Math.round(target * eased) + suffix;
            if (p < 1) requestAnimationFrame(frame);
            else el.textContent = target + suffix;
        }
        requestAnimationFrame(frame);
    }

    function initCounters() {
        var els = document.querySelectorAll("[data-count]");
        if (!els.length) return;
        if (reduceMotion || !("IntersectionObserver" in window)) {
            els.forEach(function (el) {
                el.textContent = el.getAttribute("data-count") + (el.getAttribute("data-suffix") || "");
            });
            return;
        }
        var io = new IntersectionObserver(function (entries) {
            entries.forEach(function (entry) {
                if (entry.isIntersecting) {
                    countTo(entry.target);
                    io.unobserve(entry.target);
                }
            });
        }, { threshold: 0.5 });
        els.forEach(function (el) { io.observe(el); });
    }

    /* ── Parallax layers ──────────────────────────────────────────────────── */
    function initParallax() {
        if (reduceMotion || !finePointer) return;
        var layers = document.querySelectorAll("[data-parallax]");
        if (!layers.length) return;
        var raf = null;
        window.addEventListener("pointermove", function (e) {
            if (raf) return;
            raf = requestAnimationFrame(function () {
                var cx = e.clientX / window.innerWidth - 0.5;
                var cy = e.clientY / window.innerHeight - 0.5;
                layers.forEach(function (el) {
                    var depth = parseFloat(el.getAttribute("data-parallax")) || 12;
                    el.style.transform =
                        "translate3d(" + (-cx * depth).toFixed(2) + "px," +
                        (-cy * depth).toFixed(2) + "px,0)";
                });
                raf = null;
            });
        });
    }

    /* ── Boot ─────────────────────────────────────────────────────────────── */
    function boot() {
        if (window.__vstdRevealFallback) clearTimeout(window.__vstdRevealFallback);
        initSidebar();
        initReveal();
        initMagnetic();
        initTilt();
        initCounters();
        initParallax();
    }

    if (document.readyState === "loading") {
        document.addEventListener("DOMContentLoaded", boot);
    } else {
        boot();
    }
})();
