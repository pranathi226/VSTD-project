/* ============================================================================
   VSTD Platform — 3D hero
   An abstract "monitored network" rendered with Three.js: a faceted asset core
   wrapped in a node mesh, linked indicators, orbital telemetry rings and a
   sweeping scan arc. Purpose-built for a threat-detection console — no robots,
   no neon. Degrades gracefully to the CSS gradient panel if WebGL or the CDN
   is unavailable, and renders a single static frame for reduced-motion users.
   ========================================================================= */

import * as THREE from "https://cdn.jsdelivr.net/npm/three@0.160.0/build/three.module.js";

const PALETTE = {
    forest: 0x183d35,
    forestDeep: 0x0e2620,
    sage: 0xb8c9b5,
    terracotta: 0xc87960,
    ivory: 0xf8f5ef,
    gold: 0xb9924b
};

const reduceMotion =
    window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;

/* Fibonacci sphere — even distribution of nodes on a sphere surface. */
function spherePoints(count, radius) {
    const pts = [];
    const golden = Math.PI * (3 - Math.sqrt(5));
    for (let i = 0; i < count; i++) {
        const y = 1 - (i / (count - 1)) * 2;
        const r = Math.sqrt(Math.max(0, 1 - y * y));
        const theta = golden * i;
        pts.push(new THREE.Vector3(
            Math.cos(theta) * r * radius,
            y * radius,
            Math.sin(theta) * r * radius
        ));
    }
    return pts;
}

function createScene(container) {
    const canvas = container.querySelector(".hero-3d-canvas");
    if (!canvas) return null;

    const width = container.clientWidth || 420;
    const height = container.clientHeight || 340;

    const renderer = new THREE.WebGLRenderer({
        canvas: canvas,
        antialias: true,
        alpha: true,
        powerPreference: "high-performance"
    });
    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 1.5));
    renderer.setSize(width, height, false);
    renderer.setClearColor(0x000000, 0);
    if (renderer.outputColorSpace !== undefined) {
        renderer.outputColorSpace = THREE.SRGBColorSpace;
    }

    const scene = new THREE.Scene();
    const camera = new THREE.PerspectiveCamera(38, width / height, 0.1, 100);
    camera.position.set(0, 0.35, 5.4);
    camera.lookAt(0, 0, 0);

    const root = new THREE.Group();
    scene.add(root);

    /* ── Lighting: soft key + cool fill + warm rim ────────────────────────── */
    scene.add(new THREE.HemisphereLight(PALETTE.ivory, PALETTE.sage, 1.05));

    const key = new THREE.DirectionalLight(0xffffff, 2.0);
    key.position.set(3.2, 4.4, 3.6);
    scene.add(key);

    const rim = new THREE.DirectionalLight(PALETTE.terracotta, 0.9);
    rim.position.set(-4.0, -1.4, -2.6);
    scene.add(rim);

    const fill = new THREE.DirectionalLight(PALETTE.sage, 0.35);
    fill.position.set(-3.0, 2.0, 2.4);
    scene.add(fill);

    /* ── Asset core: matte faceted body ───────────────────────────────────── */
    const coreGeo = new THREE.IcosahedronGeometry(1.24, 1);
    const coreMat = new THREE.MeshStandardMaterial({
        color: PALETTE.forest,
        roughness: 0.82,
        metalness: 0.06,
        flatShading: true
    });
    const core = new THREE.Mesh(coreGeo, coreMat);
    root.add(core);

    /* ── Node mesh shell ──────────────────────────────────────────────────── */
    const shellGeo = new THREE.IcosahedronGeometry(1.52, 1);
    const shellMat = new THREE.MeshBasicMaterial({
        color: PALETTE.sage,
        wireframe: true,
        transparent: true,
        opacity: 0.42
    });
    const shell = new THREE.Mesh(shellGeo, shellMat);
    root.add(shell);

    const outerGeo = new THREE.IcosahedronGeometry(1.72, 0);
    const outerMat = new THREE.MeshBasicMaterial({
        color: PALETTE.forest,
        wireframe: true,
        transparent: true,
        opacity: 0.14
    });
    const outer = new THREE.Mesh(outerGeo, outerMat);
    root.add(outer);

    /* ── Indicator nodes hovering on the shell ────────────────────────────── */
    const nodes = new THREE.Group();
    const nodePts = spherePoints(14, 1.72);
    const nodeGeo = new THREE.SphereGeometry(0.045, 12, 12);
    nodePts.forEach(function (p, i) {
        const isThreat = i % 4 === 0;
        const mat = new THREE.MeshStandardMaterial({
            color: isThreat ? PALETTE.terracotta : PALETTE.sage,
            roughness: 0.5,
            metalness: 0.1,
            emissive: isThreat ? PALETTE.terracotta : PALETTE.forest,
            emissiveIntensity: isThreat ? 0.28 : 0.08
        });
        const node = new THREE.Mesh(nodeGeo, mat);
        node.position.copy(p);
        node.scale.setScalar(isThreat ? 1.25 : 1);
        nodes.add(node);
    });
    root.add(nodes);

    /* ── Links between adjacent nodes ─────────────────────────────────────── */
    const linkVerts = [];
    for (let i = 0; i < nodePts.length; i++) {
        for (let j = i + 1; j < nodePts.length; j++) {
            if (nodePts[i].distanceTo(nodePts[j]) < 1.55) {
                linkVerts.push(nodePts[i].x, nodePts[i].y, nodePts[i].z);
                linkVerts.push(nodePts[j].x, nodePts[j].y, nodePts[j].z);
            }
        }
    }
    if (linkVerts.length) {
        const linkGeo = new THREE.BufferGeometry();
        linkGeo.setAttribute("position", new THREE.Float32BufferAttribute(linkVerts, 3));
        const links = new THREE.LineSegments(linkGeo, new THREE.LineBasicMaterial({
            color: PALETTE.forest,
            transparent: true,
            opacity: 0.22
        }));
        root.add(links);
    }

    /* ── Orbital telemetry rings ──────────────────────────────────────────── */
    const ringGroup = new THREE.Group();
    const ringA = new THREE.Mesh(
        new THREE.TorusGeometry(2.06, 0.006, 8, 128),
        new THREE.MeshBasicMaterial({ color: PALETTE.forest, transparent: true, opacity: 0.28 })
    );
    ringA.rotation.x = Math.PI / 2.35;
    const ringB = new THREE.Mesh(
        new THREE.TorusGeometry(2.34, 0.005, 8, 128),
        new THREE.MeshBasicMaterial({ color: PALETTE.sage, transparent: true, opacity: 0.5 })
    );
    ringB.rotation.x = Math.PI / 1.75;
    ringB.rotation.y = 0.6;
    ringGroup.add(ringA, ringB);
    root.add(ringGroup);

    /* ── Sweeping scan arc (rotates like a radar sweep) ───────────────────── */
    const sweep = new THREE.Mesh(
        new THREE.TorusGeometry(1.98, 0.012, 8, 48, Math.PI / 2.4),
        new THREE.MeshBasicMaterial({ color: PALETTE.terracotta, transparent: true, opacity: 0.85 })
    );
    sweep.rotation.x = Math.PI / 2;
    const sweepPivot = new THREE.Group();
    sweepPivot.add(sweep);
    root.add(sweepPivot);

    /* ── Ambient particle dust ────────────────────────────────────────────── */
    const dustCount = 150;
    const dustPos = new Float32Array(dustCount * 3);
    for (let i = 0; i < dustCount; i++) {
        const r = 2.6 + Math.random() * 2.4;
        const t = Math.random() * Math.PI * 2;
        const ph = Math.acos(2 * Math.random() - 1);
        dustPos[i * 3] = r * Math.sin(ph) * Math.cos(t);
        dustPos[i * 3 + 1] = r * Math.cos(ph) * 0.7;
        dustPos[i * 3 + 2] = r * Math.sin(ph) * Math.sin(t);
    }
    const dustGeo = new THREE.BufferGeometry();
    dustGeo.setAttribute("position", new THREE.BufferAttribute(dustPos, 3));
    const dust = new THREE.Points(dustGeo, new THREE.PointsMaterial({
        color: PALETTE.forest,
        size: 0.032,
        transparent: true,
        opacity: 0.42,
        sizeAttenuation: true
    }));
    scene.add(dust);

    /* ── Interaction state ────────────────────────────────────────────────── */
    const pointer = { x: 0, y: 0 };
    const target = { x: 0, y: 0 };
    let scrollOffset = 0;
    let visible = true;
    let running = true;

    if (!reduceMotion) {
        container.addEventListener("pointermove", function (e) {
            const r = container.getBoundingClientRect();
            target.x = ((e.clientX - r.left) / r.width - 0.5) * 2;
            target.y = ((e.clientY - r.top) / r.height - 0.5) * 2;
        });
        container.addEventListener("pointerleave", function () {
            target.x = 0;
            target.y = 0;
        });
        window.addEventListener("scroll", function () {
            const r = container.getBoundingClientRect();
            scrollOffset = (window.innerHeight / 2 - (r.top + r.height / 2)) / window.innerHeight;
        }, { passive: true });
    }

    /* ── Resize ───────────────────────────────────────────────────────────── */
    function resize() {
        const w = container.clientWidth || width;
        const h = container.clientHeight || height;
        if (!w || !h) return;
        renderer.setSize(w, h, false);
        camera.aspect = w / h;
        camera.updateProjectionMatrix();
    }
    if (window.ResizeObserver) {
        new ResizeObserver(resize).observe(container);
    } else {
        window.addEventListener("resize", resize);
    }

    /* Pause rendering when scrolled away or tab hidden. */
    if ("IntersectionObserver" in window) {
        new IntersectionObserver(function (entries) {
            visible = entries[0].isIntersecting;
        }, { threshold: 0.02 }).observe(container);
    }
    document.addEventListener("visibilitychange", function () {
        running = !document.hidden;
        if (running && !reduceMotion) animate();
    });

    /* ── Render loop ──────────────────────────────────────────────────────── */
    const clock = new THREE.Clock();

    function frame() {
        const t = clock.getElapsedTime();

        pointer.x += (target.x - pointer.x) * 0.05;
        pointer.y += (target.y - pointer.y) * 0.05;

        root.rotation.y = t * 0.16 + pointer.x * 0.55;
        root.rotation.x = Math.sin(t * 0.22) * 0.06 + pointer.y * 0.28;

        shell.rotation.y = -t * 0.1;
        outer.rotation.y = t * 0.07;
        outer.rotation.z = t * 0.03;
        nodes.rotation.y = -t * 0.05;
        ringGroup.rotation.y = t * 0.2;
        dust.rotation.y = t * 0.03;

        sweepPivot.rotation.y = t * 1.15;
        sweep.material.opacity = 0.55 + Math.sin(t * 2.2) * 0.28;

        camera.position.z = 5.4 - scrollOffset * 0.8;
        camera.position.y = 0.35 - scrollOffset * 0.4;
        camera.lookAt(0, 0, 0);

        renderer.render(scene, camera);
    }

    let rafId = null;
    function animate() {
        if (rafId !== null) return;
        function loop() {
            if (!visible || document.hidden) {
                rafId = null;
                return;
            }
            frame();
            rafId = requestAnimationFrame(loop);
        }
        rafId = requestAnimationFrame(loop);
    }

    if (reduceMotion) {
        frame(); // single static frame
    } else {
        animate();
    }

    return { frame: frame, animate: animate };
}

function mount() {
    const hosts = document.querySelectorAll("[data-hero3d]");
    if (!hosts.length) return;
    hosts.forEach(function (host) {
        if (host.dataset.heroReady === "1") return;
        try {
            if (createScene(host)) host.dataset.heroReady = "1";
        } catch (err) {
            /* Keep the CSS gradient fallback on any WebGL failure. */
            if (window.console) console.warn("[hero3d] skipped:", err && err.message);
        }
    });
}

/* Mount every hero on the page. A CDN/WebGL failure simply leaves the
   CSS gradient fallback panel in place. */
if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", mount);
} else {
    mount();
}
