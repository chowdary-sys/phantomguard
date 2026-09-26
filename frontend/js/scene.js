/* PhantomGuard — Three.js scenes
   1. Background particle drift (whole page)
   2. Hero: shield core + orbiting threat network + scanning plane
   3. Live radar: sweeping disc with watcher rings and threat blips
   All scenes pause when off-screen or when the tab is hidden.            */

const Scenes = (() => {
  const CYAN = 0x31e6ff, VIOLET = 0x8b6bff, RED = 0xff4d6a, GREEN = 0x2fe0a0;
  const reduced = matchMedia('(prefers-reduced-motion: reduce)').matches;
  const scenes = [];
  let rafId = null, lastT = 0;

  function loop(t) {
    rafId = requestAnimationFrame(loop);
    const dt = Math.min((t - lastT) / 1000, 0.1);
    lastT = t;
    if (document.hidden) return;
    for (const s of scenes) {
      if (s.visible && s.tick) { try { s.tick(dt, t / 1000); } catch (_) {} }
    }
  }

  function observe(el, scene) {
    const io = new IntersectionObserver(
      ([e]) => { scene.visible = e.isIntersecting; },
      { threshold: 0.02 }
    );
    io.observe(el);
  }

  function fitRenderer(renderer, camera, el) {
    const w = el.clientWidth || 1, h = el.clientHeight || 1;
    renderer.setSize(w, h, false);
    renderer.setPixelRatio(Math.min(devicePixelRatio, 2));
    camera.aspect = w / h;
    camera.updateProjectionMatrix();
  }

  /* ---------------------------------------------------------------- */
  function background(canvas) {
    if (!canvas || !window.THREE) return;
    const renderer = new THREE.WebGLRenderer({ canvas, alpha: true, antialias: false });
    const scene = new THREE.Scene();
    const camera = new THREE.PerspectiveCamera(60, 1, 0.1, 100);
    camera.position.z = 22;

    const N = reduced ? 220 : 900;
    const pos = new Float32Array(N * 3), vel = new Float32Array(N);
    for (let i = 0; i < N; i++) {
      pos[i * 3] = (Math.random() - 0.5) * 80;
      pos[i * 3 + 1] = (Math.random() - 0.5) * 55;
      pos[i * 3 + 2] = (Math.random() - 0.5) * 45;
      vel[i] = 0.3 + Math.random() * 1.1;
    }
    const geo = new THREE.BufferGeometry();
    geo.setAttribute('position', new THREE.BufferAttribute(pos, 3));
    const pts = new THREE.Points(geo, new THREE.PointsMaterial({
      color: CYAN, size: 0.13, transparent: true, opacity: 0.55,
      blending: THREE.AdditiveBlending, depthWrite: false,
    }));
    scene.add(pts);

    const resize = () => {
      renderer.setSize(innerWidth, innerHeight, false);
      renderer.setPixelRatio(Math.min(devicePixelRatio, 1.6));
      camera.aspect = innerWidth / innerHeight;
      camera.updateProjectionMatrix();
    };
    resize();
    addEventListener('resize', resize);

    let mx = 0, my = 0;
    addEventListener('pointermove', (e) => {
      mx = (e.clientX / innerWidth - 0.5) * 2;
      my = (e.clientY / innerHeight - 0.5) * 2;
    });

    const s = {
      visible: true,
      tick(dt) {
        const p = geo.attributes.position.array;
        for (let i = 0; i < N; i++) {
          p[i * 3 + 1] += vel[i] * dt * 0.9;
          if (p[i * 3 + 1] > 28) p[i * 3 + 1] = -28;
        }
        geo.attributes.position.needsUpdate = true;
        camera.position.x += (mx * 2.2 - camera.position.x) * 0.03;
        camera.position.y += (-my * 1.6 - camera.position.y) * 0.03;
        camera.lookAt(0, 0, 0);
        renderer.render(scene, camera);
      },
    };
    scenes.push(s);
    return s;
  }

  /* ---------------------------------------------------------------- */
  function hero(canvas) {
    if (!canvas || !window.THREE) return;
    const el = canvas.parentElement;
    const renderer = new THREE.WebGLRenderer({ canvas, alpha: true, antialias: true });
    const scene = new THREE.Scene();
    const camera = new THREE.PerspectiveCamera(50, 1, 0.1, 200);
    camera.position.set(0, 0, 17.5);

    // The shield sits behind the headline, so it is scaled down and pushed
    // back — it should read as an ambient backdrop, never compete with the text.
    const root = new THREE.Group();
    root.scale.setScalar(0.92);
    scene.add(root);

    // --- shield core: icosahedron shell + inner glow -----------------
    const shellGeo = new THREE.IcosahedronGeometry(3.5, 2);
    const shell = new THREE.Mesh(shellGeo, new THREE.MeshBasicMaterial({
      color: CYAN, wireframe: true, transparent: true, opacity: 0.34,
    }));
    root.add(shell);

    const inner = new THREE.Mesh(
      new THREE.IcosahedronGeometry(2.55, 1),
      new THREE.MeshBasicMaterial({
        color: VIOLET, wireframe: true, transparent: true, opacity: 0.44,
      })
    );
    root.add(inner);

    const core = new THREE.Mesh(
      new THREE.SphereGeometry(1.25, 32, 32),
      new THREE.MeshBasicMaterial({ color: CYAN, transparent: true, opacity: 0.16 })
    );
    root.add(core);

    // --- three orbiting rings = the three detection layers ------------
    const ringColors = [CYAN, VIOLET, 0xff5fa8];
    const rings = ringColors.map((c, i) => {
      const r = new THREE.Mesh(
        new THREE.TorusGeometry(5.1 + i * 0.95, 0.018, 8, 140),
        new THREE.MeshBasicMaterial({ color: c, transparent: true, opacity: 0.55 })
      );
      r.rotation.x = Math.PI / 2.4 + i * 0.42;
      r.rotation.y = i * 0.7;
      root.add(r);
      return r;
    });

    // --- incoming "threats" that get absorbed by the shield -----------
    const THREATS = reduced ? 8 : 26;
    const threats = [];
    const tGeo = new THREE.SphereGeometry(0.075, 8, 8);
    for (let i = 0; i < THREATS; i++) {
      const m = new THREE.Mesh(tGeo, new THREE.MeshBasicMaterial({
        color: RED, transparent: true, opacity: 0.9,
      }));
      root.add(m);
      threats.push({
        mesh: m,
        reset() {
          const a = Math.random() * Math.PI * 2, b = Math.acos(2 * Math.random() - 1);
          this.dir = new THREE.Vector3(
            Math.sin(b) * Math.cos(a), Math.sin(b) * Math.sin(a), Math.cos(b)
          );
          this.r = 11 + Math.random() * 5;
          this.speed = 1.6 + Math.random() * 2.4;
          this.hit = 0;
        },
      });
      threats[i].reset();
      threats[i].r = 4 + Math.random() * 12; // stagger the first wave
    }

    // --- impact flashes on the shell ---------------------------------
    const flashes = [];
    const fGeo = new THREE.RingGeometry(0.1, 0.5, 24);
    for (let i = 0; i < 8; i++) {
      const m = new THREE.Mesh(fGeo, new THREE.MeshBasicMaterial({
        color: GREEN, transparent: true, opacity: 0, side: THREE.DoubleSide,
      }));
      m.visible = false;
      root.add(m);
      flashes.push({ mesh: m, life: 0 });
    }
    function flashAt(dir) {
      const f = flashes.find((x) => x.life <= 0);
      if (!f) return;
      f.life = 1;
      f.mesh.visible = true;
      f.mesh.position.copy(dir).multiplyScalar(3.55);
      f.mesh.lookAt(0, 0, 0);
    }

    // --- particle constellation around everything ---------------------
    const N = reduced ? 90 : 260;
    const pp = new Float32Array(N * 3);
    for (let i = 0; i < N; i++) {
      const a = Math.random() * Math.PI * 2, b = Math.acos(2 * Math.random() - 1);
      const r = 6.5 + Math.random() * 7;
      pp[i * 3] = r * Math.sin(b) * Math.cos(a);
      pp[i * 3 + 1] = r * Math.sin(b) * Math.sin(a);
      pp[i * 3 + 2] = r * Math.cos(b);
    }
    const pGeo = new THREE.BufferGeometry();
    pGeo.setAttribute('position', new THREE.BufferAttribute(pp, 3));
    root.add(new THREE.Points(pGeo, new THREE.PointsMaterial({
      color: VIOLET, size: 0.085, transparent: true, opacity: 0.75,
      blending: THREE.AdditiveBlending, depthWrite: false,
    })));

    // --- scanning plane sweeping the shield ---------------------------
    const scan = new THREE.Mesh(
      new THREE.RingGeometry(0.2, 5.9, 64),
      new THREE.MeshBasicMaterial({
        color: CYAN, transparent: true, opacity: 0.07, side: THREE.DoubleSide,
      })
    );
    scan.rotation.x = Math.PI / 2;
    root.add(scan);

    const resize = () => fitRenderer(renderer, camera, el);
    resize();
    addEventListener('resize', resize);

    let mx = 0, my = 0;
    el.addEventListener('pointermove', (e) => {
      const r = el.getBoundingClientRect();
      mx = ((e.clientX - r.left) / r.width - 0.5) * 2;
      my = ((e.clientY - r.top) / r.height - 0.5) * 2;
    });

    const s = {
      visible: true,
      tick(dt, t) {
        root.rotation.y += dt * 0.16;
        shell.rotation.y -= dt * 0.1;
        shell.rotation.x += dt * 0.045;
        inner.rotation.y += dt * 0.26;
        inner.rotation.z -= dt * 0.14;
        core.scale.setScalar(1 + Math.sin(t * 1.7) * 0.07);
        core.material.opacity = 0.13 + Math.sin(t * 1.7) * 0.05;
        rings.forEach((r, i) => { r.rotation.z += dt * (0.22 + i * 0.1); });

        scan.position.y = Math.sin(t * 0.55) * 5.2;
        scan.material.opacity = 0.1 - Math.abs(scan.position.y) * 0.013;

        for (const th of threats) {
          th.r -= th.speed * dt;
          if (th.r <= 3.55) {
            flashAt(th.dir);
            th.reset();
          }
          th.mesh.position.copy(th.dir).multiplyScalar(th.r);
          const near = Math.max(0, 1 - (th.r - 3.5) / 5);
          th.mesh.material.opacity = 0.3 + near * 0.65;
          th.mesh.scale.setScalar(1 + near * 1.6);
        }

        for (const f of flashes) {
          if (f.life <= 0) continue;
          f.life -= dt * 2.1;
          const k = 1 - f.life;
          f.mesh.scale.setScalar(0.4 + k * 2.6);
          f.mesh.material.opacity = Math.max(0, f.life * 0.75);
          if (f.life <= 0) f.mesh.visible = false;
        }

        camera.position.x += (mx * 2.6 - camera.position.x) * 0.04;
        camera.position.y += (-my * 1.9 - camera.position.y) * 0.04;
        camera.lookAt(0, 0, 0);
        renderer.render(scene, camera);
      },
    };
    scenes.push(s);
    observe(el, s);
    return s;
  }

  /* ---------------------------------------------------------------- */
  function radar(host) {
    if (!host || !window.THREE) return null;
    host.innerHTML = '';
    const canvas = document.createElement('canvas');
    canvas.style.cssText = 'width:100%;height:100%;display:block';
    host.appendChild(canvas);

    const renderer = new THREE.WebGLRenderer({ canvas, alpha: true, antialias: true });
    const scene = new THREE.Scene();
    const camera = new THREE.PerspectiveCamera(45, 1, 0.1, 100);
    camera.position.set(0, 9.6, 6.6);
    camera.lookAt(0, 0, 0);

    const root = new THREE.Group();
    scene.add(root);

    // concentric rings
    for (let i = 1; i <= 4; i++) {
      const g = new THREE.RingGeometry(i * 1.25 - 0.01, i * 1.25, 96);
      const m = new THREE.Mesh(g, new THREE.MeshBasicMaterial({
        color: CYAN, transparent: true, opacity: 0.34 - i * 0.045,
        side: THREE.DoubleSide,
      }));
      m.rotation.x = -Math.PI / 2;
      root.add(m);
    }
    // cross hairs
    const lm = new THREE.LineBasicMaterial({ color: CYAN, transparent: true, opacity: 0.2 });
    for (let i = 0; i < 4; i++) {
      const a = (i * Math.PI) / 4;
      const g = new THREE.BufferGeometry().setFromPoints([
        new THREE.Vector3(-Math.cos(a) * 5, 0, -Math.sin(a) * 5),
        new THREE.Vector3(Math.cos(a) * 5, 0, Math.sin(a) * 5),
      ]);
      root.add(new THREE.Line(g, lm));
    }

    // sweep wedge
    const sweep = new THREE.Mesh(
      new THREE.CircleGeometry(5, 48, 0, Math.PI / 3.4),
      new THREE.MeshBasicMaterial({
        color: GREEN, transparent: true, opacity: 0.18, side: THREE.DoubleSide,
      })
    );
    sweep.rotation.x = -Math.PI / 2;
    root.add(sweep);

    // centre core
    const centre = new THREE.Mesh(
      new THREE.SphereGeometry(0.28, 20, 20),
      new THREE.MeshBasicMaterial({ color: CYAN, transparent: true, opacity: 0.85 })
    );
    root.add(centre);

    // blips
    const blips = [];
    const bGeo = new THREE.SphereGeometry(0.13, 12, 12);
    const ringGeo = new THREE.RingGeometry(0.16, 0.22, 20);

    function addBlip(level) {
      const color = level === 'high' ? RED : level === 'medium' ? 0xffb340 : GREEN;
      const a = Math.random() * Math.PI * 2;
      const r = 1.1 + Math.random() * 3.6;
      const g = new THREE.Group();
      const dot = new THREE.Mesh(bGeo, new THREE.MeshBasicMaterial({ color }));
      const ring = new THREE.Mesh(ringGeo, new THREE.MeshBasicMaterial({
        color, transparent: true, opacity: 0.8, side: THREE.DoubleSide,
      }));
      ring.rotation.x = -Math.PI / 2;
      g.add(dot); g.add(ring);
      g.position.set(Math.cos(a) * r, 0.06, Math.sin(a) * r);
      root.add(g);
      blips.push({ g, ring, dot, life: 1, ttl: level === 'high' ? 14 : 8 });
      if (blips.length > 26) {
        const old = blips.shift();
        root.remove(old.g);
      }
    }

    const resize = () => fitRenderer(renderer, camera, host);
    resize();
    const ro = new ResizeObserver(resize);
    ro.observe(host);

    const s = {
      visible: true,
      addBlip,
      tick(dt, t) {
        sweep.rotation.z -= dt * 0.85;
        centre.scale.setScalar(1 + Math.sin(t * 2.4) * 0.16);
        for (let i = blips.length - 1; i >= 0; i--) {
          const b = blips[i];
          b.life -= dt / b.ttl;
          if (b.life <= 0) { root.remove(b.g); blips.splice(i, 1); continue; }
          const k = 1 - b.life;
          b.ring.scale.setScalar(1 + (k % 0.34) * 5);
          b.ring.material.opacity = 0.7 * (1 - (k % 0.34) / 0.34) * b.life;
          b.dot.material.opacity = b.life;
          b.dot.material.transparent = true;
        }
        renderer.render(scene, camera);
      },
      dispose() {
        ro.disconnect();
        const i = scenes.indexOf(s);
        if (i >= 0) scenes.splice(i, 1);
        renderer.dispose();
      },
    };
    scenes.push(s);
    observe(host, s);
    return s;
  }

  /* ----------------------------------------------------------------
     Gate scene — the first thing anyone sees. A shield core inside three
     orbiting detection rings, standing on a perspective grid, with hostile
     traffic streaming in and breaking against it.
     ---------------------------------------------------------------- */
  function gate(canvas) {
    if (!canvas || !window.THREE) return null;
    const el = canvas.parentElement;
    const renderer = new THREE.WebGLRenderer({ canvas, alpha: true, antialias: true });
    const scene = new THREE.Scene();
    scene.fog = new THREE.FogExp2(0x05070f, 0.021);
    const camera = new THREE.PerspectiveCamera(46, 1, 0.1, 400);
    camera.position.set(0, 2.4, 20);

    const root = new THREE.Group();
    scene.add(root);

    // --- perspective grid floor --------------------------------------
    const grid = new THREE.GridHelper(120, 60, CYAN, 0x1b2a52);
    grid.material.transparent = true;
    grid.material.opacity = 0.16;
    grid.position.y = -7.5;
    scene.add(grid);

    // --- shield stack --------------------------------------------------
    const shell = new THREE.Mesh(
      new THREE.IcosahedronGeometry(4.2, 3),
      new THREE.MeshBasicMaterial({ color: CYAN, wireframe: true,
                                    transparent: true, opacity: 0.2 })
    );
    root.add(shell);

    const mid = new THREE.Mesh(
      new THREE.IcosahedronGeometry(3.1, 1),
      new THREE.MeshBasicMaterial({ color: VIOLET, wireframe: true,
                                    transparent: true, opacity: 0.4 })
    );
    root.add(mid);

    const core = new THREE.Mesh(
      new THREE.IcosahedronGeometry(1.5, 2),
      new THREE.MeshBasicMaterial({ color: CYAN, transparent: true, opacity: 0.3 })
    );
    root.add(core);

    const halo = new THREE.Mesh(
      new THREE.SphereGeometry(2.0, 24, 24),
      new THREE.MeshBasicMaterial({ color: CYAN, transparent: true, opacity: 0.09,
                                    blending: THREE.AdditiveBlending, depthWrite: false })
    );
    root.add(halo);

    // --- three layer rings ---------------------------------------------
    const ringColors = [CYAN, VIOLET, 0xff5fa8];
    const rings = ringColors.map((c, i) => {
      const g = new THREE.Group();
      const torus = new THREE.Mesh(
        new THREE.TorusGeometry(6.2 + i * 1.5, 0.026, 8, 160),
        new THREE.MeshBasicMaterial({ color: c, transparent: true, opacity: 0.55 })
      );
      g.add(torus);
      // a bead that runs the ring like a packet on a wire
      const bead = new THREE.Mesh(
        new THREE.SphereGeometry(0.12, 14, 14),
        new THREE.MeshBasicMaterial({ color: c })
      );
      g.add(bead);
      g.rotation.x = Math.PI / 2.1 + i * 0.5;
      g.rotation.y = i * 0.8;
      root.add(g);
      return { g, bead, radius: 6.2 + i * 1.5, speed: 0.5 + i * 0.22, phase: i * 2 };
    });

    // --- incoming hostile traffic ---------------------------------------
    const COUNT = reduced ? 10 : 40;
    const threats = [];
    const tGeo = new THREE.SphereGeometry(0.085, 8, 8);
    const trailGeo = new THREE.CylinderGeometry(0.02, 0.055, 1.6, 6);
    for (let i = 0; i < COUNT; i++) {
      const g = new THREE.Group();
      const dot = new THREE.Mesh(tGeo, new THREE.MeshBasicMaterial({
        color: RED, transparent: true, opacity: 0.9 }));
      const trail = new THREE.Mesh(trailGeo, new THREE.MeshBasicMaterial({
        color: RED, transparent: true, opacity: 0.3,
        blending: THREE.AdditiveBlending, depthWrite: false }));
      trail.position.y = 0.9;
      g.add(dot); g.add(trail);
      root.add(g);
      const t = {
        g,
        reset() {
          const a = Math.random() * Math.PI * 2;
          const b = Math.acos(2 * Math.random() - 1);
          this.dir = new THREE.Vector3(Math.sin(b) * Math.cos(a),
                                       Math.sin(b) * Math.sin(a), Math.cos(b));
          this.r = 15 + Math.random() * 9;
          this.speed = 2.4 + Math.random() * 3.6;
        },
      };
      t.reset();
      t.r = 4.3 + Math.random() * 20;
      threats.push(t);
    }

    // --- deflection flashes ----------------------------------------------
    const flashes = [];
    const fGeo = new THREE.RingGeometry(0.12, 0.42, 26);
    for (let i = 0; i < 12; i++) {
      const m = new THREE.Mesh(fGeo, new THREE.MeshBasicMaterial({
        color: GREEN, transparent: true, opacity: 0, side: THREE.DoubleSide,
        blending: THREE.AdditiveBlending, depthWrite: false }));
      m.visible = false;
      root.add(m);
      flashes.push({ mesh: m, life: 0 });
    }
    function flashAt(dir) {
      const f = flashes.find((x) => x.life <= 0);
      if (!f) return;
      f.life = 1;
      f.mesh.visible = true;
      f.mesh.position.copy(dir).multiplyScalar(4.25);
      f.mesh.lookAt(0, 0, 0);
    }

    // --- ambient constellation --------------------------------------------
    const N = reduced ? 140 : 420;
    const pp = new Float32Array(N * 3);
    for (let i = 0; i < N; i++) {
      const a = Math.random() * Math.PI * 2, b = Math.acos(2 * Math.random() - 1);
      const r = 9 + Math.random() * 16;
      pp[i * 3] = r * Math.sin(b) * Math.cos(a);
      pp[i * 3 + 1] = r * Math.sin(b) * Math.sin(a) * 0.65;
      pp[i * 3 + 2] = r * Math.cos(b);
    }
    const pGeo = new THREE.BufferGeometry();
    pGeo.setAttribute('position', new THREE.BufferAttribute(pp, 3));
    root.add(new THREE.Points(pGeo, new THREE.PointsMaterial({
      color: VIOLET, size: 0.1, transparent: true, opacity: 0.75,
      blending: THREE.AdditiveBlending, depthWrite: false })));

    // --- scanning sweep ----------------------------------------------------
    const sweep = new THREE.Mesh(
      new THREE.RingGeometry(0.3, 7.6, 72),
      new THREE.MeshBasicMaterial({ color: CYAN, transparent: true, opacity: 0.07,
                                    side: THREE.DoubleSide,
                                    blending: THREE.AdditiveBlending, depthWrite: false })
    );
    sweep.rotation.x = Math.PI / 2;
    root.add(sweep);

    const resize = () => fitRenderer(renderer, camera, el);
    resize();
    addEventListener('resize', resize);
    const ro = new ResizeObserver(resize);
    ro.observe(el);

    let mx = 0, my = 0;
    el.addEventListener('pointermove', (e) => {
      const r = el.getBoundingClientRect();
      mx = ((e.clientX - r.left) / r.width - 0.5) * 2;
      my = ((e.clientY - r.top) / r.height - 0.5) * 2;
    });

    const s = {
      visible: true,
      tick(dt, t) {
        root.rotation.y += dt * 0.11;
        shell.rotation.y -= dt * 0.08;
        shell.rotation.x += dt * 0.035;
        mid.rotation.y += dt * 0.22;
        mid.rotation.z -= dt * 0.13;
        core.rotation.y -= dt * 0.4;
        core.scale.setScalar(1 + Math.sin(t * 1.8) * 0.09);
        halo.scale.setScalar(1 + Math.sin(t * 1.8) * 0.06);
        halo.material.opacity = 0.07 + Math.sin(t * 1.8) * 0.035;

        rings.forEach((r, i) => {
          r.g.rotation.z += dt * (0.2 + i * 0.09);
          const a = t * r.speed + r.phase;
          r.bead.position.set(Math.cos(a) * r.radius, Math.sin(a) * r.radius, 0);
        });

        sweep.position.y = Math.sin(t * 0.45) * 6.4;
        sweep.material.opacity = 0.085 - Math.abs(sweep.position.y) * 0.011;

        for (const th of threats) {
          th.r -= th.speed * dt;
          if (th.r <= 4.25) { flashAt(th.dir); th.reset(); }
          const p = th.dir.clone().multiplyScalar(th.r);
          th.g.position.copy(p);
          th.g.lookAt(0, 0, 0);
          th.g.rotateX(Math.PI / 2);
          const near = Math.max(0, 1 - (th.r - 4.2) / 7);
          th.g.children[0].material.opacity = 0.3 + near * 0.7;
          th.g.children[1].material.opacity = 0.12 + near * 0.35;
          th.g.scale.setScalar(1 + near * 1.5);
        }

        for (const f of flashes) {
          if (f.life <= 0) continue;
          f.life -= dt * 1.9;
          f.mesh.scale.setScalar(0.5 + (1 - f.life) * 3.4);
          f.mesh.material.opacity = Math.max(0, f.life * 0.8);
          if (f.life <= 0) f.mesh.visible = false;
        }

        grid.position.z = ((t * 1.6) % 2) - 1;

        camera.position.x += (mx * 3.4 - camera.position.x) * 0.035;
        camera.position.y += (2.4 - my * 2.2 - camera.position.y) * 0.035;
        camera.lookAt(0, 0, 0);
        renderer.render(scene, camera);
      },
      dispose() { ro.disconnect(); renderer.dispose(); },
    };
    scenes.push(s);
    observe(el, s);
    start();
    return s;
  }

  /* ----------------------------------------------------------------
     Portal banner — a calm, wide version of the shield for the signed-in
     landing strip. State-aware: green and steady when protected, amber and
     restless when monitoring is off.
     ---------------------------------------------------------------- */
  function portal(canvas) {
    if (!canvas || !window.THREE) return null;
    const el = canvas.parentElement;
    const renderer = new THREE.WebGLRenderer({ canvas, alpha: true, antialias: true });
    const scene = new THREE.Scene();
    const camera = new THREE.PerspectiveCamera(42, 1, 0.1, 200);
    camera.position.set(0, 0, 16);

    const root = new THREE.Group();
    scene.add(root);

    const shell = new THREE.Mesh(
      new THREE.IcosahedronGeometry(3.3, 2),
      new THREE.MeshBasicMaterial({ color: CYAN, wireframe: true,
                                    transparent: true, opacity: 0.2 })
    );
    root.add(shell);

    const orbit = new THREE.Group();
    const dots = [];
    for (let i = 0; i < (reduced ? 12 : 44); i++) {
      const d = new THREE.Mesh(
        new THREE.SphereGeometry(0.06, 8, 8),
        new THREE.MeshBasicMaterial({ color: CYAN, transparent: true, opacity: 0.8 })
      );
      const a = (i / 44) * Math.PI * 2;
      const r = 4.6 + Math.random() * 2.6;
      d.userData = { a, r, y: (Math.random() - 0.5) * 3.2, sp: 0.2 + Math.random() * 0.4 };
      orbit.add(d);
      dots.push(d);
    }
    root.add(orbit);

    const ring = new THREE.Mesh(
      new THREE.TorusGeometry(5.6, 0.02, 8, 140),
      new THREE.MeshBasicMaterial({ color: GREEN, transparent: true, opacity: 0.4 })
    );
    ring.rotation.x = Math.PI / 2.3;
    root.add(ring);

    const resize = () => fitRenderer(renderer, camera, el);
    resize();
    const ro = new ResizeObserver(resize);
    ro.observe(el);

    let protectedState = false;

    const s = {
      visible: true,
      setProtected(on) {
        protectedState = !!on;
        const c = on ? GREEN : 0xffb340;
        ring.material.color.setHex(c);
        dots.forEach((d) => d.material.color.setHex(on ? CYAN : 0xffb340));
      },
      tick(dt, t) {
        root.rotation.y += dt * 0.14;
        shell.rotation.y -= dt * 0.1;
        shell.rotation.x += dt * 0.04;
        ring.rotation.z += dt * (protectedState ? 0.3 : 0.9);
        ring.material.opacity = protectedState
          ? 0.4 : 0.25 + Math.abs(Math.sin(t * 3)) * 0.35;
        for (const d of dots) {
          d.userData.a += dt * d.userData.sp;
          d.position.set(Math.cos(d.userData.a) * d.userData.r, d.userData.y,
                         Math.sin(d.userData.a) * d.userData.r);
        }
        camera.lookAt(0, 0, 0);
        renderer.render(scene, camera);
      },
      dispose() { ro.disconnect(); renderer.dispose(); },
    };
    scenes.push(s);
    observe(el, s);
    start();
    return s;
  }

  function start() {
    if (rafId === null) { lastT = performance.now(); rafId = requestAnimationFrame(loop); }
  }

  return { background, hero, gate, portal, radar, start, reduced };
})();
