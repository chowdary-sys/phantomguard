/* PhantomGuard — 3D SEPS gauge
   A tilted torus arc that fills to the score, with a tick ring, a marker that
   rides the arc, and an HTML value overlay in the centre.                   */

const Gauge = (() => {
  const COLORS = {
    high:   { main: 0xff4d6a, glow: 0xff8fa3, css: '#ff4d6a' },
    medium: { main: 0xffb340, glow: 0xffd48a, css: '#ffb340' },
    low:    { main: 0x2fe0a0, glow: 0x7cf0c6, css: '#2fe0a0' },
  };
  const START = Math.PI * 1.25;   // arc start angle
  const SPAN = Math.PI * 1.5;     // 270° sweep

  function levelOf(v) { return v >= 70 ? 'high' : v >= 40 ? 'medium' : 'low'; }

  function create(host, opts = {}) {
    if (!host) return null;
    host.innerHTML = '';
    host.style.position = 'relative';

    const overlay = document.createElement('div');
    overlay.style.cssText = `position:absolute;inset:0;display:flex;flex-direction:column;
      align-items:center;justify-content:center;pointer-events:none;z-index:2;text-align:center`;
    overlay.innerHTML = `
      <div class="g-val" style="font-size:${opts.big ? 46 : 38}px;font-weight:800;
        line-height:1;font-family:ui-monospace,Menlo,monospace;letter-spacing:-.02em">—</div>
      <div class="g-max" style="font-size:11px;color:#5f6d90;margin-top:5px;
        letter-spacing:.12em">SEPS / 100</div>
      <div class="g-lab" style="font-size:12px;font-weight:700;margin-top:8px;
        letter-spacing:.09em;text-transform:uppercase"></div>`;
    host.appendChild(overlay);

    const valEl = overlay.querySelector('.g-val');
    const labEl = overlay.querySelector('.g-lab');

    if (!window.THREE) {
      return { set(v, l) { valEl.textContent = Math.round(v); labEl.textContent = l || ''; } };
    }

    const canvas = document.createElement('canvas');
    canvas.style.cssText = 'width:100%;height:100%;display:block';
    host.appendChild(canvas);

    const renderer = new THREE.WebGLRenderer({ canvas, alpha: true, antialias: true });
    const scene = new THREE.Scene();
    const camera = new THREE.PerspectiveCamera(40, 1, 0.1, 100);
    camera.position.set(0, 0, 9.4);

    const root = new THREE.Group();
    root.rotation.x = -0.36;          // the tilt that makes it read as 3D
    scene.add(root);

    const R = 2.6, TUBE = 0.20;

    // track
    const track = new THREE.Mesh(
      new THREE.TorusGeometry(R, TUBE, 14, 140, SPAN),
      new THREE.MeshBasicMaterial({ color: 0x1d2742, transparent: true, opacity: 0.95 })
    );
    track.rotation.z = START;
    root.add(track);

    // progress arc (geometry rebuilt as the value animates)
    let arcMat = new THREE.MeshBasicMaterial({ color: COLORS.low.main });
    let arc = new THREE.Mesh(new THREE.TorusGeometry(R, TUBE * 1.12, 16, 4, 0.001), arcMat);
    arc.rotation.z = START;
    root.add(arc);

    // soft glow ring behind the arc
    const glowMat = new THREE.MeshBasicMaterial({
      color: COLORS.low.glow, transparent: true, opacity: 0.16,
      blending: THREE.AdditiveBlending, depthWrite: false,
    });
    let glow = new THREE.Mesh(new THREE.TorusGeometry(R, TUBE * 3.1, 12, 4, 0.001), glowMat);
    glow.rotation.z = START;
    root.add(glow);

    // tick marks
    const ticks = new THREE.Group();
    for (let i = 0; i <= 20; i++) {
      const major = i % 5 === 0;
      const a = START + (SPAN * i) / 20;
      const len = major ? 0.34 : 0.18;
      const r0 = R + TUBE + 0.16;
      const g = new THREE.BufferGeometry().setFromPoints([
        new THREE.Vector3(Math.cos(a) * r0, Math.sin(a) * r0, 0),
        new THREE.Vector3(Math.cos(a) * (r0 + len), Math.sin(a) * (r0 + len), 0),
      ]);
      ticks.add(new THREE.Line(g, new THREE.LineBasicMaterial({
        color: 0x31e6ff, transparent: true, opacity: major ? 0.42 : 0.17,
      })));
    }
    root.add(ticks);

    // marker riding the arc head
    const marker = new THREE.Mesh(
      new THREE.SphereGeometry(TUBE * 1.75, 20, 20),
      new THREE.MeshBasicMaterial({ color: COLORS.low.main })
    );
    root.add(marker);
    const halo = new THREE.Mesh(
      new THREE.SphereGeometry(TUBE * 3.4, 16, 16),
      new THREE.MeshBasicMaterial({
        color: COLORS.low.glow, transparent: true, opacity: 0.2,
        blending: THREE.AdditiveBlending, depthWrite: false,
      })
    );
    root.add(halo);

    // inner disc
    const disc = new THREE.Mesh(
      new THREE.CircleGeometry(R - 0.42, 64),
      new THREE.MeshBasicMaterial({ color: 0x0a1020, transparent: true, opacity: 0.42 })
    );
    disc.position.z = -0.08;
    root.add(disc);

    const resize = () => {
      const w = host.clientWidth || 1, h = host.clientHeight || 1;
      renderer.setSize(w, h, false);
      renderer.setPixelRatio(Math.min(devicePixelRatio, 2));
      camera.aspect = w / h;
      camera.updateProjectionMatrix();
    };
    resize();
    const ro = new ResizeObserver(resize);
    ro.observe(host);

    let target = 0, shown = 0, level = 'low', pulse = 0;

    function rebuild(frac) {
      const theta = Math.max(0.0015, SPAN * frac);
      arc.geometry.dispose();
      arc.geometry = new THREE.TorusGeometry(R, TUBE * 1.12, 16, Math.max(6, Math.ceil(theta * 60)), theta);
      glow.geometry.dispose();
      glow.geometry = new THREE.TorusGeometry(R, TUBE * 3.1, 10, Math.max(6, Math.ceil(theta * 40)), theta);
      const a = START + theta;
      marker.position.set(Math.cos(a) * R, Math.sin(a) * R, 0);
      halo.position.copy(marker.position);
    }

    const scene_ = {
      visible: true,
      tick(dt, t) {
        const d = target - shown;
        if (Math.abs(d) > 0.05) {
          shown += d * Math.min(1, dt * 3.4);
          rebuild(Math.max(0, Math.min(1, shown / 100)));
          valEl.textContent = Math.round(shown);
        }
        root.rotation.y = Math.sin(t * 0.5) * 0.11;
        root.rotation.z = Math.sin(t * 0.36) * 0.022;
        pulse = level === 'high' ? 0.5 + Math.sin(t * 4.2) * 0.5 : 0.35;
        halo.material.opacity = 0.14 + pulse * 0.24;
        marker.scale.setScalar(1 + pulse * 0.17);
        renderer.render(scene, camera);
      },
      dispose() { ro.disconnect(); renderer.dispose(); },
    };
    Scenes && Scenes.start && Scenes.start();
    // register with the shared animation loop
    (function register() {
      const arr = (Gauge._scenes = Gauge._scenes || []);
      arr.push(scene_);
      if (!Gauge._hooked) {
        Gauge._hooked = true;
        const step = (t) => {
          requestAnimationFrame(step);
          if (document.hidden) return;
          const now = t / 1000;
          const dt = Math.min(now - (Gauge._last || now), 0.1);
          Gauge._last = now;
          for (const s of arr) if (s.visible) { try { s.tick(dt, now); } catch (_) {} }
        };
        requestAnimationFrame(step);
      }
    })();

    return {
      set(value, label) {
        target = Math.max(0, Math.min(100, Number(value) || 0));
        level = levelOf(target);
        const c = COLORS[level];
        arcMat.color.setHex(c.main);
        glowMat.color.setHex(c.glow);
        marker.material.color.setHex(c.main);
        halo.material.color.setHex(c.glow);
        valEl.style.color = c.css;
        labEl.style.color = c.css;
        labEl.textContent = label || '';
      },
      dispose: scene_.dispose,
    };
  }

  return { create, levelOf };
})();
