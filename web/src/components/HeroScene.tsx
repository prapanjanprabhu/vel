import { useEffect, useRef } from "react";
import {
  AdditiveBlending,
  BufferGeometry,
  Color,
  DoubleSide,
  Float32BufferAttribute,
  Group,
  Line,
  LineBasicMaterial,
  Mesh,
  MeshBasicMaterial,
  PerspectiveCamera,
  Points,
  PointsMaterial,
  QuadraticBezierCurve3,
  RingGeometry,
  Scene,
  SphereGeometry,
  Vector3,
  WebGLRenderer,
} from "three";

/** Vector for a latitude/longitude on a sphere of the given radius. */
export function latLon(lat: number, lon: number, r: number): Vector3 {
  const phi = ((90 - lat) * Math.PI) / 180;
  const theta = ((lon + 180) * Math.PI) / 180;
  return new Vector3(-r * Math.sin(phi) * Math.cos(theta), r * Math.cos(phi), r * Math.sin(phi) * Math.sin(theta));
}

/** Evenly spread points on a sphere (Fibonacci lattice). */
export function spherePoints(n: number, r: number): number[] {
  const out: number[] = [];
  const golden = Math.PI * (3 - Math.sqrt(5));
  for (let i = 0; i < n; i++) {
    const y = 1 - (i / (n - 1)) * 2;
    const rad = Math.sqrt(1 - y * y);
    const t = golden * i;
    out.push(Math.cos(t) * rad * r, y * r, Math.sin(t) * rad * r);
  }
  return out;
}

// The three real monitoring regions.
const REGIONS = [
  { name: "India", lat: 19.1, lon: 72.9, color: "#22d3ee" },
  { name: "Europe", lat: 50.1, lon: 8.7, color: "#a78bfa" },
  { name: "US", lat: 38.9, lon: -77.4, color: "#818cf8" },
];

/** True when this browser can create a WebGL context. */
export function webglAvailable(): boolean {
  try {
    const c = document.createElement("canvas");
    return !!(c.getContext("webgl2") ?? c.getContext("webgl"));
  } catch {
    return false;
  }
}

/**
 * A slowly turning globe of dots with the three monitoring regions linked by arcs that carry travelling pulses.
 * It is decoration: aria-hidden, paused when the tab is hidden, a single still frame under prefers-reduced-motion,
 * and absent (the CSS gradient behind it remains) when WebGL is unavailable.
 */
export default function HeroScene({ className }: { className?: string }) {
  const host = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const el = host.current;
    if (!el || !webglAvailable()) return;
    const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

    let renderer: WebGLRenderer;
    try {
      renderer = new WebGLRenderer({ antialias: true, alpha: true, powerPreference: "low-power" });
    } catch {
      return;
    }
    let pixelRatio = Math.min(window.devicePixelRatio || 1, 1.75);
    renderer.setPixelRatio(pixelRatio);
    renderer.setClearColor(0x000000, 0);
    el.appendChild(renderer.domElement);
    renderer.domElement.setAttribute("aria-hidden", "true");
    renderer.domElement.className = "block size-full";

    const scene = new Scene();
    const camera = new PerspectiveCamera(42, 1, 0.1, 100);
    camera.position.set(0, 0.35, 5.2);

    const globe = new Group();
    scene.add(globe);

    const R = 1.6;
    const dotGeo = new BufferGeometry();
    dotGeo.setAttribute("position", new Float32BufferAttribute(spherePoints(1800, R), 3));
    const dotMat = new PointsMaterial({ color: new Color("#a5b4fc"), size: 0.018, transparent: true, opacity: 0.75, blending: AdditiveBlending, depthWrite: false });
    globe.add(new Points(dotGeo, dotMat));

    // Faint inner shell so the back of the globe is dimmer than the front.
    const shellGeo = new SphereGeometry(R * 0.985, 48, 32);
    const shellMat = new MeshBasicMaterial({ color: 0x0b1020, transparent: true, opacity: 0.55 });
    globe.add(new Mesh(shellGeo, shellMat));

    const disposables: { dispose(): void }[] = [dotGeo, dotMat, shellGeo, shellMat];
    const nodes: Vector3[] = [];
    const rings: { mesh: Mesh; phase: number }[] = [];

    for (const [i, r] of REGIONS.entries()) {
      const p = latLon(r.lat, r.lon, R);
      nodes.push(p);
      const g = new SphereGeometry(0.045, 16, 16);
      const m = new MeshBasicMaterial({ color: new Color(r.color) });
      const node = new Mesh(g, m);
      node.position.copy(p);
      globe.add(node);
      const rg = new RingGeometry(0.06, 0.075, 32);
      const rm = new MeshBasicMaterial({ color: new Color(r.color), transparent: true, opacity: 0.8, depthWrite: false, side: DoubleSide });
      const ring = new Mesh(rg, rm);
      ring.position.copy(p);
      ring.lookAt(p.clone().multiplyScalar(2));
      globe.add(ring);
      rings.push({ mesh: ring, phase: i * 0.9 });
      disposables.push(g, m, rg, rm);
    }

    // Arcs between every pair of regions, each with a travelling pulse.
    const arcs: { curve: QuadraticBezierCurve3; pulse: Mesh; speed: number; offset: number }[] = [];
    const pulseGeo = new SphereGeometry(0.03, 12, 12);
    const pulseMat = new MeshBasicMaterial({ color: new Color("#e0e7ff"), blending: AdditiveBlending, transparent: true, depthWrite: false });
    disposables.push(pulseGeo, pulseMat);
    const pairs: [number, number][] = [[0, 1], [1, 2], [2, 0]];
    for (const [k, [a, b]] of pairs.entries()) {
      const from = nodes[a];
      const to = nodes[b];
      if (!from || !to) continue;
      const mid = from.clone().add(to).multiplyScalar(0.5).normalize().multiplyScalar(R * 1.55);
      const curve = new QuadraticBezierCurve3(from, mid, to);
      const lg = new BufferGeometry().setFromPoints(curve.getPoints(64));
      const lm = new LineBasicMaterial({ color: new Color("#818cf8"), transparent: true, opacity: 0.55, blending: AdditiveBlending, depthWrite: false });
      globe.add(new Line(lg, lm));
      const pulse = new Mesh(pulseGeo, pulseMat);
      globe.add(pulse);
      arcs.push({ curve, pulse, speed: 0.18 + k * 0.04, offset: k / 3 });
      disposables.push(lg, lm);
    }

    globe.rotation.x = 0.28;
    globe.rotation.y = -1.9;

    let width = 1;
    let height = 1;
    const resize = () => {
      width = Math.max(el.clientWidth, 1);
      height = Math.max(el.clientHeight, 1);
      renderer.setSize(width, height, false);
      camera.aspect = width / height;
      camera.position.z = width / height < 0.9 ? 6.4 : 5.2;
      camera.updateProjectionMatrix();
    };
    resize();
    const ro = new ResizeObserver(resize);
    ro.observe(el);

    let mx = 0;
    let my = 0;
    const onMove = (e: PointerEvent) => {
      mx = (e.clientX / window.innerWidth - 0.5) * 2;
      my = (e.clientY / window.innerHeight - 0.5) * 2;
    };
    window.addEventListener("pointermove", onMove, { passive: true });

    const draw = (t: number) => {
      const s = t / 1000;
      if (!reduced) globe.rotation.y = -1.9 + s * 0.12;
      globe.rotation.x += (0.28 + my * 0.12 - globe.rotation.x) * 0.04;
      camera.position.x += (mx * 0.35 - camera.position.x) * 0.04;
      camera.lookAt(0, 0, 0);
      for (const r of rings) {
        const k = reduced ? 0.5 : (s * 0.6 + r.phase) % 1;
        r.mesh.scale.setScalar(1 + k * 2.4);
        (r.mesh.material as MeshBasicMaterial).opacity = 0.8 * (1 - k);
      }
      for (const a of arcs) {
        const k = reduced ? 0.5 : (s * a.speed + a.offset) % 1;
        a.pulse.position.copy(a.curve.getPoint(k));
      }
      renderer.render(scene, camera);
    };

    // Frame pacing: about 30 fps, and if drawing is slow (software rendering, weak GPU) first lower the
    // resolution, then fall back to a slow refresh, so the decoration can never make the page sluggish.
    let raf = 0;
    let last = 0;
    let slow = 0;
    let minGap = 33;
    const loop = (t: number) => {
      raf = requestAnimationFrame(loop);
      if (t - last < minGap) return;
      last = t;
      const began = performance.now();
      draw(t);
      slow = performance.now() - began > 22 ? slow + 1 : 0;
      if (slow >= 12) {
        slow = 0;
        if (pixelRatio > 1) {
          pixelRatio = 1;
          renderer.setPixelRatio(1);
          resize();
        } else {
          minGap = 500;
        }
      }
    };
    if (reduced) draw(0);
    else raf = requestAnimationFrame(loop);

    const onVisibility = () => {
      cancelAnimationFrame(raf);
      if (!document.hidden && !reduced) raf = requestAnimationFrame(loop);
    };
    document.addEventListener("visibilitychange", onVisibility);

    return () => {
      cancelAnimationFrame(raf);
      document.removeEventListener("visibilitychange", onVisibility);
      window.removeEventListener("pointermove", onMove);
      ro.disconnect();
      for (const d of disposables) d.dispose();
      renderer.dispose();
      renderer.domElement.remove();
    };
  }, []);

  return <div ref={host} className={className} aria-hidden="true" />;
}
