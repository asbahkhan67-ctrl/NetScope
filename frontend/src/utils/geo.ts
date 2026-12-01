/**
 * Spherical Great-Circle Geodesic Math for Native MapLibre GL JS 3D Globe Arcs
 * and Animated Bidirectional Packet Comets.
 * Splits paths cleanly across the antimeridian (±180°) so trans-Pacific routes
 * wrap smoothly around the curved 3D globe with zero horizontal tear artifacts.
 */

const DEG2RAD = Math.PI / 180;
const RAD2DEG = 180 / Math.PI;

export type Coord2D = [number, number];

function toCartesian(lng: number, lat: number): [number, number, number] {
  const phi = lat * DEG2RAD;
  const lam = lng * DEG2RAD;
  const cosPhi = Math.cos(phi);
  return [cosPhi * Math.cos(lam), cosPhi * Math.sin(lam), Math.sin(phi)];
}

function toLngLat(x: number, y: number, z: number): Coord2D {
  const hyp = Math.sqrt(x * x + y * y);
  const lat = Math.atan2(z, hyp) * RAD2DEG;
  const lng = Math.atan2(y, x) * RAD2DEG;
  return [lng, lat];
}

/**
 * Sample a smooth spherical great-circle curve from [srcLng, srcLat] to [dstLng, dstLat].
 * Includes a subtle lateral geodesic arch offset for near-same-city pairs so every arc is legible.
 */
export function buildGeodesicPoints(
  srcLng: number,
  srcLat: number,
  dstLng: number,
  dstLat: number,
  segments = 52,
): Coord2D[] {
  const a = toCartesian(srcLng, srcLat);
  const b = toCartesian(dstLng, dstLat);

  const dot = Math.max(-1, Math.min(1, a[0] * b[0] + a[1] * b[1] + a[2] * b[2]));
  const omega = Math.acos(dot);

  if (omega < 0.0008) {
    return [
      [srcLng, srcLat],
      [(srcLng + dstLng) / 2 + 0.12, (srcLat + dstLat) / 2 + 0.12],
      [dstLng, dstLat],
    ];
  }

  const sinOmega = Math.sin(omega);
  const pts: Coord2D[] = [];
  for (let i = 0; i <= segments; i++) {
    const t = i / segments;
    const w0 = Math.sin((1 - t) * omega) / sinOmega;
    const w1 = Math.sin(t * omega) / sinOmega;
    const x = w0 * a[0] + w1 * b[0];
    const y = w0 * a[1] + w1 * b[1];
    const z = w0 * a[2] + w1 * b[2];
    pts.push(toLngLat(x, y, z));
  }
  return pts;
}

/**
 * Split a sequence of [lng, lat] points whenever consecutive longitudes jump across ±180°,
 * producing valid MultiLineString coordinates for MapLibre Globe & Mercator.
 */
export function splitAntimeridian(points: Coord2D[]): Coord2D[][] {
  if (points.length === 0) return [];
  const chunks: Coord2D[][] = [[points[0]]];
  for (let i = 1; i < points.length; i++) {
    const prev = points[i - 1];
    const curr = points[i];
    if (Math.abs(curr[0] - prev[0]) > 180) {
      chunks.push([curr]);
    } else {
      chunks[chunks.length - 1].push(curr);
    }
  }
  return chunks.filter((c) => c.length >= 2);
}

/**
 * Densify sparse polyline legs (> 2.5 deg) along smooth spherical great-circle curves
 * and optionally snap the final vertex to a jittered target coordinate.
 */
export function densifyPolyline(points: Coord2D[], snapEnd?: Coord2D): Coord2D[] {
  if (points.length < 2) return points;
  const out: Coord2D[] = [];
  for (let i = 0; i < points.length - 1; i++) {
    const p0 = points[i];
    const p1 = i === points.length - 2 && snapEnd ? snapEnd : points[i + 1];
    let dlng = Math.abs(p1[0] - p0[0]);
    if (dlng > 180) dlng = 360 - dlng;
    const dlat = Math.abs(p1[1] - p0[1]);
    const span = Math.hypot(dlng, dlat);
    if (span > 2.5) {
      const segs = Math.min(24, Math.max(4, Math.ceil(span / 2.2)));
      const sub = buildGeodesicPoints(p0[0], p0[1], p1[0], p1[1], segs);
      for (let j = 0; j < sub.length; j++) {
        if (out.length === 0 || j > 0) out.push(sub[j]);
      }
    } else {
      if (out.length === 0) out.push(p0);
      out.push(p1);
    }
  }
  return out;
}

/**
 * Sample a smooth moving packet head + trailing comet tail along a geodesic or subsea path,
 * parameterized by cumulative geographic distance so packets move at constant visual speed!
 */
export function sampleArcComet2D(
  points: Coord2D[],
  t: number,
  tailFraction = 0.09,
  reverse = false,
): { head: Coord2D; tailSegments: Coord2D[][] } {
  const n = points.length - 1;
  if (n <= 0) {
    return { head: points[0] ?? [0, 0], tailSegments: [] };
  }

  // Build cumulative spherical-approx distance array
  const cum: number[] = new Array(points.length);
  cum[0] = 0;
  for (let i = 0; i < n; i++) {
    const p0 = points[i];
    const p1 = points[i + 1];
    let dlng = Math.abs(p1[0] - p0[0]);
    if (dlng > 180) dlng = 360 - dlng;
    const midLat = ((p0[1] + p1[1]) * 0.5) * DEG2RAD;
    const dx = dlng * Math.max(0.15, Math.cos(midLat));
    const dy = p1[1] - p0[1];
    cum[i + 1] = cum[i] + Math.hypot(dx, dy);
  }
  const totalLen = cum[n];

  const headT = reverse ? 1 - t : t;
  const tailStartT = reverse
    ? Math.min(1, headT + tailFraction)
    : Math.max(0, headT - tailFraction);

  const interp = (u: number): Coord2D => {
    const clamped = Math.max(0, Math.min(1, u));
    if (totalLen <= 1e-6) return points[0];
    const targetDist = clamped * totalLen;
    // Binary search for segment containing targetDist
    let lo = 0;
    let hi = n - 1;
    while (lo < hi) {
      const mid = (lo + hi) >> 1;
      if (cum[mid + 1] < targetDist) lo = mid + 1;
      else hi = mid;
    }
    const segLen = cum[lo + 1] - cum[lo];
    const frac = segLen > 1e-9 ? (targetDist - cum[lo]) / segLen : 0;
    const p0 = points[lo];
    const p1 = points[lo + 1];
    // Handle antimeridian segment cleanly
    if (Math.abs(p1[0] - p0[0]) > 180) {
      return frac < 0.5 ? p0 : p1;
    }
    return [p0[0] + (p1[0] - p0[0]) * frac, p0[1] + (p1[1] - p0[1]) * frac];
  };

  const steps = 8;
  const rawTail: Coord2D[] = [];
  for (let i = 0; i <= steps; i++) {
    const u = tailStartT + ((headT - tailStartT) * i) / steps;
    rawTail.push(interp(u));
  }
  return {
    head: rawTail[rawTail.length - 1],
    tailSegments: splitAntimeridian(rawTail),
  };
}

/**
 * Deterministic tiny radial spread when multiple flows share the exact same city center
 * so arcs fan out like fiber strands instead of overlapping on a single pixel.
 */
export function spreadDuplicateCoord(
  lat: number,
  lng: number,
  flowKey: string,
  indexInCity: number,
  totalInCity: number,
): [number, number] {
  if (totalInCity <= 1) return [lat, lng];
  let hash = 0;
  for (let i = 0; i < flowKey.length; i++) {
    hash = (hash * 31 + flowKey.charCodeAt(i)) | 0;
  }
  const angle = (indexInCity / totalInCity) * Math.PI * 2 + (hash % 17) * 0.05;
  const radius = Math.min(0.55, 0.1 + Math.sqrt(indexInCity) * 0.075);
  return [lat + Math.sin(angle) * radius, lng + Math.cos(angle) * radius];
}
