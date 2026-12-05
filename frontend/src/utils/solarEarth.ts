/**
 * Real-Time Astronomical Live Day/Night Earth Compositor for MapLibre GL JS v6.
 *
 * Computes the exact live subsolar point (declination & Greenwich Hour Angle) and
 * registers a `live-earth://{z}/{x}/{y}` custom raster tile protocol that seamlessly
 * blends Esri World Satellite (daylight hemisphere) -> Golden Hour Twilight Terminator ->
 * NASA VIIRS Black Marble glowing city lights (nighttime hemisphere) right on the 3D globe!
 */

import type * as maplibregl from 'maplibre-gl';

const DEG2RAD = Math.PI / 180;
const RAD2DEG = 180 / Math.PI;

export interface SubsolarPoint {
  lat: number;
  lng: number;
  decRad: number;
  lngRad: number;
}

/**
 * Compute exact real-time subsolar latitude (declination) & longitude on Earth for UTC `date`.
 * Accurate to < 0.05 degrees across all seasons and times of day.
 */
export function getSubsolarPoint(date: Date = new Date()): SubsolarPoint {
  const jd = date.getTime() / 86400000 + 2440587.5;
  const d = jd - 2451545.0;

  // Mean solar longitude & mean anomaly (degrees)
  const L = (((280.460 + 0.9856474 * d) % 360) + 360) % 360;
  const g = ((((357.528 + 0.9856003 * d) % 360) + 360) % 360) * DEG2RAD;

  // Ecliptic longitude & axial obliquity
  const lambda = (L + 1.915 * Math.sin(g) + 0.020 * Math.sin(2 * g)) * DEG2RAD;
  const eps = (23.439 - 0.0000004 * d) * DEG2RAD;

  // Right ascension & declination
  const raDeg = Math.atan2(Math.cos(eps) * Math.sin(lambda), Math.cos(lambda)) * RAD2DEG;
  const decRad = Math.asin(Math.max(-1, Math.min(1, Math.sin(eps) * Math.sin(lambda))));

  // Greenwich Mean Sidereal Time (degrees)
  const gmstDeg = (((280.46061837 + 360.98564736629 * d) % 360) + 360) % 360;
  let lng = ((raDeg - gmstDeg) % 360 + 540) % 360 - 180;
  if (lng < -180) lng += 360;
  if (lng > 180) lng -= 360;

  return {
    lat: decRad * RAD2DEG,
    lng,
    decRad,
    lngRad: lng * DEG2RAD,
  };
}

/** Solar elevation angle in degrees at geographic coordinate (latDeg, lngDeg). */
export function solarElevationDeg(latDeg: number, lngDeg: number, sun: SubsolarPoint): number {
  const latRad = latDeg * DEG2RAD;
  const dLng = lngDeg * DEG2RAD - sun.lngRad;
  const sinEl =
    Math.sin(latRad) * Math.sin(sun.decRad) +
    Math.cos(latRad) * Math.cos(sun.decRad) * Math.cos(dLng);
  return Math.asin(Math.max(-1, Math.min(1, sinEl))) * RAD2DEG;
}

/** Build a crisp GeoJSON polyline along the exact solar sunset/sunrise terminator (elevation = 0 deg). */
export function buildSolarTerminatorGeoJSON(date: Date = new Date()): GeoJSON.FeatureCollection {
  const sun = getSubsolarPoint(date);
  // Avoid division by zero right on the exact equinox second
  const tanDec = Math.abs(sun.decRad) < 0.0015 ? (sun.decRad >= 0 ? 0.0015 : -0.0015) : Math.tan(sun.decRad);

  const coords: [number, number][] = [];
  for (let lng = -180; lng <= 180; lng += 2) {
    const ha = lng * DEG2RAD - sun.lngRad;
    const lat = Math.atan(-Math.cos(ha) / tanDec) * RAD2DEG;
    coords.push([lng, Math.max(-85, Math.min(85, lat))]);
  }

  return {
    type: 'FeatureCollection',
    features: [
      {
        type: 'Feature',
        properties: { kind: 'terminator' },
        geometry: {
          type: 'LineString',
          coordinates: coords,
        },
      },
    ],
  };
}

function tileXToLng(x: number, n: number): number {
  return (x / n) * 360 - 180;
}

function tileYToLat(y: number, n: number): number {
  const m = Math.PI * (1 - (2 * y) / n);
  return Math.atan(Math.sinh(m)) * RAD2DEG;
}

function smoothstep(edge0: number, edge1: number, x: number): number {
  const t = Math.max(0, Math.min(1, (x - edge0) / (edge1 - edge0)));
  return t * t * (3 - 2 * t);
}

async function fetchBlob(url: string, signal?: AbortSignal): Promise<Blob | null> {
  try {
    const resp = await fetch(url, { mode: 'cors', signal });
    if (!resp.ok) return null;
    return await resp.blob();
  } catch {
    return null;
  }
}

let protocolRegistered = false;

/**
 * Register the `live-earth://{z}/{x}/{y}` custom protocol once on MapLibre GL JS v6.
 * Blends live Esri Daylight Satellite + warm golden twilight + NASA VIIRS Black Marble city lights.
 */
export function registerLiveSolarProtocol(maplibre: typeof maplibregl): void {
  if (protocolRegistered) return;
  protocolRegistered = true;

  maplibre.addProtocol('live-earth', async (params, abortController) => {
    // URL format: live-earth://{z}/{x}/{y} or live-earth://{z}/{x}/{y}?t=bucket
    const clean = params.url.replace(/^live-earth:\/\//, '').split('?')[0];
    const parts = clean.split('/').map(Number);
    const z = parts[0] || 0;
    const x = parts[1] || 0;
    const y = parts[2] || 0;
    const signal = abortController?.signal;

    const esriDayUrl = `https://server.arcgisonline.com/ArcGIS/rest/services/World_Imagery/MapServer/tile/${z}/${y}/${x}`;
    const nasaNightUrl = `https://gibs.earthdata.nasa.gov/wmts/epsg3857/best/VIIRS_Black_Marble/default/2016-01-01/GoogleMapsCompatible_Level8/${z}/${y}/${x}.png`;
    const esriDarkUrl = `https://server.arcgisonline.com/ArcGIS/rest/services/Canvas/World_Dark_Gray_Base/MapServer/tile/${z}/${y}/${x}`;

    const sun = getSubsolarPoint(new Date());
    const n = Math.pow(2, z);

    // Sample 5 points across the tile (4 corners + center) for fast-path detection
    const lng0 = tileXToLng(x, n);
    const lng1 = tileXToLng(x + 1, n);
    const latTop = tileYToLat(y, n);
    const latBot = tileYToLat(y + 1, n);
    const latMid = tileYToLat(y + 0.5, n);
    const lngMid = (lng0 + lng1) * 0.5;

    const samples = [
      solarElevationDeg(latTop, lng0, sun),
      solarElevationDeg(latTop, lng1, sun),
      solarElevationDeg(latBot, lng0, sun),
      solarElevationDeg(latBot, lng1, sun),
      solarElevationDeg(latMid, lngMid, sun),
    ];
    const minEl = Math.min(...samples);
    const maxEl = Math.max(...samples);

    // Fast path 1: 100% sunlit daylight tile -> zero canvas blending needed!
    if (minEl > 11.5) {
      const dayBlob = await fetchBlob(esriDayUrl, signal);
      if (dayBlob) return { data: await dayBlob.arrayBuffer() };
    }

    // Fast path 2: 100% deep night tile at global/regional zoom (z <= 8) -> pure NASA Black Marble!
    if (maxEl < -12.5 && z <= 8) {
      const nightBlob = await fetchBlob(nasaNightUrl, signal);
      if (nightBlob) return { data: await nightBlob.arrayBuffer() };
    }

    // Blended Terminator tile (or high-zoom z > 8 nighttime tile): composite on offscreen 256x256 canvas
    const nightUrl = z <= 8 ? nasaNightUrl : esriDarkUrl;
    const [dayBlob, nightBlob] = await Promise.all([
      fetchBlob(esriDayUrl, signal),
      fetchBlob(nightUrl, signal),
    ]);

    if (!dayBlob && nightBlob) {
      return { data: await nightBlob.arrayBuffer() };
    }
    if (!dayBlob) {
      throw new Error('Tile fetch unavailable');
    }

    const size = 256;
    const dayCanvas = document.createElement('canvas');
    dayCanvas.width = size;
    dayCanvas.height = size;
    const dayCtx = dayCanvas.getContext('2d', { willReadFrequently: true });
    if (!dayCtx) return { data: await dayBlob.arrayBuffer() };

    const dayBitmap = await createImageBitmap(dayBlob);
    dayCtx.drawImage(dayBitmap, 0, 0, size, size);
    dayBitmap.close();
    const dayData = dayCtx.getImageData(0, 0, size, size);
    const dPx = dayData.data;

    let nPx: Uint8ClampedArray | null = null;
    if (nightBlob) {
      const nightCanvas = document.createElement('canvas');
      nightCanvas.width = size;
      nightCanvas.height = size;
      const nightCtx = nightCanvas.getContext('2d', { willReadFrequently: true });
      if (nightCtx) {
        const nightBitmap = await createImageBitmap(nightBlob);
        nightCtx.drawImage(nightBitmap, 0, 0, size, size);
        nightBitmap.close();
        nPx = nightCtx.getImageData(0, 0, size, size).data;
      }
    }

    // Precompute column cos(dLng) & row sin/cos(lat) for < 3ms per 256x256 tile
    const sinDec = Math.sin(sun.decRad);
    const cosDec = Math.cos(sun.decRad);
    const cosDLng = new Float32Array(size);
    for (let px = 0; px < size; px++) {
      const lngRad = tileXToLng(x + (px + 0.5) / size, n) * DEG2RAD;
      cosDLng[px] = Math.cos(lngRad - sun.lngRad);
    }

    const useBlackMarble = z <= 8 && nPx !== null;

    for (let py = 0; py < size; py++) {
      const latRad = tileYToLat(y + (py + 0.5) / size, n) * DEG2RAD;
      const sinLat = Math.sin(latRad);
      const cosLat = Math.cos(latRad);
      const sinLatSinDec = sinLat * sinDec;
      const cosLatCosDec = cosLat * cosDec;
      const rowOff = py * size * 4;

      for (let px = 0; px < size; px++) {
        const sinEl = sinLatSinDec + cosLatCosDec * cosDLng[px];
        const elev = Math.asin(Math.max(-1, Math.min(1, sinEl))) * RAD2DEG;

        // 0 = full daylight, 1 = full night across [-10 deg, +9 deg] twilight band
        const nightW = smoothstep(9.0, -10.0, elev);
        if (nightW <= 0.002) continue;

        const idx = rowOff + px * 4;
        const dr = dPx[idx];
        const dg = dPx[idx + 1];
        const db = dPx[idx + 2];

        let nr: number;
        let ng: number;
        let nb: number;
        if (useBlackMarble && nPx) {
          // Boost city-light warmth slightly so golden urban clusters pop crisply over dark oceans
          nr = Math.min(255, nPx[idx] * 1.12);
          ng = Math.min(255, nPx[idx + 1] * 1.06);
          nb = Math.min(255, nPx[idx + 2] * 1.04 + 6);
        } else if (nPx) {
          // High-zoom nocturnal streets: blend Esri dark canvas with darkened satellite terrain
          nr = nPx[idx] * 0.55 + dr * 0.14;
          ng = nPx[idx + 1] * 0.58 + dg * 0.16;
          nb = Math.min(255, nPx[idx + 2] * 0.68 + db * 0.24 + 8);
        } else {
          nr = dr * 0.12;
          ng = dg * 0.15;
          nb = Math.min(255, db * 0.28 + 10);
        }

        // Warm golden-amber atmospheric Rayleigh scatter right along the sunrise/sunset curve
        const tw = Math.exp(-Math.pow((elev + 0.5) / 4.2, 2));
        const dayW = 1 - nightW;
        dPx[idx] = Math.min(255, Math.max(0, dr * dayW + nr * nightW + tw * 28));
        dPx[idx + 1] = Math.min(255, Math.max(0, dg * dayW + ng * nightW + tw * 11));
        dPx[idx + 2] = Math.min(255, Math.max(0, db * dayW + nb * nightW - tw * 6));
      }
    }

    dayCtx.putImageData(dayData, 0, 0);
    const outBlob = await new Promise<Blob | null>((resolve) =>
      dayCanvas.toBlob(resolve, 'image/jpeg', 0.88),
    );
    if (!outBlob) return { data: await dayBlob.arrayBuffer() };
    return { data: await outBlob.arrayBuffer() };
  });
}
