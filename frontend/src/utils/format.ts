export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  const idx = Math.min(units.length - 1, Math.floor(Math.log(bytes) / Math.log(1024)));
  const val = bytes / Math.pow(1024, idx);
  return `${val >= 100 || idx === 0 ? val.toFixed(0) : val.toFixed(1)} ${units[idx]}`;
}

export function formatBps(bps: number): string {
  if (!Number.isFinite(bps) || bps < 1) return '0 B/s';
  return `${formatBytes(bps)}/s`;
}

export function formatDistance(km: number): string {
  if (!Number.isFinite(km) || km <= 0) return 'Local';
  if (km >= 1000) return `${(km / 1000).toFixed(1)}k km`;
  return `${Math.round(km)} km`;
}

export function formatTime(tsSec: number): string {
  if (!tsSec) return '--:--:--';
  const d = new Date(tsSec * 1000);
  return d.toLocaleTimeString([], { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

export function formatDuration(seconds: number): string {
  const s = Math.max(0, Math.floor(seconds));
  const mins = Math.floor(s / 60);
  const rem = s % 60;
  return `${String(mins).padStart(2, '0')}:${String(rem).padStart(2, '0')}`;
}

export function countryFlag(code: string): string {
  if (!code || code.length !== 2 || code === 'XX') return '🌐';
  const upper = code.toUpperCase();
  return String.fromCodePoint(...[...upper].map((c) => 0x1f1e6 + c.charCodeAt(0) - 65));
}

export function gradeColor(grade: string): string {
  if (grade.startsWith('A')) return 'text-emerald-400 border-emerald-500/40 bg-emerald-500/15';
  if (grade.startsWith('B')) return 'text-sky-400 border-sky-500/40 bg-sky-500/15';
  if (grade.startsWith('C')) return 'text-amber-400 border-amber-500/40 bg-amber-500/15';
  return 'text-rose-400 border-rose-500/40 bg-rose-500/15';
}

export function categoryBadgeStyle(category: 'normal' | 'cdn' | 'tracker'): {
  label: string;
  text: string;
  bg: string;
  dot: string;
  rgb: [number, number, number];
} {
  if (category === 'tracker') {
    return {
      label: 'Tracker / Ad',
      text: 'text-rose-300',
      bg: 'bg-rose-500/20 border-rose-500/40',
      dot: 'bg-rose-500',
      rgb: [244, 63, 94],
    };
  }
  if (category === 'cdn') {
    return {
      label: 'CDN / Edge',
      text: 'text-sky-300',
      bg: 'bg-sky-500/20 border-sky-500/40',
      dot: 'bg-sky-400',
      rgb: [56, 189, 248],
    };
  }
  return {
    label: 'Normal',
    text: 'text-emerald-300',
    bg: 'bg-emerald-500/20 border-emerald-500/40',
    dot: 'bg-emerald-400',
    rgb: [16, 185, 129],
  };
}
