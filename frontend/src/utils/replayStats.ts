import type { BandwidthPoint } from '../hooks/useNetScope';
import type {
  AppPrivacySummary,
  CategoryType,
  ConnectionFlow,
  PrivacyReport,
  ReplayFrame,
  SitePrivacySummary,
} from '../types/network';

function scoreToGrade(score: number): string {
  if (score >= 93) return 'A+';
  if (score >= 86) return 'A';
  if (score >= 78) return 'B+';
  if (score >= 70) return 'B';
  if (score >= 58) return 'C';
  if (score >= 42) return 'D';
  return 'F';
}

function computeScore(total: number, trackers: number, unencrypted: number): number {
  if (total <= 0) return 100;
  const trackerRatio = trackers / total;
  const unencRatio = unencrypted / total;
  const penalty = trackers * 4 + trackerRatio * 38 + unencrypted * 3 + unencRatio * 18;
  return Math.max(0, Math.min(100, Math.round(100 - penalty)));
}

/**
 * Derive a faithful PrivacyReport purely from the active SQLite replay frame's flows
 * so Replay Mode never bleeds live host telemetry into the Privacy scorecard or HUD.
 */
export function computeReplayPrivacy(flows: ConnectionFlow[]): PrivacyReport {
  let normalFlows = 0;
  let cdnFlows = 0;
  let trackerFlows = 0;
  let unencryptedFlows = 0;

  const byApp = new Map<string, ConnectionFlow[]>();
  const bySite = new Map<string, ConnectionFlow[]>();

  for (const f of flows) {
    if (f.category === 'tracker') trackerFlows += 1;
    else if (f.category === 'cdn') cdnFlows += 1;
    else normalFlows += 1;
    if (!f.is_encrypted) unencryptedFlows += 1;

    const appList = byApp.get(f.app_name) || [];
    appList.push(f);
    byApp.set(f.app_name, appList);

    const siteKey = f.domain || f.org_name || f.remote_ip;
    const siteList = bySite.get(siteKey) || [];
    siteList.push(f);
    bySite.set(siteKey, siteList);
  }

  const totalFlows = flows.length;
  const overallScore = computeScore(totalFlows, trackerFlows, unencryptedFlows);

  const apps: AppPrivacySummary[] = Array.from(byApp.entries())
    .map(([appName, list]) => {
      const nCnt = list.filter((x) => x.category === 'normal').length;
      const cCnt = list.filter((x) => x.category === 'cdn').length;
      const tCnt = list.filter((x) => x.category === 'tracker').length;
      const uCnt = list.filter((x) => !x.is_encrypted).length;
      const trkCats: Record<string, number> = {};
      for (const x of list) {
        if (x.category === 'tracker') {
          const grp = x.tracker_group || 'Tracker';
          trkCats[grp] = (trkCats[grp] || 0) + 1;
        }
      }
      const sc = computeScore(list.length, tCnt, uCnt);
      return {
        app_name: appName,
        process_name: list[0]?.process_name || '',
        exe_path: list[0]?.exe_path || '',
        active_flows: list.filter((x) => x.is_active).length,
        total_flows: list.length,
        unique_domains: Array.from(new Set(list.map((x) => x.domain).filter(Boolean))).slice(0, 12),
        countries: Array.from(
          new Set(list.map((x) => x.country).filter((c) => c && c !== 'Unknown')),
        ),
        normal_count: nCnt,
        cdn_count: cCnt,
        tracker_count: tCnt,
        tracker_categories: trkCats,
        unencrypted_count: uCnt,
        bytes_sent: list.reduce((s, x) => s + (x.bytes_sent || 0), 0),
        bytes_recv: list.reduce((s, x) => s + (x.bytes_recv || 0), 0),
        privacy_score: sc,
        privacy_grade: scoreToGrade(sc),
      };
    })
    .sort((a, b) => a.privacy_score - b.privacy_score || b.tracker_count - a.tracker_count);

  const sites: SitePrivacySummary[] = Array.from(bySite.entries())
    .map(([site, list]) => {
      const tCnt = list.filter((x) => x.category === 'tracker').length;
      const uCnt = list.filter((x) => !x.is_encrypted).length;
      const sc = computeScore(list.length, tCnt, uCnt);
      const cat: CategoryType =
        tCnt > 0 ? 'tracker' : list.some((x) => x.category === 'cdn') ? 'cdn' : 'normal';
      return {
        site,
        category: cat,
        tracker_count: tCnt,
        tracker_domains: Array.from(
          new Set(list.filter((x) => x.category === 'tracker').map((x) => x.domain).filter(Boolean)),
        ),
        apps: Array.from(new Set(list.map((x) => x.app_name))),
        countries: Array.from(
          new Set(list.map((x) => x.country).filter((c) => c && c !== 'Unknown')),
        ),
        encrypted_ratio: list.length > 0 ? (list.length - uCnt) / list.length : 1,
        privacy_score: sc,
        privacy_grade: scoreToGrade(sc),
      };
    })
    .sort((a, b) => a.privacy_score - b.privacy_score)
    .slice(0, 30);

  return {
    overall_score: overallScore,
    overall_grade: scoreToGrade(overallScore),
    total_flows: totalFlows,
    normal_flows: normalFlows,
    cdn_flows: cdnFlows,
    tracker_flows: trackerFlows,
    unencrypted_flows: unencryptedFlows,
    apps,
    sites,
  };
}

/**
 * Derive replay bandwidth sparkline history up to `replayIndex` strictly from recorded frames.
 */
export function computeReplayBwHistory(
  frames: ReplayFrame[],
  replayIndex: number,
): { current: { bps_in: number; bps_out: number }; history: BandwidthPoint[] } {
  if (frames.length === 0) {
    return { current: { bps_in: 0, bps_out: 0 }, history: [] };
  }
  const end = Math.max(0, Math.min(frames.length - 1, replayIndex));
  const start = Math.max(0, end - 39);
  const history: BandwidthPoint[] = [];
  for (let i = start; i <= end; i += 1) {
    const fr = frames[i];
    let bpsIn = 0;
    let bpsOut = 0;
    for (const f of fr.flows || []) {
      bpsIn += f.bps_in || 0;
      bpsOut += f.bps_out || 0;
    }
    history.push({ ts: fr.timestamp, bpsIn, bpsOut });
  }
  const last = history[history.length - 1];
  return {
    current: {
      bps_in: last ? Math.round(last.bpsIn * 10) / 10 : 0,
      bps_out: last ? Math.round(last.bpsOut * 10) / 10 : 0,
    },
    history,
  };
}
