import { useEffect, useState } from 'react';
import {
  Circle,
  History,
  Pause,
  Play,
  Radio,
  Square,
  Trash2,
  X,
} from 'lucide-react';
import type { ReplayFrame, SessionRecord } from '../types/network';
import { formatDuration, formatTime } from '../utils/format';

interface TimelineBarProps {
  isRecording: boolean;
  recordingStartedAt: number | null;
  isReplayMode: boolean;
  replaySession: SessionRecord | null;
  replayFrames: ReplayFrame[];
  replayIndex: number;
  replayPlaying: boolean;
  replaySpeed: number;
  sessions: SessionRecord[];
  onStartRecording: () => void;
  onStopRecording: () => void;
  onLoadSession: (id: string) => void;
  onDeleteSession: (id: string) => void;
  onExitReplay: () => void;
  onSetReplayIndex: (idx: number) => void;
  onSetReplayPlaying: (playing: boolean) => void;
  onSetReplaySpeed: (speed: number) => void;
}

const SPEEDS = [0.5, 1, 2, 5];

export function TimelineBar({
  isRecording,
  recordingStartedAt,
  isReplayMode,
  replaySession,
  replayFrames,
  replayIndex,
  replayPlaying,
  replaySpeed,
  sessions,
  onStartRecording,
  onStopRecording,
  onLoadSession,
  onDeleteSession,
  onExitReplay,
  onSetReplayIndex,
  onSetReplayPlaying,
  onSetReplaySpeed,
}: TimelineBarProps) {
  const [sessionsOpen, setSessionsOpen] = useState(false);
  const [recElapsed, setRecElapsed] = useState(0);

  useEffect(() => {
    if (!isRecording || !recordingStartedAt) {
      setRecElapsed(0);
      return;
    }
    const tick = () => setRecElapsed(Math.max(0, Date.now() / 1000 - recordingStartedAt));
    tick();
    const id = window.setInterval(tick, 500);
    return () => window.clearInterval(id);
  }, [isRecording, recordingStartedAt]);

  const currentFrame = replayFrames[replayIndex];
  const maxFlowsInReplay = Math.max(1, ...replayFrames.map((f) => f.flow_count));

  return (
    <div className="fixed bottom-4 left-1/2 -translate-x-1/2 z-30 flex flex-col items-center gap-2 max-w-[calc(100vw-220px)]">
      {/* Recorded SQLite Sessions Popover */}
      {sessionsOpen && (
        <div className="hud-glass rounded-2xl p-3 w-[380px] max-w-[92vw] space-y-2">
          <div className="flex items-center justify-between">
            <div className="text-xs font-semibold text-white flex items-center gap-1.5">
              <History className="w-3.5 h-3.5 text-sky-300" />
              SQLite Recorded Sessions ({sessions.length})
            </div>
            <button
              onClick={() => setSessionsOpen(false)}
              className="p-1 text-slate-400 hover:text-white cursor-pointer"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          </div>

          {sessions.length === 0 ? (
            <div className="py-6 text-center text-xs text-slate-400">
              No saved sessions yet. Click <strong>Record</strong> to save a live capture to SQLite.
            </div>
          ) : (
            <div className="max-h-56 overflow-y-auto space-y-1.5 pr-1">
              {sessions.map((s) => (
                <div
                  key={s.id}
                  className={`rounded-xl p-2.5 border flex items-center justify-between gap-2 ${
                    replaySession?.id === s.id
                      ? 'bg-amber-500/15 border-amber-400/45'
                      : 'bg-slate-900/70 border-slate-800 hover:border-slate-700'
                  }`}
                >
                  <button
                    onClick={() => {
                      onLoadSession(s.id);
                      setSessionsOpen(false);
                    }}
                    className="flex-1 text-left min-w-0 overflow-hidden cursor-pointer"
                  >
                    <div className="flex items-center gap-1.5 min-w-0">
                      <span className="text-xs font-semibold text-slate-100 truncate">
                        {s.name}
                      </span>
                      {s.is_demo && (
                        <span className="shrink-0 px-1.5 py-0.5 rounded bg-violet-500/20 text-violet-300 text-[9px] font-semibold border border-violet-500/35">
                          SAMPLE
                        </span>
                      )}
                    </div>
                    <div className="text-[10px] text-slate-400 font-mono-tech mt-0.5 truncate">
                      {s.event_count} frames · {formatDuration(s.duration_sec)} · max {s.total_flows}{' '}
                      arcs · {s.tracker_hits} trackers
                    </div>
                  </button>
                  <button
                    onClick={() => onDeleteSession(s.id)}
                    className="p-1.5 rounded-lg text-slate-500 hover:text-rose-400 hover:bg-rose-500/10 cursor-pointer"
                    title="Delete session"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* Main Zoom Earth Bottom Floating Bar */}
      <div className="hud-glass rounded-2xl px-3 py-2 flex items-center gap-3">
        {!isReplayMode ? (
          <>
            {/* Live Recording Control */}
            {!isRecording ? (
              <button
                onClick={onStartRecording}
                className="flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-rose-500/20 hover:bg-rose-500/30 border border-rose-500/40 text-rose-200 text-xs font-semibold transition-colors cursor-pointer"
                title="Record live connections to local SQLite database"
              >
                <Circle className="w-3 h-3 fill-rose-500 text-rose-500" />
                <span>Record</span>
              </button>
            ) : (
              <button
                onClick={onStopRecording}
                className="flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-rose-600/35 hover:bg-rose-600/45 border border-rose-400/60 text-rose-100 text-xs font-semibold transition-colors cursor-pointer"
              >
                <Square className="w-3 h-3 fill-rose-300 text-rose-300" />
                <span className="font-mono-tech">REC {formatDuration(recElapsed)}</span>
              </button>
            )}

            <button
              onClick={() => setSessionsOpen((v) => !v)}
              className={`flex items-center gap-1.5 px-3 py-1.5 rounded-xl border text-xs font-medium transition-colors cursor-pointer ${
                sessionsOpen
                  ? 'bg-sky-500/25 border-sky-400/45 text-sky-200'
                  : 'bg-slate-900/70 border-slate-700/70 text-slate-200 hover:text-white'
              }`}
              title="Open saved SQLite sessions to replay like a video"
            >
              <History className="w-3.5 h-3.5" />
              <span>Replay ({sessions.length})</span>
            </button>

            <div className="hidden md:flex items-center gap-2 pl-2 border-l border-slate-700/70 text-[11px] text-slate-300">
              <Radio className="w-3.5 h-3.5 text-emerald-400 animate-live-dot" />
              <span className="font-mono-tech text-slate-200">
                {formatTime(Date.now() / 1000)}
              </span>
            </div>
          </>
        ) : (
          /* Zoom Earth Replay Video Scrubber Mode */
          <div className="flex items-center gap-2.5 flex-wrap sm:flex-nowrap">
            <button
              onClick={() => {
                if (replayIndex >= replayFrames.length - 1) {
                  onSetReplayIndex(0);
                  onSetReplayPlaying(true);
                } else {
                  onSetReplayPlaying(!replayPlaying);
                }
              }}
              className="w-8 h-8 rounded-xl bg-amber-500/25 hover:bg-amber-500/35 border border-amber-400/50 text-amber-200 flex items-center justify-center cursor-pointer"
              title={replayPlaying ? 'Pause Replay' : 'Play Replay'}
            >
              {replayPlaying ? <Pause className="w-4 h-4" /> : <Play className="w-4 h-4 ml-0.5" />}
            </button>

            {/* Speed Selector */}
            <button
              onClick={() => {
                const idx = SPEEDS.indexOf(replaySpeed);
                onSetReplaySpeed(SPEEDS[(idx + 1) % SPEEDS.length]);
              }}
              className="px-2 py-1 rounded-lg bg-slate-900/80 border border-slate-700 text-[11px] font-mono-tech text-amber-300 hover:text-amber-200 cursor-pointer"
              title="Change playback speed"
            >
              {replaySpeed}x
            </button>

            {/* Visual Activity Scrubber */}
            <div className="flex flex-col gap-1 w-48 sm:w-64">
              <div className="flex items-end gap-[2px] h-4 px-0.5">
                {replayFrames.map((f, idx) => {
                  const pct = Math.max(18, Math.round((f.flow_count / maxFlowsInReplay) * 100));
                  const isCurrent = idx === replayIndex;
                  const barCol = isCurrent
                    ? 'bg-amber-300'
                    : f.tracker_count > 0
                      ? 'bg-rose-400/70'
                      : 'bg-sky-400/60';
                  return (
                    <button
                      key={f.id}
                      onClick={() => {
                        onSetReplayPlaying(false);
                        onSetReplayIndex(idx);
                      }}
                      className={`flex-1 rounded-t-sm transition-all cursor-pointer ${barCol}`}
                      style={{ height: `${pct}%` }}
                      title={`Frame ${idx + 1}: ${f.flow_count} arcs, ${f.tracker_count} trackers`}
                    />
                  );
                })}
              </div>
              <input
                type="range"
                min={0}
                max={Math.max(0, replayFrames.length - 1)}
                value={replayIndex}
                onChange={(e) => {
                  onSetReplayPlaying(false);
                  onSetReplayIndex(Number(e.target.value));
                }}
                className="w-full h-1 accent-amber-400 cursor-pointer"
              />
            </div>

            <div className="font-mono-tech text-[11px] text-amber-200 whitespace-nowrap">
              {currentFrame ? formatTime(currentFrame.timestamp) : '--:--:--'}
              <span className="text-slate-400 ml-1.5">
                ({replayIndex + 1}/{replayFrames.length})
              </span>
            </div>

            <button
              onClick={() => setSessionsOpen((v) => !v)}
              className="p-1.5 rounded-lg bg-slate-900/70 border border-slate-700 text-slate-300 hover:text-white cursor-pointer"
              title="Switch Replay Session"
            >
              <History className="w-3.5 h-3.5" />
            </button>

            <button
              onClick={onExitReplay}
              className="px-2.5 py-1.5 rounded-xl bg-emerald-500/20 hover:bg-emerald-500/30 border border-emerald-400/45 text-emerald-200 text-xs font-semibold cursor-pointer"
            >
              Live
            </button>
          </div>
        )}
      </div>
    </div>
  );
}
