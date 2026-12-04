import React from 'react';
import { AlertOctagon, AlertTriangle, CheckCircle2, ShieldAlert } from 'lucide-react';

const LEVEL_STYLES = {
  Low: {
    bg: 'bg-emerald-500/15',
    text: 'text-emerald-300',
    border: 'border-emerald-500/30',
    dot: 'bg-emerald-400',
    Icon: CheckCircle2,
  },
  Moderate: {
    bg: 'bg-amber-500/15',
    text: 'text-amber-300',
    border: 'border-amber-500/30',
    dot: 'bg-amber-400',
    Icon: AlertTriangle,
  },
  High: {
    bg: 'bg-orange-500/15',
    text: 'text-orange-300',
    border: 'border-orange-500/30',
    dot: 'bg-orange-400',
    Icon: ShieldAlert,
  },
  Critical: {
    bg: 'bg-rose-500/15',
    text: 'text-rose-300',
    border: 'border-rose-500/35',
    dot: 'bg-rose-400',
    Icon: AlertOctagon,
  },
};

export function ThreatBadge({ level, size = 'md' }) {
  const cfg = LEVEL_STYLES[level] || LEVEL_STYLES.Low;
  const Icon = cfg.Icon;
  const pad = size === 'sm' ? 'px-2 py-0.5 text-xs' : 'px-3 py-1 text-xs font-semibold';

  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border ${cfg.bg} ${cfg.text} ${cfg.border} ${pad}`}
    >
      <Icon className="h-3.5 w-3.5" />
      <span>{level} Risk</span>
    </span>
  );
}

export function SeverityPill({ severity }) {
  const map = {
    critical: 'bg-rose-500/20 text-rose-300 border-rose-500/40',
    high: 'bg-orange-500/20 text-orange-300 border-orange-500/40',
    medium: 'bg-amber-500/20 text-amber-300 border-amber-500/40',
    low: 'bg-sky-500/20 text-sky-300 border-sky-500/40',
  };
  return (
    <span
      className={`inline-flex items-center rounded-md border px-2 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wider ${
        map[severity] || map.low
      }`}
    >
      {severity}
    </span>
  );
}
