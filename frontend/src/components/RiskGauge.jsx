import React from 'react';

function getScoreTheme(score) {
  if (score >= 75) {
    return {
      stroke: '#F43F5E',
      glow: 'rgba(244, 63, 94, 0.35)',
      text: 'text-rose-400',
      label: 'CRITICAL RISK',
    };
  }
  if (score >= 50) {
    return {
      stroke: '#FB923C',
      glow: 'rgba(251, 146, 60, 0.3)',
      text: 'text-orange-400',
      label: 'HIGH RISK',
    };
  }
  if (score >= 25) {
    return {
      stroke: '#FBBF24',
      glow: 'rgba(251, 191, 36, 0.28)',
      text: 'text-amber-400',
      label: 'MODERATE RISK',
    };
  }
  return {
    stroke: '#10B981',
    glow: 'rgba(16, 185, 129, 0.28)',
    text: 'text-emerald-400',
    label: 'LOW RISK',
  };
}

export function RiskGauge({ score = 0, size = 176 }) {
  const clamped = Math.max(0, Math.min(100, Number(score) || 0));
  const strokeWidth = 12;
  const radius = (size - strokeWidth) / 2;
  const circumference = 2 * Math.PI * radius;
  const progress = ((100 - clamped) / 100) * circumference;
  const theme = getScoreTheme(clamped);

  return (
    <div className="relative inline-flex flex-col items-center justify-center">
      <svg width={size} height={size} className="-rotate-90 transform">
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="transparent"
          stroke="#1E293B"
          strokeWidth={strokeWidth}
        />
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="transparent"
          stroke={theme.stroke}
          strokeWidth={strokeWidth}
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={progress}
          style={{
            transition: 'stroke-dashoffset 600ms cubic-bezier(0.22, 1, 0.36, 1)',
            filter: `drop-shadow(0 0 8px ${theme.glow})`,
          }}
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center text-center">
        <span className={`font-mono text-4xl font-extrabold tracking-tight ${theme.text}`}>
          {clamped}
        </span>
        <span className="mt-0.5 text-[11px] font-semibold uppercase tracking-widest text-slate-400">
          / 100 Risk
        </span>
        <span className={`mt-1 text-[10px] font-bold tracking-wider ${theme.text}`}>
          {theme.label}
        </span>
      </div>
    </div>
  );
}
