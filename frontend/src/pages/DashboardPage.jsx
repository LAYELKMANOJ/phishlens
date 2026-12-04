import React from 'react';
import {
  Activity,
  AlertTriangle,
  ArrowUpRight,
  Cpu,
  Globe,
  Mail,
  RefreshCw,
  ShieldAlert,
  TrendingUp,
} from 'lucide-react';
import { ThreatBadge } from '../components/ThreatBadge';

const DIST_COLORS = {
  Low: 'bg-emerald-500',
  Moderate: 'bg-amber-500',
  High: 'bg-orange-500',
  Critical: 'bg-rose-500',
};

export function DashboardPage({ stats, loading, onRefresh, onSelectScan, onNavigate }) {
  if (loading && !stats) {
    return (
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        {[...Array(4)].map((_, i) => (
          <div
            key={i}
            className="h-32 animate-pulse rounded-2xl border border-slate-800 bg-[#0B1220]"
          />
        ))}
      </div>
    );
  }

  const data = stats || {
    total_scans: 0,
    url_scans: 0,
    email_scans: 0,
    high_risk_count: 0,
    average_risk_score: 0,
    threat_distribution: [],
    daily_trend: [],
    top_indicators: [],
    recent_scans: [],
    model_metrics: {},
  };

  const models = data.model_metrics?.models || [];
  const selectedModelName = data.model_metrics?.selected_model || 'Random Forest';
  const selectedModel = models.find((m) => m.name === selectedModelName) || models[0];
  const maxTrend = Math.max(1, ...data.daily_trend.map((d) => d.total));
  const totalDist = Math.max(
    1,
    data.threat_distribution.reduce((acc, item) => acc + item.count, 0)
  );

  return (
    <div className="space-y-6">
      {/* Header Banner */}
      <div className="flex flex-col justify-between gap-4 rounded-2xl border border-slate-800 bg-gradient-to-r from-[#0B1220] via-[#0E182B] to-[#0B1220] p-6 sm:flex-row sm:items-center">
        <div>
          <span className="inline-flex items-center gap-1.5 rounded-full border border-cyan-500/30 bg-cyan-500/10 px-2.5 py-0.5 text-[11px] font-semibold uppercase tracking-wider text-cyan-300">
            <Activity className="h-3 w-3" /> Security Telemetry Live
          </span>
          <h2 className="mt-2 text-2xl font-bold tracking-tight text-white">
            PhishLens Threat Operations Dashboard
          </h2>
          <p className="mt-1 text-sm text-slate-400">
            Real-time overview of URL & email phishing risk predictions, triggered heuristics, and ML model benchmarks.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2.5">
          <button
            onClick={onRefresh}
            className="inline-flex items-center gap-1.5 rounded-xl border border-slate-700 bg-slate-900 px-3.5 py-2 text-xs font-semibold text-slate-200 transition hover:border-slate-600 hover:bg-slate-800"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
            Refresh
          </button>
          <button
            onClick={() => onNavigate('url-scanner')}
            className="inline-flex items-center gap-1.5 rounded-xl bg-cyan-500 px-4 py-2 text-xs font-semibold text-slate-950 transition hover:bg-cyan-400"
          >
            <Globe className="h-3.5 w-3.5" />
            Scan URL
          </button>
          <button
            onClick={() => onNavigate('email-analyzer')}
            className="inline-flex items-center gap-1.5 rounded-xl border border-cyan-500/40 bg-cyan-500/10 px-4 py-2 text-xs font-semibold text-cyan-300 transition hover:bg-cyan-500/20"
          >
            <Mail className="h-3.5 w-3.5" />
            Analyze Email
          </button>
        </div>
      </div>

      {/* KPI Grid */}
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <div className="rounded-2xl border border-slate-800 bg-[#0B1220]/90 p-5">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium uppercase tracking-wider text-slate-400">
              Total Scans
            </span>
            <Activity className="h-4 w-4 text-cyan-400" />
          </div>
          <div className="mt-3 font-mono text-3xl font-bold text-white">{data.total_scans}</div>
          <div className="mt-2 flex items-center gap-3 text-xs text-slate-400">
            <span>{data.url_scans} URLs</span>
            <span>•</span>
            <span>{data.email_scans} Emails</span>
          </div>
        </div>

        <div className="rounded-2xl border border-slate-800 bg-[#0B1220]/90 p-5">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium uppercase tracking-wider text-slate-400">
              High / Critical Flags
            </span>
            <ShieldAlert className="h-4 w-4 text-rose-400" />
          </div>
          <div className="mt-3 font-mono text-3xl font-bold text-rose-400">
            {data.high_risk_count}
          </div>
          <div className="mt-2 text-xs text-slate-400">
            {data.total_scans
              ? `${Math.round((data.high_risk_count / data.total_scans) * 100)}% of all scanned items`
              : 'No scans yet'}
          </div>
        </div>

        <div className="rounded-2xl border border-slate-800 bg-[#0B1220]/90 p-5">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium uppercase tracking-wider text-slate-400">
              Mean Risk Score
            </span>
            <TrendingUp className="h-4 w-4 text-amber-400" />
          </div>
          <div className="mt-3 font-mono text-3xl font-bold text-amber-300">
            {data.average_risk_score}
            <span className="text-base font-normal text-slate-500"> /100</span>
          </div>
          <div className="mt-2 text-xs text-slate-400">Hybrid ML + Rule Engine</div>
        </div>

        <div className="rounded-2xl border border-slate-800 bg-[#0B1220]/90 p-5">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium uppercase tracking-wider text-slate-400">
              Active ML F1-Score
            </span>
            <Cpu className="h-4 w-4 text-emerald-400" />
          </div>
          <div className="mt-3 font-mono text-3xl font-bold text-emerald-400">
            {selectedModel ? `${(selectedModel.f1_score * 100).toFixed(1)}%` : '—'}
          </div>
          <div className="mt-2 text-xs text-slate-400">Model: {selectedModelName}</div>
        </div>
      </div>

      {/* Charts + ML Benchmark Row */}
      <div className="grid gap-6 lg:grid-cols-3">
        {/* 7-Day Activity Bar Chart */}
        <div className="rounded-2xl border border-slate-800 bg-[#0B1220]/90 p-5">
          <h3 className="text-sm font-bold text-white">7-Day Scan Activity</h3>
          <p className="mt-0.5 text-xs text-slate-400">Total scans vs high-risk detections</p>
          <div className="mt-6 flex h-44 items-end justify-between gap-2">
            {data.daily_trend.map((pt) => {
              const totalHeight = Math.max(8, Math.round((pt.total / maxTrend) * 100));
              const highHeight = pt.total ? Math.round((pt.high_risk / pt.total) * totalHeight) : 0;
              return (
                <div key={pt.date} className="flex flex-1 flex-col items-center gap-2">
                  <span className="font-mono text-[10px] text-slate-400">{pt.total}</span>
                  <div className="relative flex h-32 w-full max-w-[34px] items-end overflow-hidden rounded-t-lg bg-slate-900">
                    <div
                      className="w-full rounded-t-lg bg-cyan-500/45 transition-all duration-500"
                      style={{ height: `${pt.total ? totalHeight : 4}%` }}
                    />
                    {pt.high_risk > 0 && (
                      <div
                        className="absolute bottom-0 w-full rounded-t-md bg-rose-500/85"
                        style={{ height: `${highHeight}%` }}
                      />
                    )}
                  </div>
                  <span className="font-mono text-[10px] text-slate-500">{pt.date.slice(5)}</span>
                </div>
              );
            })}
          </div>
          <div className="mt-4 flex items-center justify-center gap-4 text-[11px] text-slate-400">
            <span className="flex items-center gap-1.5">
              <span className="h-2.5 w-2.5 rounded-sm bg-cyan-500/60" /> Total Scans
            </span>
            <span className="flex items-center gap-1.5">
              <span className="h-2.5 w-2.5 rounded-sm bg-rose-500" /> High / Critical
            </span>
          </div>
        </div>

        {/* Threat Level Breakdown & Top Indicators */}
        <div className="rounded-2xl border border-slate-800 bg-[#0B1220]/90 p-5">
          <h3 className="text-sm font-bold text-white">Threat Level Distribution</h3>
          <p className="mt-0.5 text-xs text-slate-400">Classification breakdown across scans</p>
          <div className="mt-4 space-y-3">
            {data.threat_distribution.map((item) => {
              const pct = Math.round((item.count / totalDist) * 100);
              return (
                <div key={item.level}>
                  <div className="flex justify-between text-xs">
                    <span className="font-medium text-slate-200">{item.level}</span>
                    <span className="font-mono text-slate-400">
                      {item.count} ({pct}%)
                    </span>
                  </div>
                  <div className="mt-1.5 h-2 overflow-hidden rounded-full bg-slate-800">
                    <div
                      className={`h-full rounded-full ${DIST_COLORS[item.level] || 'bg-cyan-500'}`}
                      style={{ width: `${pct}%` }}
                    />
                  </div>
                </div>
              );
            })}
          </div>

          <div className="mt-5 border-t border-slate-800 pt-4">
            <h4 className="flex items-center gap-1.5 text-xs font-bold uppercase tracking-wider text-slate-300">
              <AlertTriangle className="h-3.5 w-3.5 text-amber-400" /> Top Triggered Rules
            </h4>
            <div className="mt-2.5 space-y-1.5">
              {(data.top_indicators || []).slice(0, 3).map((ind) => (
                <div key={ind.title} className="flex items-center justify-between text-xs">
                  <span className="truncate pr-2 text-slate-300">{ind.title}</span>
                  <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[11px] text-cyan-300">
                    {ind.count}
                  </span>
                </div>
              ))}
              {(!data.top_indicators || data.top_indicators.length === 0) && (
                <p className="text-xs text-slate-500">No indicators triggered yet.</p>
              )}
            </div>
          </div>
        </div>

        {/* ML Model Comparison Card */}
        <div className="rounded-2xl border border-slate-800 bg-[#0B1220]/90 p-5">
          <div className="flex items-center justify-between">
            <div>
              <h3 className="text-sm font-bold text-white">Scikit-learn Model Benchmark</h3>
              <p className="mt-0.5 text-xs text-slate-400">
                Dataset: {data.model_metrics?.dataset_size || 0} URLs (80/20 split)
              </p>
            </div>
            <span className="rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-0.5 text-[11px] font-semibold text-emerald-300">
              Active: {selectedModelName}
            </span>
          </div>

          <div className="mt-4 space-y-3">
            {models.map((m) => (
              <div
                key={m.name}
                className={`rounded-xl border p-3 ${
                  m.name === selectedModelName
                    ? 'border-cyan-500/40 bg-cyan-950/20'
                    : 'border-slate-800 bg-slate-950/60'
                }`}
              >
                <div className="flex items-center justify-between">
                  <span className="text-xs font-bold text-white">{m.name}</span>
                  <span className="font-mono text-xs text-cyan-300">
                    ROC-AUC {(m.roc_auc * 100).toFixed(1)}%
                  </span>
                </div>
                <div className="mt-2 grid grid-cols-3 gap-2 text-center font-mono text-[11px]">
                  <div className="rounded bg-slate-900/90 py-1">
                    <div className="text-[10px] text-slate-400">Precision</div>
                    <div className="font-semibold text-slate-100">
                      {(m.precision * 100).toFixed(1)}%
                    </div>
                  </div>
                  <div className="rounded bg-slate-900/90 py-1">
                    <div className="text-[10px] text-slate-400">Recall</div>
                    <div className="font-semibold text-slate-100">
                      {(m.recall * 100).toFixed(1)}%
                    </div>
                  </div>
                  <div className="rounded bg-slate-900/90 py-1">
                    <div className="text-[10px] text-slate-400">F1-Score</div>
                    <div className="font-semibold text-emerald-300">
                      {(m.f1_score * 100).toFixed(1)}%
                    </div>
                  </div>
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Recent Scans Table */}
      <div className="rounded-2xl border border-slate-800 bg-[#0B1220]/90 p-5">
        <div className="mb-4 flex items-center justify-between">
          <div>
            <h3 className="text-base font-bold text-white">Recent Threat Scans</h3>
            <p className="text-xs text-slate-400">Click any scan to inspect full indicators & PDF report</p>
          </div>
          <button
            onClick={() => onNavigate('history')}
            className="inline-flex items-center gap-1 text-xs font-semibold text-cyan-400 hover:text-cyan-300"
          >
            View All History <ArrowUpRight className="h-3.5 w-3.5" />
          </button>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead>
              <tr className="border-b border-slate-800 text-xs uppercase tracking-wider text-slate-400">
                <th className="pb-3 pr-4">Type</th>
                <th className="pb-3 pr-4">Target</th>
                <th className="pb-3 pr-4">Risk Score</th>
                <th className="pb-3 pr-4">Threat Level</th>
                <th className="pb-3 text-right">Scanned</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {data.recent_scans.map((scan) => (
                <tr
                  key={scan.id}
                  onClick={() => onSelectScan(scan)}
                  className="cursor-pointer transition hover:bg-slate-800/40"
                >
                  <td className="py-3 pr-4">
                    <span className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-900 px-2 py-0.5 font-mono text-xs uppercase text-slate-200">
                      {scan.scan_type === 'url' ? (
                        <Globe className="h-3 w-3 text-cyan-400" />
                      ) : (
                        <Mail className="h-3 w-3 text-indigo-400" />
                      )}
                      {scan.scan_type}
                    </span>
                  </td>
                  <td className="max-w-md py-3 pr-4">
                    <div className="truncate font-mono text-xs text-slate-200">
                      {scan.target_input}
                    </div>
                  </td>
                  <td className="py-3 pr-4 font-mono text-xs font-bold text-white">
                    {scan.risk_score} / 100
                  </td>
                  <td className="py-3 pr-4">
                    <ThreatBadge level={scan.threat_level} size="sm" />
                  </td>
                  <td className="py-3 text-right font-mono text-xs text-slate-400">
                    {new Date(scan.created_at).toLocaleDateString()}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {data.recent_scans.length === 0 && (
            <p className="py-8 text-center text-sm text-slate-500">
              No scans recorded yet. Start by scanning a URL or analyzing an email!
            </p>
          )}
        </div>
      </div>
    </div>
  );
}
