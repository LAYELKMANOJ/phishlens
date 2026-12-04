import React, { useState } from 'react';
import {
  AlertCircle,
  Brain,
  CheckCircle,
  Download,
  ExternalLink,
  Info,
  Link2,
  ShieldCheck,
  Sliders,
} from 'lucide-react';
import { api } from '../api/client';
import { RiskGauge } from './RiskGauge';
import { SeverityPill, ThreatBadge } from './ThreatBadge';

export function ScanResultPanel({ result }) {
  const [downloading, setDownloading] = useState(false);

  if (!result) return null;

  const handleDownloadPdf = async () => {
    try {
      setDownloading(true);
      await api.downloadPdfReport(result.id);
    } catch (err) {
      alert(err.message || 'Unable to download PDF report');
    } finally {
      setDownloading(false);
    }
  };

  const mlPct = Math.round((result.ml_probability || 0) * 100);
  const featureEntries = Object.entries(result.features || {}).filter(
    ([, val]) => val !== null && val !== undefined && (!Array.isArray(val) || val.length > 0)
  );

  return (
    <div className="space-y-6">
      {/* Top Executive Verdict Card */}
      <div className="rounded-2xl border border-slate-800 bg-[#0B1220]/90 p-6 shadow-xl shadow-black/30">
        <div className="flex flex-col gap-6 lg:flex-row lg:items-center lg:justify-between">
          <div className="flex flex-col items-center gap-6 sm:flex-row">
            <RiskGauge score={result.risk_score} />
            <div className="space-y-3 text-center sm:text-left">
              <div className="flex flex-wrap items-center justify-center gap-2.5 sm:justify-start">
                <ThreatBadge level={result.threat_level} />
                <span className="rounded-full border border-slate-700 bg-slate-800/80 px-2.5 py-0.5 font-mono text-xs text-slate-300">
                  ID #PL-{result.id}
                </span>
                <span className="rounded-full border border-cyan-500/30 bg-cyan-500/10 px-2.5 py-0.5 font-mono text-xs uppercase text-cyan-300">
                  {result.scan_type} Scan
                </span>
              </div>

              <h3 className="text-xl font-bold text-white">{result.verdict}</h3>

              <div className="max-w-2xl rounded-lg border border-slate-800 bg-slate-950/70 px-3 py-2 font-mono text-xs text-cyan-200 break-all">
                {result.target_input}
              </div>

              <p className="max-w-2xl text-sm leading-relaxed text-slate-300">{result.summary}</p>
            </div>
          </div>

          <div className="flex flex-col gap-3 sm:flex-row lg:flex-col">
            <button
              onClick={handleDownloadPdf}
              disabled={downloading}
              className="inline-flex items-center justify-center gap-2 rounded-xl bg-cyan-500 px-4 py-2.5 text-sm font-semibold text-slate-950 transition hover:bg-cyan-400 disabled:opacity-60"
            >
              <Download className="h-4 w-4" />
              {downloading ? 'Generating PDF...' : 'Download PDF Report'}
            </button>
          </div>
        </div>

        {/* Score Breakdown Bars */}
        <div className="mt-6 grid gap-4 border-t border-slate-800/80 pt-5 md:grid-cols-2">
          <div className="rounded-xl border border-slate-800/80 bg-slate-900/50 p-4">
            <div className="flex items-center justify-between text-xs">
              <span className="flex items-center gap-1.5 font-semibold text-slate-200">
                <Brain className="h-4 w-4 text-cyan-400" />
                ML Phishing-Risk Predictor
              </span>
              <span className="font-mono font-bold text-cyan-300">{mlPct}% probability</span>
            </div>
            <div className="mt-2.5 h-2 overflow-hidden rounded-full bg-slate-800">
              <div
                className="h-full rounded-full bg-gradient-to-r from-cyan-500 to-blue-500 transition-all duration-500"
                style={{ width: `${mlPct}%` }}
              />
            </div>
          </div>

          <div className="rounded-xl border border-slate-800/80 bg-slate-900/50 p-4">
            <div className="flex items-center justify-between text-xs">
              <span className="flex items-center gap-1.5 font-semibold text-slate-200">
                <Sliders className="h-4 w-4 text-amber-400" />
                Rule-Based Security Score
              </span>
              <span className="font-mono font-bold text-amber-300">{result.rule_score} / 100</span>
            </div>
            <div className="mt-2.5 h-2 overflow-hidden rounded-full bg-slate-800">
              <div
                className="h-full rounded-full bg-gradient-to-r from-amber-500 to-rose-500 transition-all duration-500"
                style={{ width: `${result.rule_score}%` }}
              />
            </div>
          </div>
        </div>
      </div>

      {/* Threat Explanations + Recommendations */}
      <div className="grid gap-6 lg:grid-cols-3">
        <div className="rounded-2xl border border-slate-800 bg-[#0B1220]/90 p-5 lg:col-span-2">
          <div className="mb-4 flex items-center justify-between">
            <h4 className="flex items-center gap-2 text-base font-bold text-white">
              <AlertCircle className="h-4 w-4 text-cyan-400" />
              Threat Explanation & Triggered Indicators ({result.indicators?.length || 0})
            </h4>
          </div>

          {result.indicators && result.indicators.length > 0 ? (
            <div className="space-y-3">
              {result.indicators.map((ind, idx) => (
                <div
                  key={`${ind.code}-${idx}`}
                  className="rounded-xl border border-slate-800 bg-slate-950/60 p-4 transition hover:border-slate-700"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <SeverityPill severity={ind.severity} />
                      <span className="font-semibold text-slate-100">{ind.title}</span>
                    </div>
                    <span className="rounded bg-slate-800 px-2 py-0.5 text-[11px] text-slate-400">
                      {ind.category}
                    </span>
                  </div>
                  <p className="mt-2 text-sm text-slate-300">{ind.description}</p>
                  {ind.evidence && (
                    <div className="mt-2 rounded-md border border-slate-800/90 bg-slate-900/90 px-2.5 py-1.5 font-mono text-xs text-amber-300/90 break-all">
                      Evidence: {ind.evidence}
                    </div>
                  )}
                </div>
              ))}
            </div>
          ) : (
            <div className="flex items-center gap-3 rounded-xl border border-emerald-500/25 bg-emerald-500/10 p-4 text-sm text-emerald-200">
              <CheckCircle className="h-5 w-5 shrink-0 text-emerald-400" />
              <span>
                No structural, lexical, or social-engineering threat indicators were triggered during this scan.
              </span>
            </div>
          )}

          {/* Embedded URLs for Email Scans */}
          {result.embedded_urls && result.embedded_urls.length > 0 && (
            <div className="mt-6 border-t border-slate-800 pt-5">
              <h5 className="mb-3 flex items-center gap-2 text-sm font-bold text-white">
                <Link2 className="h-4 w-4 text-cyan-400" />
                Extracted Embedded URLs ({result.embedded_urls.length})
              </h5>
              <div className="space-y-2.5">
                {result.embedded_urls.map((item, idx) => (
                  <div
                    key={idx}
                    className="flex flex-col justify-between gap-2 rounded-xl border border-slate-800 bg-slate-950/70 p-3 sm:flex-row sm:items-center"
                  >
                    <div className="min-w-0 flex-1">
                      <p className="truncate font-mono text-xs text-cyan-300">{item.url}</p>
                      <p className="mt-0.5 text-xs text-slate-400">{item.top_reason}</p>
                    </div>
                    <div className="flex items-center gap-2 shrink-0">
                      <span className="font-mono text-xs font-bold text-slate-200">
                        {item.risk_score}/100
                      </span>
                      <ThreatBadge level={item.threat_level} size="sm" />
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>

        {/* Right Column: Recommendations + Extracted Features */}
        <div className="space-y-6">
          <div className="rounded-2xl border border-slate-800 bg-[#0B1220]/90 p-5">
            <h4 className="mb-3 flex items-center gap-2 text-base font-bold text-white">
              <ShieldCheck className="h-4 w-4 text-emerald-400" />
              Safety Recommendations
            </h4>
            <ul className="space-y-2.5">
              {(result.recommendations || []).map((rec, i) => (
                <li key={i} className="flex items-start gap-2.5 text-sm text-slate-300">
                  <ExternalLink className="mt-1 h-3.5 w-3.5 shrink-0 text-cyan-400" />
                  <span>{rec}</span>
                </li>
              ))}
            </ul>
          </div>

          <div className="rounded-2xl border border-slate-800 bg-[#0B1220]/90 p-5">
            <h4 className="mb-3 text-base font-bold text-white">Extracted Feature Vector</h4>
            <div className="grid grid-cols-2 gap-2">
              {featureEntries.slice(0, 14).map(([key, val]) => (
                <div
                  key={key}
                  className="rounded-lg border border-slate-800/80 bg-slate-950/70 px-2.5 py-2"
                >
                  <div className="truncate text-[11px] text-slate-400">
                    {key.replace(/_/g, ' ')}
                  </div>
                  <div className="mt-0.5 truncate font-mono text-xs font-semibold text-slate-100">
                    {Array.isArray(val) ? val.join(', ') : String(val)}
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>

      {/* Predictor Disclaimer */}
      <div className="flex items-start gap-3 rounded-xl border border-cyan-500/20 bg-cyan-950/20 px-4 py-3 text-xs text-slate-300">
        <Info className="mt-0.5 h-4 w-4 shrink-0 text-cyan-400" />
        <p>{result.disclaimer}</p>
      </div>
    </div>
  );
}
