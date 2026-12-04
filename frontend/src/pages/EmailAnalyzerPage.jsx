import React, { useState } from 'react';
import { Loader2, Mail, ShieldAlert, Sparkles } from 'lucide-react';
import { api } from '../api/client';
import { ScanResultPanel } from '../components/ScanResultPanel';

const EMAIL_PRESETS = [
  {
    label: 'Phishing: Urgent Account Suspension',
    kind: 'danger',
    sender: 'security-team@paypa1-support.xyz',
    subject: 'URGENT: Your Account Has Been Suspended - Verify Within 24 Hours!',
    body: `Dear Customer,

We detected unauthorized login activity on your account from an unrecognized device.
To avoid permanent account termination, you must verify your password and confirm your billing details within 24 hours:

http://paypal.verify-security-portal.xyz/login/auth?token=99a8f12c

Thank you,
Account Security Desk`,
  },
  {
    label: 'Phishing: Corporate Wire / Macro Lure',
    kind: 'danger',
    sender: 'finance-billing@gmail.com',
    subject: 'FINAL NOTICE: Pending Invoice & Wire Transfer Approval',
    body: `Dear User,

Please review the attached invoice_2026.zip and enable macros to confirm the pending bank wire transfer immediately.
If you do not update payment details via http://192.168.10.55/microsoft/login.php today, your vendor access will be locked.`,
  },
  {
    label: 'Legitimate: Engineering Digest',
    kind: 'safe',
    sender: 'digest@github.com',
    subject: 'Weekly security & dependency summary for PhishLens',
    body: `Hi team,

Here is your weekly repository summary. All automated Dependabot checks passed cleanly.
You can view the release notes at https://github.com/fastapi/fastapi/releases when convenient.

Best regards,
GitHub Security Notifications`,
  },
];

export function EmailAnalyzerPage({ onScanCompleted }) {
  const [sender, setSender] = useState('');
  const [subject, setSubject] = useState('');
  const [body, setBody] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState(null);

  const runEmailScan = async (payload) => {
    setError('');
    setLoading(true);
    try {
      const data = await api.scanEmail(payload);
      setResult(data);
      if (onScanCompleted) onScanCompleted();
    } catch (err) {
      setError(err.message || 'Email analysis failed.');
    } finally {
      setLoading(false);
    }
  };

  const handleSubmit = (e) => {
    e.preventDefault();
    if (!subject.trim() || !body.trim()) {
      setError('Please enter both an email subject and email body.');
      return;
    }
    runEmailScan({ sender: sender.trim() || null, subject, body });
  };

  const loadPreset = (preset) => {
    setSender(preset.sender);
    setSubject(preset.subject);
    setBody(preset.body);
    runEmailScan({ sender: preset.sender, subject: preset.subject, body: preset.body });
  };

  return (
    <div className="space-y-6">
      <div className="rounded-2xl border border-slate-800 bg-[#0B1220]/90 p-6 shadow-xl">
        <div className="flex items-start gap-3">
          <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl bg-indigo-500/15 text-indigo-400">
            <Mail className="h-6 w-6" />
          </div>
          <div>
            <h2 className="text-xl font-bold text-white">Suspicious Email Analyzer</h2>
            <p className="mt-1 text-sm text-slate-400">
              Inspects social engineering lures, urgency cues, sender mismatches, and automatically extracts & scans all embedded links using our ML model.
            </p>
          </div>
        </div>

        <div className="mt-4 flex flex-wrap items-center gap-2">
          <span className="flex items-center gap-1 text-xs font-medium text-slate-400">
            <Sparkles className="h-3.5 w-3.5 text-cyan-400" /> Load Sample Email:
          </span>
          {EMAIL_PRESETS.map((preset) => (
            <button
              key={preset.label}
              type="button"
              onClick={() => loadPreset(preset)}
              className={`rounded-lg border px-2.5 py-1 text-xs font-medium transition ${
                preset.kind === 'danger'
                  ? 'border-rose-500/30 bg-rose-500/10 text-rose-300 hover:bg-rose-500/20'
                  : 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300 hover:bg-emerald-500/20'
              }`}
            >
              {preset.label}
            </button>
          ))}
        </div>

        <form onSubmit={handleSubmit} className="mt-5 space-y-4">
          <div className="grid gap-4 md:grid-cols-2">
            <div>
              <label className="mb-1.5 block text-xs font-semibold text-slate-300">
                Sender Address (optional)
              </label>
              <input
                type="text"
                value={sender}
                onChange={(e) => setSender(e.target.value)}
                placeholder="e.g., security@paypa1-support.xyz"
                className="w-full rounded-xl border border-slate-700 bg-slate-950 px-3.5 py-2.5 font-mono text-sm text-white placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
              />
            </div>
            <div>
              <label className="mb-1.5 block text-xs font-semibold text-slate-300">
                Email Subject *
              </label>
              <input
                type="text"
                required
                value={subject}
                onChange={(e) => setSubject(e.target.value)}
                placeholder="e.g., URGENT: Verify your account within 24 hours"
                className="w-full rounded-xl border border-slate-700 bg-slate-950 px-3.5 py-2.5 text-sm text-white placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
              />
            </div>
          </div>

          <div>
            <label className="mb-1.5 block text-xs font-semibold text-slate-300">
              Email Body Content *
            </label>
            <textarea
              required
              rows={6}
              value={body}
              onChange={(e) => setBody(e.target.value)}
              placeholder="Paste suspicious email text and links here..."
              className="w-full rounded-xl border border-slate-700 bg-slate-950 px-3.5 py-3 text-sm text-white placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
            />
          </div>

          <div className="flex justify-end">
            <button
              type="submit"
              disabled={loading}
              className="inline-flex items-center gap-2 rounded-xl bg-cyan-500 px-6 py-2.5 text-sm font-semibold text-slate-950 transition hover:bg-cyan-400 disabled:opacity-60"
            >
              {loading ? (
                <>
                  <Loader2 className="h-4 w-4 animate-spin" />
                  Inspecting Email...
                </>
              ) : (
                <>
                  <ShieldAlert className="h-4 w-4" />
                  Analyze Email Content
                </>
              )}
            </button>
          </div>
        </form>

        {error && (
          <div className="mt-4 rounded-xl border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-sm text-rose-300">
            {error}
          </div>
        )}
      </div>

      {result && <ScanResultPanel result={result} />}
    </div>
  );
}
