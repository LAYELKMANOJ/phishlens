import React, { useState } from 'react';
import {
  AlertTriangle,
  BookOpen,
  CheckCircle2,
  Eye,
  HelpCircle,
  Lock,
  RotateCcw,
  ShieldCheck,
} from 'lucide-react';

const PHISHING_TECHNIQUES = [
  {
    title: 'Subdomain & Brand Spoofing',
    example: 'https://paypal.com.verify-login.xyz/auth',
    explanation:
      'Attackers place a trusted brand name on the left as a subdomain while the actual registered domain ("verify-login.xyz") is attacker-controlled.',
  },
  {
    title: 'URL Authority "@" Obfuscation',
    example: 'https://www.apple.com@auth-verify.top/login',
    explanation:
      'Standard URL parsers treat everything before "@" as optional userinfo, directing the browser to "auth-verify.top" instead of apple.com.',
  },
  {
    title: 'Urgency & Fear Engineering',
    example: '"Your account will be permanently suspended within 24 hours!"',
    explanation:
      'Artificial deadlines bypass critical thinking and pressure victims into entering credentials or financial details without checking the domain.',
  },
  {
    title: 'Punycode / Homoglyph Domains',
    example: 'https://xn--pypal-4ve.com/signin',
    explanation:
      'Unicode characters from non-Latin scripts look visually identical to ASCII letters; browsers encode them with an "xn--" prefix.',
  },
];

const QUIZ_QUESTIONS = [
  {
    prompt: 'You receive an SMS linking to: http://chase.security-alert-92.xyz/verify — is it safe?',
    options: [
      'Safe because it starts with "chase."',
      'Phishing risk: real domain is "security-alert-92.xyz" over unencrypted HTTP',
    ],
    correctIndex: 1,
    rationale:
      'Always read the domain right before the first single "/". Here the registrable domain is security-alert-92.xyz, not chase.com.',
  },
  {
    prompt:
      'An email from "billing@gmail.com" claims to be your company IT department asking you to enable macros in an attached .zip invoice.',
    options: [
      'Likely phishing / BEC lure — free webmail + urgent macro request',
      'Safe if the email uses your job title',
    ],
    correctIndex: 0,
    rationale:
      'Official corporate departments use company domains and never ask employees to disable macro protections on unexpected attachments.',
  },
  {
    prompt:
      'A URL reads https://github.com/scikit-learn/scikit-learn/issues/1234 — what makes it structurally trustworthy?',
    options: [
      'HTTPS + exact official registrable domain (github.com) with no spoofed authority',
      'Only because it contains numbers at the end',
    ],
    correctIndex: 0,
    rationale:
      'The registered domain is genuinely github.com over HTTPS, with no "@" redirects, IP host, or credential-lure keywords.',
  },
];

const SAFETY_CHECKLIST = [
  'Inspect the registrable domain immediately before the first "/" — ignore misleading subdomains.',
  'Never enter passwords on unencrypted HTTP pages or links arriving from urgent emails.',
  'Use hardware security keys or authenticator-app MFA (phishing-resistant compared to SMS OTPs).',
  'Verify unexpected password-reset or invoice emails by opening a fresh tab and typing the official domain manually.',
  'Use a password manager: it will not auto-fill credentials on lookalike phishing domains.',
];

export function AwarenessPage() {
  const [answers, setAnswers] = useState({});

  const answeredCount = Object.keys(answers).length;
  const correctCount = QUIZ_QUESTIONS.filter(
    (q, idx) => answers[idx] === q.correctIndex
  ).length;

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="rounded-2xl border border-slate-800 bg-[#0B1220]/90 p-6">
        <div className="flex items-start gap-3">
          <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl bg-emerald-500/15 text-emerald-400">
            <BookOpen className="h-6 w-6" />
          </div>
          <div>
            <h2 className="text-xl font-bold text-white">Phishing Awareness & Defense Lab</h2>
            <p className="mt-1 text-sm text-slate-400">
              Learn how attackers craft deceptive URLs and social-engineering emails, then test your detection skills below.
            </p>
          </div>
        </div>
      </div>

      {/* Anatomy Cards */}
      <div className="grid gap-4 md:grid-cols-2">
        {PHISHING_TECHNIQUES.map((tech) => (
          <div
            key={tech.title}
            className="rounded-2xl border border-slate-800 bg-[#0B1220]/90 p-5"
          >
            <div className="flex items-center gap-2 text-sm font-bold text-white">
              <Eye className="h-4 w-4 text-cyan-400" />
              {tech.title}
            </div>
            <div className="mt-3 rounded-lg border border-rose-500/25 bg-rose-950/20 px-3 py-2 font-mono text-xs text-rose-300 break-all">
              {tech.example}
            </div>
            <p className="mt-3 text-sm leading-relaxed text-slate-300">{tech.explanation}</p>
          </div>
        ))}
      </div>

      {/* Interactive Spot-the-Phish Quiz */}
      <div className="rounded-2xl border border-slate-800 bg-[#0B1220]/90 p-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="flex items-center gap-2 text-base font-bold text-white">
              <HelpCircle className="h-5 w-5 text-cyan-400" />
              Interactive "Spot the Phish" Challenge
            </h3>
            <p className="text-xs text-slate-400">
              Score: {correctCount} / {QUIZ_QUESTIONS.length} ({answeredCount} answered)
            </p>
          </div>
          {answeredCount > 0 && (
            <button
              onClick={() => setAnswers({})}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-semibold text-slate-200 hover:bg-slate-800"
            >
              <RotateCcw className="h-3.5 w-3.5" /> Reset Quiz
            </button>
          )}
        </div>

        <div className="mt-5 space-y-4">
          {QUIZ_QUESTIONS.map((q, qIdx) => {
            const chosen = answers[qIdx];
            const isAnswered = chosen !== undefined;
            const isCorrect = chosen === q.correctIndex;

            return (
              <div
                key={qIdx}
                className="rounded-xl border border-slate-800 bg-slate-950/60 p-4"
              >
                <p className="text-sm font-semibold text-slate-100">
                  {qIdx + 1}. {q.prompt}
                </p>
                <div className="mt-3 grid gap-2 sm:grid-cols-2">
                  {q.options.map((opt, optIdx) => {
                    const selected = chosen === optIdx;
                    let cls =
                      'border-slate-700 bg-slate-900 text-slate-200 hover:border-cyan-500/50';
                    if (isAnswered && optIdx === q.correctIndex) {
                      cls = 'border-emerald-500/50 bg-emerald-500/15 text-emerald-200';
                    } else if (isAnswered && selected && !isCorrect) {
                      cls = 'border-rose-500/50 bg-rose-500/15 text-rose-200';
                    }

                    return (
                      <button
                        key={optIdx}
                        type="button"
                        onClick={() => setAnswers((prev) => ({ ...prev, [qIdx]: optIdx }))}
                        className={`rounded-xl border px-3.5 py-2.5 text-left text-xs font-medium transition ${cls}`}
                      >
                        {opt}
                      </button>
                    );
                  })}
                </div>
                {isAnswered && (
                  <div
                    className={`mt-3 flex items-start gap-2 rounded-lg px-3 py-2 text-xs ${
                      isCorrect
                        ? 'bg-emerald-500/10 text-emerald-300'
                        : 'bg-amber-500/10 text-amber-200'
                    }`}
                  >
                    {isCorrect ? (
                      <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
                    ) : (
                      <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
                    )}
                    <span>{q.rationale}</span>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </div>

      {/* Checklist */}
      <div className="rounded-2xl border border-slate-800 bg-[#0B1220]/90 p-6">
        <h3 className="mb-4 flex items-center gap-2 text-base font-bold text-white">
          <Lock className="h-5 w-5 text-emerald-400" />
          Everyday Anti-Phishing Checklist
        </h3>
        <ul className="space-y-2.5">
          {SAFETY_CHECKLIST.map((tip, idx) => (
            <li key={idx} className="flex items-start gap-2.5 text-sm text-slate-300">
              <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
              <span>{tip}</span>
            </li>
          ))}
        </ul>
      </div>
    </div>
  );
}
