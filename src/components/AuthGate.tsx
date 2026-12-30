import { useState } from 'react';
import { ShieldCheck, ArrowRight, Globe, Mail, FileWarning, FileText } from 'lucide-react';

interface AuthGateProps {
  onSignIn: () => Promise<void>;
  error: string | null;
  loading: boolean;
}

export function AuthGate({ onSignIn, error, loading }: AuthGateProps) {
  const [imgFailed, setImgFailed] = useState(false);

  return (
    <div className="min-h-screen bg-[#f4f6f9] flex flex-col lg:flex-row">
      <div className="lg:w-[54%] bg-white border-b lg:border-b-0 lg:border-r border-slate-200 flex flex-col justify-between p-8 sm:p-12 lg:p-16">
        <div className="flex items-center gap-2.5">
          <div className="w-8 h-8 rounded-lg bg-[#1d4ed8] flex items-center justify-center text-white shrink-0">
            <ShieldCheck className="w-4.5 h-4.5" strokeWidth={2} />
          </div>
          <span className="font-display text-lg font-bold tracking-tight text-slate-900 whitespace-nowrap">
            Shieldmark
          </span>
        </div>

        <div className="max-w-lg my-12 lg:my-0">
          <p className="text-xs font-medium text-[#1d4ed8] tracking-wide mb-3">
            Personal and business phishing defense
          </p>
          <h1 className="font-display text-[clamp(2rem,3.6vw,3rem)] font-bold tracking-tight text-slate-900 leading-[1.1] [text-wrap:balance]">
            Identify phishing, scams, and risky links before they land.
          </h1>
          <p className="mt-5 text-[15px] leading-relaxed text-slate-600 max-w-md">
            Inspect suspicious URLs, analyze fraudulent emails and messages, audit domain DNS and website TLS posture, and generate executive threat reports in one calm workspace.
          </p>

          <div className="mt-8 grid grid-cols-1 sm:grid-cols-2 gap-x-6 gap-y-4 pt-6 border-t border-slate-200 text-sm text-slate-700">
            <div className="flex items-start gap-2.5">
              <Globe className="w-4 h-4 text-slate-500 mt-0.5 shrink-0" />
              <span>URL, domain DNS, and TLS header audits</span>
            </div>
            <div className="flex items-start gap-2.5">
              <Mail className="w-4 h-4 text-slate-500 mt-0.5 shrink-0" />
              <span>Email spoofing and message fraud detection</span>
            </div>
            <div className="flex items-start gap-2.5">
              <FileWarning className="w-4 h-4 text-slate-500 mt-0.5 shrink-0" />
              <span>Attachment magic-byte and macro checks</span>
            </div>
            <div className="flex items-start gap-2.5">
              <FileText className="w-4 h-4 text-slate-500 mt-0.5 shrink-0" />
              <span>Security alerts and downloadable reports</span>
            </div>
          </div>

          <div className="mt-9">
            <button
              type="button"
              onClick={onSignIn}
              disabled={loading}
              className="inline-flex items-center justify-center gap-2.5 px-6 py-3 text-sm font-semibold text-white bg-[#1d4ed8] hover:bg-[#1e40af] disabled:opacity-60 rounded-lg transition-colors cursor-pointer whitespace-nowrap focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#1d4ed8] focus-visible:ring-offset-2"
            >
              <span>{loading ? 'Signing in...' : 'Continue with Google'}</span>
              <ArrowRight className="w-4 h-4" />
            </button>

            {error && (
              <p className="mt-3 text-sm text-red-700" role="alert">
                {error}
              </p>
            )}

            <p className="mt-4 text-xs text-slate-500">
              All scan history, security alerts, and reports are stored privately in your workspace.
            </p>
          </div>
        </div>

        <div className="flex items-center justify-between text-xs text-slate-500 pt-4 border-t border-slate-100">
          <span>Shieldmark Security Platform</span>
          <span>Browser Extension · Threat Reports · Alerts</span>
        </div>
      </div>

      <div className="relative lg:w-[46%] min-h-[280px] lg:min-h-screen overflow-hidden bg-slate-900">
        {!imgFailed ? (
          <img
            src="/src/assets/images/hero_security_banner_1798656682003.jpg"
            alt="Modern daylight security operations office with glass architecture"
            referrerPolicy="no-referrer"
            onError={() => setImgFailed(true)}
            className="w-full h-full object-cover"
          />
        ) : (
          <div className="w-full h-full bg-gradient-to-br from-slate-900 via-slate-800 to-[#1e3a8a] flex items-center justify-center p-12">
            <ShieldCheck className="w-24 h-24 text-white/20" strokeWidth={1.2} />
          </div>
        )}
        <div className="absolute inset-0 bg-gradient-to-t from-slate-950/75 via-slate-950/20 to-transparent" />
        <div className="absolute bottom-8 left-8 right-8 text-white">
          <p className="text-xs font-medium text-slate-300 mb-1.5">Built for clarity under pressure</p>
          <p className="font-display text-xl font-semibold leading-snug max-w-md [text-wrap:balance]">
            Turn suspicious links, emails, and files into clear risk verdicts in seconds.
          </p>
        </div>
      </div>
    </div>
  );
}
