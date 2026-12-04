import React, { useEffect, useState } from 'react';
import {
  BookOpen,
  Globe,
  History,
  LayoutDashboard,
  LogOut,
  Mail,
  Shield,
  UserCheck,
  UserPlus,
} from 'lucide-react';
import { api } from './api/client';
import { AuthModal } from './components/AuthModal';
import { AwarenessPage } from './pages/AwarenessPage';
import { DashboardPage } from './pages/DashboardPage';
import { EmailAnalyzerPage } from './pages/EmailAnalyzerPage';
import { HistoryPage } from './pages/HistoryPage';
import { UrlScannerPage } from './pages/UrlScannerPage';

const NAV_ITEMS = [
  { id: 'dashboard', label: 'Security Dashboard', icon: LayoutDashboard },
  { id: 'url-scanner', label: 'URL Scanner', icon: Globe },
  { id: 'email-analyzer', label: 'Email Analyzer', icon: Mail },
  { id: 'history', label: 'Scan History', icon: History },
  { id: 'awareness', label: 'Awareness Lab', icon: BookOpen },
];

export default function App() {
  const [activeTab, setActiveTab] = useState('dashboard');
  const [stats, setStats] = useState(null);
  const [loadingStats, setLoadingStats] = useState(true);
  const [selectedHistoryScan, setSelectedHistoryScan] = useState(null);
  const [authModalOpen, setAuthModalOpen] = useState(false);
  const [user, setUser] = useState(() => {
    try {
      const saved = localStorage.getItem('phishlens_user');
      return saved ? JSON.parse(saved) : null;
    } catch {
      return null;
    }
  });

  const loadDashboard = async () => {
    setLoadingStats(true);
    try {
      const data = await api.getDashboardStats();
      setStats(data);
    } catch (err) {
      console.error('Failed to load dashboard telemetry:', err);
    } finally {
      setLoadingStats(false);
    }
  };

  useEffect(() => {
    loadDashboard();
  }, []);

  const handleLogout = () => {
    localStorage.removeItem('phishlens_token');
    localStorage.removeItem('phishlens_user');
    setUser(null);
  };

  const handleSelectScanFromDashboard = (scan) => {
    setSelectedHistoryScan(scan);
    setActiveTab('history');
  };

  return (
    <div className="cyber-grid-bg min-h-screen bg-[#060B14] text-slate-100">
      {/* Top Navbar */}
      <header className="sticky top-0 z-40 border-b border-slate-800/90 bg-[#060B14]/90 backdrop-blur-md">
        <div className="mx-auto flex max-w-7xl items-center justify-between px-4 py-3 sm:px-6">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-cyan-500/40 bg-gradient-to-br from-cyan-500/20 to-blue-600/20 shadow-lg shadow-cyan-500/10">
              <Shield className="h-5 w-5 text-cyan-400" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <span className="text-lg font-extrabold tracking-tight text-white">
                  Phish<span className="text-cyan-400">Lens</span>
                </span>
                <span className="hidden rounded-md border border-cyan-500/30 bg-cyan-500/10 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-cyan-300 sm:inline-block">
                  AI + ML
                </span>
              </div>
              <p className="text-[11px] text-slate-400">Phishing Risk Intelligence Platform</p>
            </div>
          </div>

          <div className="flex items-center gap-3">
            {user ? (
              <div className="flex items-center gap-2">
                <span className="inline-flex items-center gap-1.5 rounded-xl border border-emerald-500/30 bg-emerald-500/10 px-3 py-1.5 text-xs font-semibold text-emerald-300">
                  <UserCheck className="h-3.5 w-3.5" />
                  {user.username}
                </span>
                <button
                  onClick={handleLogout}
                  title="Sign out"
                  className="rounded-xl border border-slate-700 bg-slate-900 p-2 text-slate-300 transition hover:bg-slate-800 hover:text-white"
                >
                  <LogOut className="h-4 w-4" />
                </button>
              </div>
            ) : (
              <button
                onClick={() => setAuthModalOpen(true)}
                className="inline-flex items-center gap-1.5 rounded-xl border border-slate-700 bg-slate-900 px-3.5 py-2 text-xs font-semibold text-slate-200 transition hover:border-cyan-500/50 hover:text-white"
              >
                <UserPlus className="h-3.5 w-3.5 text-cyan-400" />
                Analyst Sign In
              </button>
            )}
          </div>
        </div>

        {/* Navigation Tabs */}
        <div className="mx-auto max-w-7xl px-4 sm:px-6">
          <nav className="-mb-px flex gap-1 overflow-x-auto pb-0">
            {NAV_ITEMS.map((item) => {
              const Icon = item.icon;
              const active = activeTab === item.id;
              return (
                <button
                  key={item.id}
                  onClick={() => setActiveTab(item.id)}
                  className={`inline-flex shrink-0 items-center gap-2 border-b-2 px-4 py-3 text-xs font-semibold transition sm:text-sm ${
                    active
                      ? 'border-cyan-400 text-cyan-300'
                      : 'border-transparent text-slate-400 hover:border-slate-700 hover:text-slate-200'
                  }`}
                >
                  <Icon className="h-4 w-4" />
                  {item.label}
                </button>
              );
            })}
          </nav>
        </div>
      </header>

      {/* Main Content */}
      <main className="mx-auto max-w-7xl px-4 py-6 sm:px-6 lg:py-8">
        {activeTab === 'dashboard' && (
          <DashboardPage
            stats={stats}
            loading={loadingStats}
            onRefresh={loadDashboard}
            onSelectScan={handleSelectScanFromDashboard}
            onNavigate={setActiveTab}
          />
        )}
        {activeTab === 'url-scanner' && <UrlScannerPage onScanCompleted={loadDashboard} />}
        {activeTab === 'email-analyzer' && <EmailAnalyzerPage onScanCompleted={loadDashboard} />}
        {activeTab === 'history' && (
          <HistoryPage
            initialSelectedScan={selectedHistoryScan}
            onClearInitialSelection={() => setSelectedHistoryScan(null)}
            onHistoryChanged={loadDashboard}
          />
        )}
        {activeTab === 'awareness' && <AwarenessPage />}
      </main>

      <footer className="border-t border-slate-800/80 py-5 text-center text-xs text-slate-500">
        PhishLens — Built with React, Tailwind CSS, FastAPI, Scikit-learn & PostgreSQL • Probabilistic Risk Predictor
      </footer>

      <AuthModal
        isOpen={authModalOpen}
        onClose={() => setAuthModalOpen(false)}
        onAuthSuccess={(loggedUser) => setUser(loggedUser)}
      />
    </div>
  );
}
