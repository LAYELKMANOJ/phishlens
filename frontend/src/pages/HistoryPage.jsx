import React, { useEffect, useState } from 'react';
import {
  Download,
  Eye,
  Filter,
  Globe,
  History,
  Mail,
  Search,
  Trash2,
  X,
} from 'lucide-react';
import { api } from '../api/client';
import { ScanResultPanel } from '../components/ScanResultPanel';
import { ThreatBadge } from '../components/ThreatBadge';

export function HistoryPage({ initialSelectedScan, onClearInitialSelection, onHistoryChanged }) {
  const [items, setItems] = useState([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState('');
  const [scanType, setScanType] = useState('');
  const [threatLevel, setThreatLevel] = useState('');
  const [selectedScan, setSelectedScan] = useState(initialSelectedScan || null);

  const fetchScans = async () => {
    setLoading(true);
    try {
      const res = await api.listScans({
        scan_type: scanType || undefined,
        threat_level: threatLevel || undefined,
        search: search.trim() || undefined,
        limit: 50,
      });
      setItems(res.items || []);
      setTotal(res.total || 0);
    } catch (err) {
      console.error(err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchScans();
  }, [scanType, threatLevel]);

  useEffect(() => {
    if (initialSelectedScan) {
      setSelectedScan(initialSelectedScan);
    }
  }, [initialSelectedScan]);

  const handleSearchSubmit = (e) => {
    e.preventDefault();
    fetchScans();
  };

  const handleDelete = async (e, id) => {
    e.stopPropagation();
    try {
      await api.deleteScan(id);
      if (selectedScan?.id === id) {
        setSelectedScan(null);
      }
      await fetchScans();
      if (onHistoryChanged) onHistoryChanged();
    } catch (err) {
      alert(err.message || 'Failed to delete scan');
    }
  };

  const handleDownload = async (e, id) => {
    e.stopPropagation();
    try {
      await api.downloadPdfReport(id);
    } catch (err) {
      alert(err.message || 'Failed to download PDF');
    }
  };

  const closeModal = () => {
    setSelectedScan(null);
    if (onClearInitialSelection) onClearInitialSelection();
  };

  return (
    <div className="space-y-6">
      <div className="rounded-2xl border border-slate-800 bg-[#0B1220]/90 p-6">
        <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-center">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-cyan-500/15 text-cyan-400">
              <History className="h-5 w-5" />
            </div>
            <div>
              <h2 className="text-xl font-bold text-white">Scan History & Audit Log</h2>
              <p className="text-xs text-slate-400">
                {total} stored scan records • Click any entry to open full diagnostics or export PDF
              </p>
            </div>
          </div>

          <form onSubmit={handleSearchSubmit} className="flex flex-wrap items-center gap-2">
            <div className="relative">
              <Search className="absolute left-3 top-2.5 h-4 w-4 text-slate-500" />
              <input
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search URL or subject..."
                className="w-56 rounded-xl border border-slate-700 bg-slate-950 py-2 pl-9 pr-3 text-xs text-white placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
              />
            </div>

            <div className="flex items-center gap-1.5 rounded-xl border border-slate-700 bg-slate-950 px-2.5 py-1.5">
              <Filter className="h-3.5 w-3.5 text-slate-400" />
              <select
                value={scanType}
                onChange={(e) => setScanType(e.target.value)}
                className="bg-transparent text-xs text-slate-200 focus:outline-none"
              >
                <option value="" className="bg-slate-900">
                  All Types
                </option>
                <option value="url" className="bg-slate-900">
                  URL Only
                </option>
                <option value="email" className="bg-slate-900">
                  Email Only
                </option>
              </select>
            </div>

            <select
              value={threatLevel}
              onChange={(e) => setThreatLevel(e.target.value)}
              className="rounded-xl border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-200 focus:border-cyan-500 focus:outline-none"
            >
              <option value="" className="bg-slate-900">
                All Threat Levels
              </option>
              <option value="Critical" className="bg-slate-900">
                Critical
              </option>
              <option value="High" className="bg-slate-900">
                High
              </option>
              <option value="Moderate" className="bg-slate-900">
                Moderate
              </option>
              <option value="Low" className="bg-slate-900">
                Low
              </option>
            </select>

            <button
              type="submit"
              className="rounded-xl bg-cyan-500 px-3.5 py-2 text-xs font-semibold text-slate-950 hover:bg-cyan-400"
            >
              Apply
            </button>
          </form>
        </div>

        <div className="mt-6 overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead>
              <tr className="border-b border-slate-800 text-xs uppercase tracking-wider text-slate-400">
                <th className="pb-3 pr-4">ID</th>
                <th className="pb-3 pr-4">Type</th>
                <th className="pb-3 pr-4">Target Input</th>
                <th className="pb-3 pr-4">Score</th>
                <th className="pb-3 pr-4">ML Prob</th>
                <th className="pb-3 pr-4">Threat Level</th>
                <th className="pb-3 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {loading ? (
                <tr>
                  <td colSpan={7} className="py-10 text-center text-sm text-slate-400">
                    Loading scan history...
                  </td>
                </tr>
              ) : items.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-10 text-center text-sm text-slate-500">
                    No matching scans found.
                  </td>
                </tr>
              ) : (
                items.map((item) => (
                  <tr
                    key={item.id}
                    onClick={() => setSelectedScan(item)}
                    className="cursor-pointer transition hover:bg-slate-800/40"
                  >
                    <td className="py-3 pr-4 font-mono text-xs text-slate-400">#{item.id}</td>
                    <td className="py-3 pr-4">
                      <span className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-900 px-2 py-0.5 font-mono text-xs uppercase text-slate-200">
                        {item.scan_type === 'url' ? (
                          <Globe className="h-3 w-3 text-cyan-400" />
                        ) : (
                          <Mail className="h-3 w-3 text-indigo-400" />
                        )}
                        {item.scan_type}
                      </span>
                    </td>
                    <td className="max-w-sm py-3 pr-4">
                      <div className="truncate font-mono text-xs text-slate-200">
                        {item.target_input}
                      </div>
                    </td>
                    <td className="py-3 pr-4 font-mono text-xs font-bold text-white">
                      {item.risk_score}/100
                    </td>
                    <td className="py-3 pr-4 font-mono text-xs text-cyan-300">
                      {Math.round(item.ml_probability * 100)}%
                    </td>
                    <td className="py-3 pr-4">
                      <ThreatBadge level={item.threat_level} size="sm" />
                    </td>
                    <td className="py-3 text-right">
                      <div className="inline-flex items-center gap-1.5">
                        <button
                          title="Inspect details"
                          onClick={(e) => {
                            e.stopPropagation();
                            setSelectedScan(item);
                          }}
                          className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-cyan-300"
                        >
                          <Eye className="h-4 w-4" />
                        </button>
                        <button
                          title="Download PDF"
                          onClick={(e) => handleDownload(e, item.id)}
                          className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-emerald-300"
                        >
                          <Download className="h-4 w-4" />
                        </button>
                        <button
                          title="Delete record"
                          onClick={(e) => handleDelete(e, item.id)}
                          className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-rose-400"
                        >
                          <Trash2 className="h-4 w-4" />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Inspection Modal */}
      {selectedScan && (
        <div className="fixed inset-0 z-50 overflow-y-auto bg-black/80 p-4 backdrop-blur-sm">
          <div className="mx-auto my-6 max-w-5xl rounded-2xl border border-slate-700 bg-[#060B14] p-6 shadow-2xl">
            <div className="mb-4 flex items-center justify-between border-b border-slate-800 pb-3">
              <h3 className="text-lg font-bold text-white">
                Detailed Security Report — #PL-{selectedScan.id}
              </h3>
              <button
                onClick={closeModal}
                className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-white"
              >
                <X className="h-5 w-5" />
              </button>
            </div>
            <ScanResultPanel result={selectedScan} />
          </div>
        </div>
      )}
    </div>
  );
}
