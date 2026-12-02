import React, { useState } from 'react';
import { useApp } from '../context/AppContext';
import StatusBadge from '../components/common/StatusBadge';
import {
  AlertTriangle,
  Flame,
  Search,
  CheckCircle2,
  Lock,
  ChevronRight,
  Info,
  X
} from 'lucide-react';

export default function ThreatDetection() {
  const { incidents, activeModel } = useApp();
  const [selectedCategory, setSelectedCategory] = useState('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [activeIncidentModal, setActiveIncidentModal] = useState(null);

  const categoryCards = [
    { name: 'DDoS Floods', code: 'DDoS', count: 11250, detectionRate: '98.43%', severity: 'CRITICAL', color: 'bg-[#ffcccc] border-red-700' },
    { name: 'DoS Exhaustion', code: 'DoS', count: 11250, detectionRate: '98.47%', severity: 'HIGH', color: 'bg-[#ffe4cc] border-orange-700' },
    { name: 'ARP & IP Spoofing', code: 'Spoofing', count: 11216, detectionRate: '69.06%', severity: 'MEDIUM', color: 'bg-[#fff9cc] border-yellow-700' },
    { name: 'Credential Brute Force', code: 'Brute Force', count: 543, detectionRate: '41.07%', severity: 'HIGH', color: 'bg-[#f0e6f6] border-purple-700' }
  ];

  const filteredIncidents = incidents.filter((inc) => {
    const isAttack = inc.predBinary === 'Attack' || inc.predClass !== 'Benign';
    if (!isAttack) return false;

    if (selectedCategory !== 'all' && inc.predClass !== selectedCategory) {
      return false;
    }
    if (searchQuery) {
      const q = searchQuery.toLowerCase();
      return (
        inc.id.toLowerCase().includes(q) ||
        inc.srcIp.toLowerCase().includes(q) ||
        inc.dstIp.toLowerCase().includes(q) ||
        inc.signature.toLowerCase().includes(q)
      );
    }
    return true;
  });

  return (
    <div className="space-y-3 font-pixel">
      {/* Header Banner */}
      <div className="win95-window">
        <div className="win95-titlebar">
          <div className="flex items-center gap-1.5">
            <span>⚠️</span>
            <span>THREAT_DETECTION.EXE — Active Network Intrusion Surveillance</span>
          </div>
          <div className="flex gap-1">
            <button className="win95-window-btn">_</button>
            <button className="win95-window-btn">✕</button>
          </div>
        </div>

        <div className="p-3 bg-[#c0c0c0] flex flex-col md:flex-row md:items-center justify-between gap-3 border-b border-[#ffffff]">
          <div>
            <div className="font-bold text-xs text-black flex items-center gap-2">
              <span className="w-2.5 h-2.5 bg-red-600 inline-block border border-black animate-ping" />
              THREAT INTELLIGENCE & CLASSIFICATION FEED
            </div>
            <p className="text-[11px] text-[#444] mt-0.5">
              Live anomaly detection categorized by {activeModel.name}.
            </p>
          </div>

          <div className="flex items-center gap-2">
            <span className="minesweeper-led text-xs">
              34,259 TOTAL HELD-OUT THREATS
            </span>
          </div>
        </div>
      </div>

      {/* 4 Attack Category Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2">
        {categoryCards.map((cat) => (
          <div
            key={cat.code}
            onClick={() => setSelectedCategory(selectedCategory === cat.code ? 'all' : cat.code)}
            className={`win95-window p-2 cursor-pointer transition-none ${
              selectedCategory === cat.code ? 'win95-btn-pressed' : ''
            }`}
          >
            <div className="flex items-center justify-between text-xs mb-1">
              <span className="font-bold">{cat.name}</span>
              <span className="text-[9px] px-1 bg-black text-white font-bold border border-white">
                {cat.severity}
              </span>
            </div>
            <div className="flex items-baseline justify-between mt-1">
              <span className="minesweeper-led text-base">
                {String(cat.count).padStart(5, '0')}
              </span>
              <span className="text-[10px] text-[#333]">flows</span>
            </div>
            <div className="mt-1 pt-1 border-t border-[#808080] flex justify-between text-[10px]">
              <span>Recall Rate:</span>
              <span className="font-bold text-[#000080]">{cat.detectionRate}</span>
            </div>
          </div>
        ))}
      </div>

      {/* Search & Filter Toolbar */}
      <div className="win95-window p-2 bg-[#c0c0c0] flex flex-col sm:flex-row items-center justify-between gap-2">
        <div className="flex items-center gap-2 w-full sm:w-auto">
          <span className="text-xs font-bold">Search Log:</span>
          <div className="win95-inset bg-white px-2 py-0.5 flex items-center w-full sm:w-64">
            <input
              type="text"
              placeholder="IP, Flow ID, or Attack name..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              className="w-full text-xs font-pixel bg-transparent focus:outline-none"
            />
          </div>
          <button
            onClick={() => { setSelectedCategory('all'); setSearchQuery(''); }}
            className="win95-btn py-0.5 px-2 text-xs"
          >
            Reset
          </button>
        </div>

        <div className="text-xs font-pixel flex items-center gap-2 text-[#333]">
          <span>FILTER:</span>
          <span className="font-bold bg-[#dfdfdf] px-2 py-0.5 border border-t-[#808080] border-l-[#808080] border-b-white border-r-white">
            {selectedCategory === 'all' ? 'ALL ATTACK VECTORS' : selectedCategory.toUpperCase()}
          </span>
          <span>({filteredIncidents.length} shown)</span>
        </div>
      </div>

      {/* Threats Log Table */}
      <div className="win95-window">
        <div className="win95-titlebar">
          <span>ALERTS_VIEWER.SYS — Incident Log Entries</span>
          <span className="text-[10px]">TOTAL: {filteredIncidents.length}</span>
        </div>

        <div className="p-2 bg-[#c0c0c0]">
          <div className="win95-inset bg-white overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs font-pixel">
              <thead>
                <tr className="bg-[#c0c0c0] border-b-2 border-[#808080] text-[11px] font-bold text-black uppercase">
                  <th className="py-1 px-3 border-r border-[#808080]">Threat ID</th>
                  <th className="py-1 px-3 border-r border-[#808080]">Category</th>
                  <th className="py-1 px-3 border-r border-[#808080]">Source Host</th>
                  <th className="py-1 px-3 border-r border-[#808080]">Target Host</th>
                  <th className="py-1 px-3 border-r border-[#808080]">Attack Signature</th>
                  <th className="py-1 px-3 border-r border-[#808080]">Severity</th>
                  <th className="py-1 px-3 border-r border-[#808080]">Confidence</th>
                  <th className="py-1 px-3 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#dfdfdf] font-mono text-[11px]">
                {filteredIncidents.map((inc, idx) => (
                  <tr key={inc.id} className={idx % 2 === 0 ? 'bg-white hover:bg-[#ffe6e6]' : 'bg-[#fff5f5] hover:bg-[#ffe6e6]'}>
                    <td className="py-1.5 px-3 border-r border-[#eee] font-bold text-black">{inc.id}</td>
                    <td className="py-1.5 px-3 border-r border-[#eee]">
                      <StatusBadge label={inc.predClass} size="xs" />
                    </td>
                    <td className="py-1.5 px-3 border-r border-[#eee] text-[#333]">
                      {inc.srcIp}:{inc.srcPort}
                    </td>
                    <td className="py-1.5 px-3 border-r border-[#eee] text-[#333]">
                      {inc.dstIp}:{inc.dstPort}
                    </td>
                    <td className="py-1.5 px-3 border-r border-[#eee] font-pixel text-slate-800 truncate max-w-xs">
                      {inc.signature}
                    </td>
                    <td className="py-1.5 px-3 border-r border-[#eee]">
                      <span className={`text-[10px] px-1 font-bold border border-black ${
                        inc.severity === 'CRITICAL' ? 'bg-[#ff0000] text-white' : 'bg-[#ffff00] text-black'
                      }`}>
                        {inc.severity}
                      </span>
                    </td>
                    <td className="py-1.5 px-3 border-r border-[#eee] font-bold text-black">
                      {(inc.confidence * 100).toFixed(1)}%
                    </td>
                    <td className="py-1.5 px-3 text-right">
                      <button
                        onClick={() => setActiveIncidentModal(inc)}
                        className="win95-btn py-0.5 px-2 text-[10px] font-bold"
                      >
                        Inspect
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      {/* Classic Windows 95 Alert Dialog Modal (Image 4 Style) */}
      {activeIncidentModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/40">
          <div className="win95-window w-full max-w-md shadow-2xl animate-in zoom-in-95">
            <div className="win95-titlebar flex items-center justify-between">
              <div className="flex items-center gap-1.5">
                <span>⚠️</span>
                <span>SECURITY_EVENT.EXE — Incident Details</span>
              </div>
              <button
                onClick={() => setActiveIncidentModal(null)}
                className="win95-window-btn"
              >
                ✕
              </button>
            </div>

            <div className="p-4 bg-[#c0c0c0] space-y-3 font-pixel">
              {/* Alert Header Box */}
              <div className="flex items-start gap-3 p-2 bg-[#dfdfdf] border border-t-[#808080] border-l-[#808080] border-b-white border-r-white">
                <div className="w-8 h-8 bg-red-600 text-white font-bold flex items-center justify-center text-lg border-2 border-black shrink-0">
                  ✕
                </div>
                <div>
                  <div className="font-bold text-sm text-black">{activeIncidentModal.id}</div>
                  <div className="text-xs text-[#cc0000] font-bold">
                    ATTACK CLASSIFICATION: {activeIncidentModal.predClass.toUpperCase()}
                  </div>
                  <div className="text-[11px] text-[#444]">{activeIncidentModal.signature}</div>
                </div>
              </div>

              {/* Technical Telemetry Box */}
              <div className="win95-inset bg-white p-2 font-mono text-xs space-y-1">
                <div className="flex justify-between">
                  <span className="text-[#666]">SRC:</span>
                  <span className="font-bold text-black">{activeIncidentModal.srcIp}:{activeIncidentModal.srcPort}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-[#666]">DST:</span>
                  <span className="font-bold text-black">{activeIncidentModal.dstIp}:{activeIncidentModal.dstPort}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-[#666]">DURATION:</span>
                  <span className="text-black">{activeIncidentModal.flowDuration}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-[#666]">PACKETS/BYTES:</span>
                  <span className="text-black">{activeIncidentModal.packets} pkts • {activeIncidentModal.bytes}</span>
                </div>
              </div>

              {/* Mitigation Playbook */}
              <div className="p-2 bg-[#ffffcc] border border-black text-xs">
                <span className="font-bold block text-black">DEFENSIVE MITIGATION PLAYBOOK:</span>
                <span className="text-[#333] block mt-0.5">{activeIncidentModal.actionTaken}</span>
              </div>

              {/* OK & Cancel Buttons (Image 1 Style) */}
              <div className="flex justify-end gap-2 pt-2 border-t border-[#808080]">
                <button
                  onClick={() => setActiveIncidentModal(null)}
                  className="win95-btn px-4 py-1 font-bold text-xs"
                >
                  Ok
                </button>
                <button
                  onClick={() => setActiveIncidentModal(null)}
                  className="win95-btn px-4 py-1 font-bold text-xs"
                >
                  Cancel
                </button>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
