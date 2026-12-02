import React, { useState } from 'react';
import { DATASET_INFO, FLOW_FEATURES_LIST, EXCLUDED_FEATURES } from '../data/projectMetrics';
import RetroIcon from '../components/common/RetroIcon';
import Win95Button from '../components/common/Win95Button';

export default function DatasetExplorer() {
  const [activeTab, setActiveTab] = useState('features');
  const [searchFeature, setSearchFeature] = useState('');
  const [selectedGroup, setSelectedGroup] = useState('all');

  const groups = ['all', ...new Set(FLOW_FEATURES_LIST.map((f) => f.group))];

  const filteredFeatures = FLOW_FEATURES_LIST.filter((f) => {
    if (selectedGroup !== 'all' && f.group !== selectedGroup) return false;
    if (searchFeature) {
      const q = searchFeature.toLowerCase();
      return f.name.toLowerCase().includes(q) || f.desc.toLowerCase().includes(q);
    }
    return true;
  });

  return (
    <div className="space-y-3 font-pixel">
      {/* Header Window */}
      <div className="win95-window">
        <div className="win95-titlebar">
          <div className="flex items-center gap-1.5">
            <RetroIcon name="folder" size={15} />
            <span>DATASET_EXPLORER.DB — CIC IoT-DIAD 2024 Feature Database</span>
          </div>
          <button className="win95-window-btn">✕</button>
        </div>

        <div className="p-2.5 bg-[#c0c0c0] flex flex-col md:flex-row md:items-center justify-between gap-2 border-b border-[#ffffff]">
          <div>
            <div className="font-bold text-xs text-black">
              FEATURE CATALOG & STRATIFIED SPLITS
            </div>
            <p className="text-[11px] text-[#444]">
              Zero-leakage pipeline: 63 flow features selected, 20 identity/constant features isolated.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-1.5">
            <Win95Button
              onClick={() => setActiveTab('features')}
              isPressed={activeTab === 'features'}
              className="py-1 px-2.5 text-xs font-bold"
            >
              63 Selected Features
            </Win95Button>
            <Win95Button
              onClick={() => setActiveTab('excluded')}
              isPressed={activeTab === 'excluded'}
              className="py-1 px-2.5 text-xs font-bold"
            >
              20 Excluded (Leakage Safe)
            </Win95Button>
            <Win95Button
              onClick={() => setActiveTab('splits')}
              isPressed={activeTab === 'splits'}
              className="py-1 px-2.5 text-xs font-bold"
            >
              Stratified Splits
            </Win95Button>
          </div>
        </div>
      </div>

      {/* 3 Summary Counters (Minesweeper Inset Style) */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-2">
        <div className="bg-[#dfdfdf] p-2 border-2 border-t-[#808080] border-l-[#808080] border-b-white border-r-white">
          <div className="text-[10px] text-[#555] uppercase font-bold">Total Audited Raw Flows</div>
          <div className="minesweeper-led text-base mt-1">
            {DATASET_INFO.totalAuditedFlows.toLocaleString()}
          </div>
          <div className="text-[9px] text-[#666] mt-0.5">156 CSV files in data/cleaned/</div>
        </div>

        <div className="bg-[#dfdfdf] p-2 border-2 border-t-[#808080] border-l-[#808080] border-b-white border-r-white">
          <div className="text-[10px] text-[#555] uppercase font-bold">Model-Ready Stratified Slices</div>
          <div className="minesweeper-led text-base mt-1 text-[#00ff00] shadow-[0_0_4px_#00ff00]">
            {DATASET_INFO.cleanedFilteredFlows.toLocaleString()}
          </div>
          <div className="text-[9px] text-[#666] mt-0.5">70/15/15 train/val/test splits</div>
        </div>

        <div className="bg-[#dfdfdf] p-2 border-2 border-t-[#808080] border-l-[#808080] border-b-white border-r-white">
          <div className="text-[10px] text-[#555] uppercase font-bold">Verified Attack Classes</div>
          <div className="minesweeper-led text-base mt-1 text-[#ffff00] shadow-[0_0_4px_#ffff00]">
            05 CLASSES
          </div>
          <div className="text-[9px] text-[#666] mt-0.5">Benign, DDoS, DoS, Spoofing, Brute Force</div>
        </div>
      </div>

      {activeTab === 'features' && (
        <div className="win95-window p-2.5 bg-[#c0c0c0] space-y-2">
          {/* Search Toolbar */}
          <div className="flex flex-col sm:flex-row items-center justify-between gap-2">
            <div className="flex items-center gap-2 w-full sm:w-auto">
              <span className="text-xs font-bold">Search:</span>
              <div className="win95-inset bg-white px-2 py-0.5 w-full sm:w-64">
                <input
                  type="text"
                  placeholder="Feature name or keyword..."
                  value={searchFeature}
                  onChange={(e) => setSearchFeature(e.target.value)}
                  className="w-full text-xs font-pixel bg-transparent focus:outline-none"
                />
              </div>
            </div>

            <div className="flex items-center gap-1.5 text-xs w-full sm:w-auto justify-end">
              <span className="font-bold">Group:</span>
              <select
                value={selectedGroup}
                onChange={(e) => setSelectedGroup(e.target.value)}
                className="win95-btn py-0.5 px-2 text-xs font-pixel font-bold bg-[#c0c0c0] focus:outline-none"
              >
                {groups.map((g) => (
                  <option key={g} value={g}>
                    {g === 'all' ? 'All Groups (63)' : g}
                  </option>
                ))}
              </select>
            </div>
          </div>

          {/* Features Table */}
          <div className="win95-inset bg-white overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs font-pixel">
              <thead>
                <tr className="bg-[#c0c0c0] border-b-2 border-[#808080] text-[11px] font-bold text-black uppercase">
                  <th className="py-1 px-3 border-r border-[#808080]">#</th>
                  <th className="py-1 px-3 border-r border-[#808080]">Feature Column Name</th>
                  <th className="py-1 px-3 border-r border-[#808080]">Group</th>
                  <th className="py-1 px-3 border-r border-[#808080]">Data Type</th>
                  <th className="py-1 px-3">Engineering Purpose & Context</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#dfdfdf] font-mono text-[11px]">
                {filteredFeatures.map((feat, idx) => (
                  <tr key={feat.name} className={idx % 2 === 0 ? 'bg-white hover:bg-[#e0e8f5]' : 'bg-[#f7f7f7] hover:bg-[#e0e8f5]'}>
                    <td className="py-1 px-3 border-r border-[#eee] text-[#666] font-sans">{idx + 1}</td>
                    <td className="py-1 px-3 border-r border-[#eee] font-bold text-black">{feat.name}</td>
                    <td className="py-1 px-3 border-r border-[#eee] font-pixel">
                      <span className="bg-[#dfdfdf] px-1.5 py-0.2 border border-t-[#808080] border-l-[#808080] border-b-white border-r-white text-[10px]">
                        {feat.group}
                      </span>
                    </td>
                    <td className="py-1 px-3 border-r border-[#eee] text-[#555]">{feat.type}</td>
                    <td className="py-1 px-3 font-pixel text-[#333]">{feat.desc}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {activeTab === 'excluded' && (
        <div className="win95-window p-2.5 bg-[#c0c0c0] space-y-2">
          <div className="font-bold text-xs text-black pb-1 border-b border-[#808080]">
            DELIBERATE ZERO-LEAKAGE EXCLUSIONS (20 COLUMNS ISOLATED)
          </div>

          <div className="win95-inset bg-white overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs font-pixel">
              <thead>
                <tr className="bg-[#c0c0c0] border-b-2 border-[#808080] text-[11px] font-bold text-black uppercase">
                  <th className="py-1 px-3 border-r border-[#808080]">Excluded Feature</th>
                  <th className="py-1 px-3 border-r border-[#808080]">Category</th>
                  <th className="py-1 px-3">Technical Rationale for Drop</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#dfdfdf] font-mono text-[11px]">
                {EXCLUDED_FEATURES.map((item, idx) => (
                  <tr key={item.name} className={idx % 2 === 0 ? 'bg-white' : 'bg-[#f7f7f7]'}>
                    <td className="py-1.5 px-3 border-r border-[#eee] font-bold text-red-800">{item.name}</td>
                    <td className="py-1.5 px-3 border-r border-[#eee]">
                      <span className={`px-1.5 py-0.2 text-[10px] font-bold border border-black ${
                        item.category === 'Identifier' ? 'bg-[#ffcccc] text-red-900' : 'bg-[#dfdfdf] text-black'
                      }`}>
                        {item.category}
                      </span>
                    </td>
                    <td className="py-1.5 px-3 font-pixel text-[#333]">{item.reason}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {activeTab === 'splits' && (
        <div className="win95-window p-2.5 bg-[#c0c0c0] space-y-3">
          <div className="font-bold text-xs text-black pb-1 border-b border-[#808080]">
            STRATIFIED DATASET SPLIT PROPORTIONS (70% / 15% / 15%)
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-2">
            <div className="bg-[#dfdfdf] p-2 border-2 border-t-[#808080] border-l-[#808080] border-b-white border-r-white">
              <span className="font-bold text-xs text-black">Train Split (70%)</span>
              <div className="minesweeper-led text-base mt-1 text-[#00ff00]">438,674</div>
              <div className="text-[10px] text-[#555] mt-0.5">Strictly for parameter fitting</div>
            </div>

            <div className="bg-[#dfdfdf] p-2 border-2 border-t-[#808080] border-l-[#808080] border-b-white border-r-white">
              <span className="font-bold text-xs text-black">Val Split (15%)</span>
              <div className="minesweeper-led text-base mt-1 text-[#0000ff]">94,002</div>
              <div className="text-[10px] text-[#555] mt-0.5">Hyperparameter tuning</div>
            </div>

            <div className="bg-[#dfdfdf] p-2 border-2 border-t-[#808080] border-l-[#808080] border-b-white border-r-white">
              <span className="font-bold text-xs text-black">Test Split (15%)</span>
              <div className="minesweeper-led text-base mt-1 text-[#ff8080]">94,002</div>
              <div className="text-[10px] text-[#555] mt-0.5">Held-out benchmark reporting</div>
            </div>
          </div>

          <div className="win95-inset bg-white overflow-x-auto p-1">
            <table className="w-full text-left border-collapse text-xs font-mono">
              <thead>
                <tr className="bg-[#c0c0c0] text-black font-pixel font-bold uppercase text-[10px]">
                  <th className="py-1 px-3 border-r border-[#808080]">Class Name</th>
                  <th className="py-1 px-3 border-r border-[#808080]">Training Flows (70%)</th>
                  <th className="py-1 px-3 border-r border-[#808080]">Testing Flows (15%)</th>
                  <th className="py-1 px-3 text-right">Class Ratio</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#dfdfdf]">
                {DATASET_INFO.verifiedClasses.map((cls) => (
                  <tr key={cls.name}>
                    <td className="py-1.5 px-3 border-r border-[#eee] font-bold text-black font-pixel">{cls.name}</td>
                    <td className="py-1.5 px-3 border-r border-[#eee]">{cls.trainCount.toLocaleString()}</td>
                    <td className="py-1.5 px-3 border-r border-[#eee]">{cls.testCount.toLocaleString()}</td>
                    <td className="py-1.5 px-3 text-right font-bold text-[#008000]">{cls.trainPercent}%</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
