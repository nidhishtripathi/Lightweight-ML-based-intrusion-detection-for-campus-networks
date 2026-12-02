import React, { useState } from 'react';
import { useApp } from '../../context/AppContext';
import RetroIcon from '../common/RetroIcon';

const PROGRAMS = [
  { id: 'dashboard', label: 'Dashboard.exe', desc: 'Security Overview', icon: 'computer', badge: 'SYS' },
  { id: 'live_network', label: 'Live_Network.exe', desc: 'Real-Time Sniffer & ML', icon: 'network', badge: 'LIVE' },
  { id: 'traffic', label: 'Traffic_Analysis.exe', desc: 'Flow Protocol Stats', icon: 'linegraph', badge: 'NET' },
  { id: 'threats', label: 'Threat_Detection.exe', desc: 'Active Incidents', icon: 'warning-triangle', badge: 'ALRT' },
  { id: 'models', label: 'ML_Models.dll', desc: 'Tree & SVM Specs', icon: 'cd-rom', badge: 'LIB' },
  { id: 'performance', label: 'Performance.xls', desc: 'Empirical Metrics', icon: 'barchart-3d', badge: 'DAT' },
  { id: 'confusion', label: 'Confusion_Matrix.sys', desc: '2x2 & 5x5 Heatmaps', icon: 'linegraph', badge: 'SYS' },
  { id: 'dataset', label: 'Dataset_Explorer.db', desc: '63 Features & Splits', icon: 'folder', badge: 'DB' },
  { id: 'prediction', label: 'Prediction_Lab.exe', desc: 'CSV & Flow Inference', icon: 'floppy', badge: 'APP' },
  { id: 'settings', label: 'Settings.cpl', desc: 'Control Panel & Themes', icon: 'paint', badge: 'CPL' }
];

export default function Sidebar() {
  const {
    activePage,
    setActivePage,
    activeModel,
    backendStatus,
    sessionStats
  } = useApp();

  const [isMinimized, setIsMinimized] = useState(false);

  return (
    <div className="win95-window w-full mb-3 shadow-lg font-pixel text-xs">
      {/* Title Bar */}
      <div className="win95-titlebar flex items-center justify-between">
        <div className="flex items-center gap-1.5 truncate">
          <RetroIcon name="win-flag" size={15} />
          <span className="truncate font-bold tracking-wide">
            C:\CAMPUS_GUARD\PROGRAMS — Program Explorer [10 Objects]
          </span>
        </div>
        <div className="flex items-center gap-1 shrink-0">
          <button
            onClick={() => setIsMinimized(!isMinimized)}
            className="win95-window-btn"
            title={isMinimized ? "Restore" : "Minimize"}
          >
            {isMinimized ? '□' : '_'}
          </button>
          <button
            onClick={() => setIsMinimized(false)}
            className="win95-window-btn"
            title="Maximize"
          >
            □
          </button>
          <button
            onClick={() => setIsMinimized(!isMinimized)}
            className="win95-window-btn"
            title="Toggle View"
          >
            ✕
          </button>
        </div>
      </div>

      {!isMinimized && (
        <div className="p-1 bg-[#c0c0c0] space-y-1">
          {/* Classic Menu Bar Strip */}
          <div className="flex items-center justify-between px-2 py-0.5 border-b border-t-white border-b-[#808080] bg-[#c0c0c0] text-black">
            <div className="flex items-center gap-3">
              <span className="hover:bg-[#000080] hover:text-white px-1.5 py-0.5 cursor-pointer">File</span>
              <span className="hover:bg-[#000080] hover:text-white px-1.5 py-0.5 cursor-pointer">Edit</span>
              <span className="hover:bg-[#000080] hover:text-white px-1.5 py-0.5 cursor-pointer">View</span>
              <span className="hover:bg-[#000080] hover:text-white px-1.5 py-0.5 cursor-pointer">Help</span>
            </div>
            <div className="text-[11px] font-mono text-[#444] hidden sm:block">
              10 Object(s) [63 Features] • MS-DOS 7.1
            </div>
          </div>

          {/* Programs Grid (Placed Vertically on Top Side) */}
          <div className="win95-inset bg-white p-2.5">
            <div className="grid grid-cols-2 sm:grid-cols-3 md:grid-cols-5 gap-2">
              {PROGRAMS.map((prog) => {
                const isActive = activePage === prog.id;
                return (
                  <button
                    key={prog.id}
                    onClick={() => setActivePage(prog.id)}
                    className={`text-left p-2 border transition-none flex items-center justify-between gap-2 shadow-xs ${
                      isActive
                        ? 'bg-[#000080] text-white border-white shadow-inner'
                        : 'bg-[#dfdfdf] hover:bg-[#eaeaea] text-black border-t-white border-l-white border-b-[#808080] border-r-[#808080]'
                    }`}
                  >
                    <div className="flex items-center gap-2 truncate">
                      <div
                        className={`w-7 h-7 flex items-center justify-center shrink-0 border ${
                          isActive
                            ? 'bg-[#000080] border-white text-white'
                            : 'bg-[#c0c0c0] border-t-white border-l-white border-b-black border-r-black text-black'
                        }`}
                      >
                        <RetroIcon name={prog.icon} size={18} />
                      </div>
                      <div className="truncate">
                        <div className="font-bold leading-tight truncate text-[13px]">
                          {prog.label}
                        </div>
                        <div className={`text-[11px] leading-tight truncate mt-0.5 ${isActive ? 'text-[#add8e6]' : 'text-[#555]'}`}>
                          {prog.desc}
                        </div>
                      </div>
                    </div>
                    <span
                      className={`text-[10px] font-bold px-1.5 py-0.5 shrink-0 border font-mono ${
                        isActive
                          ? 'bg-black text-white border-white'
                          : 'bg-[#c0c0c0] text-[#111] border-t-white border-l-white border-b-black border-r-black'
                      }`}
                    >
                      {prog.badge}
                    </span>
                  </button>
                );
              })}
            </div>
          </div>

          {/* Bottom Information Strip (From Sidebar Screenshot) */}
          <div className="px-2 py-1 bg-[#c0c0c0] border border-t-[#808080] border-l-[#808080] border-b-white border-r-white flex flex-wrap items-center justify-between gap-2 text-xs">
            <div className="flex items-center gap-3">
              <span className="font-bold flex items-center gap-1 text-[#000080]">
                <span className="w-2 h-2 bg-green-500 inline-block border border-black animate-ping" />
                ENGINE: {activeModel.name}
              </span>
              <span className="font-mono text-[11px] font-bold bg-black text-[#00ff66] px-1.5 py-0.2 border border-[#808080]">
                {activeModel.latencyUs} µs
              </span>
            </div>

            <div className="flex items-center gap-3">
              <div className="flex items-center gap-1.5 bg-black px-2 py-0.5 border border-[#808080]">
                <span className="text-[10px] text-[#aaa]">THREAT GAUGE:</span>
                <span className="minesweeper-led text-xs">
                  {String(sessionStats.blockedThreats).padStart(4, '0')}
                </span>
              </div>

              <div className="flex items-center gap-1 text-[11px] text-[#333]">
                <span className={`w-2 h-2 rounded-full inline-block ${backendStatus === 'connected' ? 'bg-green-600' : 'bg-amber-600'}`} />
                <span className="font-bold">{backendStatus === 'connected' ? 'ONLINE' : 'LOCAL DISK'}</span>
                <span className="text-[#666]">| CAMPUS_LAN: 100Mbps</span>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
