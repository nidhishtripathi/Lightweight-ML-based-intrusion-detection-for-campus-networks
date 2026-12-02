import React, { useState, useEffect } from 'react';
import { useApp } from '../../context/AppContext';
import RetroIcon from '../common/RetroIcon';

const MENU_ITEMS = [
  { id: 'dashboard', label: 'Dashboard.exe', icon: 'computer' },
  { id: 'live_network', label: 'Live_Network.exe', icon: 'network' },
  { id: 'traffic', label: 'Traffic_Analysis.exe', icon: 'linegraph' },
  { id: 'threats', label: 'Threat_Detection.exe', icon: 'warning-triangle' },
  { id: 'models', label: 'ML_Models.dll', icon: 'cd-rom' },
  { id: 'performance', label: 'Performance.xls', icon: 'barchart-3d' },
  { id: 'confusion', label: 'Confusion_Matrix.sys', icon: 'linegraph' },
  { id: 'dataset', label: 'Dataset_Explorer.db', icon: 'folder' },
  { id: 'prediction', label: 'Prediction_Lab.exe', icon: 'floppy' },
  { id: 'settings', label: 'Settings.cpl', icon: 'paint' }
];

export default function Taskbar() {
  const {
    activePage,
    setActivePage,
    isLiveTelemetryRunning,
    setIsLiveTelemetryRunning
  } = useApp();
  const [isStartOpen, setIsStartOpen] = useState(false);
  const [clockTime, setClockTime] = useState('');

  useEffect(() => {
    const updateTime = () => {
      const now = new Date();
      setClockTime(now.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }));
    };
    updateTime();
    const interval = setInterval(updateTime, 1000);
    return () => clearInterval(interval);
  }, []);

  return (
    <>
      {/* Start Menu Popup */}
      {isStartOpen && (
        <div
          className="fixed bottom-9 left-1 z-50 win95-window flex shadow-2xl font-pixel text-xs animate-in fade-in zoom-in-95 duration-100"
          style={{ width: '270px' }}
        >
          {/* Vertical Blue Brand Strip */}
          <div className="bg-gradient-to-t from-[#000080] via-[#1084d0] to-[#000080] w-8 flex flex-col justify-end p-1 text-white font-bold text-sm tracking-wider select-none">
            <span
              style={{
                writingMode: 'vertical-rl',
                transform: 'rotate(180deg)'
              }}
              className="text-white font-black"
            >
              CAMPUS<span className="text-cyan-300">98</span>
            </span>
          </div>

          {/* Start Menu Options */}
          <div className="flex-1 p-1 bg-[#c0c0c0] space-y-0.5">
            <div className="text-[10px] text-[#555] px-2 py-0.5 font-bold uppercase border-b border-[#808080] flex justify-between">
              <span>Campus Defense Suite</span>
              <span className="text-[#000080]">v1.0</span>
            </div>

            {MENU_ITEMS.map((item) => (
              <button
                key={item.id}
                onClick={() => {
                  setActivePage(item.id);
                  setIsStartOpen(false);
                }}
                className="w-full text-left flex items-center gap-2.5 px-2 py-1.5 hover:bg-[#000080] hover:text-white transition-none"
              >
                <div className="w-4 h-4 flex items-center justify-center shrink-0">
                  <RetroIcon name={item.icon} size={15} />
                </div>
                <span className="font-bold truncate">{item.label}</span>
              </button>
            ))}

            <div className="border-t border-[#808080] my-1" />

            <button
              onClick={() => {
                setIsLiveTelemetryRunning(!isLiveTelemetryRunning);
                setIsStartOpen(false);
              }}
              className="w-full text-left flex items-center gap-2.5 px-2 py-1.5 hover:bg-[#000080] hover:text-white transition-none"
            >
              <div className="w-4 h-4 flex items-center justify-center shrink-0">
                <RetroIcon name="media-power" size={14} />
              </div>
              <span className="font-bold">
                {isLiveTelemetryRunning ? 'Halt Telemetry Stream...' : 'Resume Telemetry...'}
              </span>
            </button>
          </div>
        </div>
      )}

      {/* Main Bottom Windows 95 Taskbar */}
      <footer className="fixed bottom-0 left-0 right-0 z-50 win95-taskbar flex items-center justify-between px-1 font-pixel text-xs">
        {/* Left: Start Button & Active Task Tabs */}
        <div className="flex items-center gap-1.5 overflow-x-auto">
          {/* Authentic Win95 Start Button with Windows Flag (Image 4) */}
          <button
            onClick={() => setIsStartOpen(!isStartOpen)}
            className={`win95-btn px-2.5 py-1 font-bold text-xs flex items-center gap-2 ${
              isStartOpen ? 'win95-btn-pressed' : ''
            }`}
          >
            <RetroIcon name="win-flag" size={16} />
            <span className="font-pixel text-[13px] font-bold">Start</span>
          </button>

          {/* Active Running Window Button in Taskbar */}
          <div className="hidden sm:flex items-center gap-1">
            <button className="win95-btn win95-btn-pressed px-3 py-1 font-bold text-xs flex items-center gap-1.5 max-w-[210px] truncate">
              <RetroIcon name="win-flag" size={13} />
              <span className="truncate">{activePage.toUpperCase()}.EXE</span>
            </button>
          </div>
        </div>

        {/* Right: Retro System Tray */}
        <div className="flex items-center gap-2 bg-[#c0c0c0] px-2 py-0.5 border border-t-[#808080] border-l-[#808080] border-b-white border-r-white text-xs">
          <RetroIcon name="network" size={14} className="text-blue-800" />
          <RetroIcon name="smiley" size={14} />
          <div className="h-3.5 w-[1px] bg-[#808080]" />
          <span className="font-mono text-[11px] font-bold text-black">{clockTime}</span>
        </div>
      </footer>
    </>
  );
}
