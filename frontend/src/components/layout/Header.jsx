import React, { useState, useEffect } from 'react';
import { useApp } from '../../context/AppContext';
import { BINARY_BENCHMARKS } from '../../data/projectMetrics';
import RetroIcon from '../common/RetroIcon';
import Win95Button from '../common/Win95Button';

export default function Header({ isSidebarOpen, setIsSidebarOpen }) {
  const {
    activePage,
    activeModelId,
    setActiveModelId,
    taskMode,
    setTaskMode,
    isLiveTelemetryRunning,
    setIsLiveTelemetryRunning,
    backendStatus,
    activeModel,
    wallpaper,
    setWallpaper,
    setIsMinesweeperOpen,
    setIsVirusAlertOpen
  } = useApp();

  const [currentTime, setCurrentTime] = useState('');

  useEffect(() => {
    const updateTime = () => {
      const now = new Date();
      setCurrentTime(now.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' }));
    };
    updateTime();
    const interval = setInterval(updateTime, 1000);
    return () => clearInterval(interval);
  }, []);

  const pageNames = {
    dashboard: 'Dashboard.exe - Security Operations Center',
    live_network: 'Live_Network.exe - Real-Time Sniffer & ML Monitor',
    traffic: 'Traffic_Analysis.exe - Protocol & Flow Analyzer',
    threats: 'Threat_Detection.exe - Real-Time Intrusion Monitor',
    models: 'ML_Models.dll - Architecture Inspector',
    performance: 'Performance.xls - Empirical Benchmark Matrix',
    confusion: 'Confusion_Matrix.sys - Heatmap Diagnostic',
    dataset: 'Dataset_Explorer.db - CIC IoT-DIAD 2024 (63 Features)',
    prediction: 'Prediction_Lab.exe - Flow Inference & CSV Lab',
    settings: 'Settings.cpl - System Configuration & Themes'
  };

  return (
    <div className="win95-window mb-3 shadow-lg">
      {/* Top Windows 95 Title Bar */}
      <div className="win95-titlebar flex items-center justify-between">
        <div className="flex items-center gap-2 truncate">
          <RetroIcon name="win-flag" size={15} />
          <span className="font-bold tracking-wide truncate">
            CampusGuard 98 — [{pageNames[activePage] || 'Intrusion Detection'}]
          </span>
        </div>

        <div className="flex items-center gap-1 shrink-0">
          <button className="win95-window-btn" title="Minimize">_</button>
          <button className="win95-window-btn" title="Maximize">□</button>
          <button
            className="win95-window-btn"
            title="Close"
            onClick={() => alert('CampusGuard 98 is actively safeguarding campus telemetry.')}
          >
            ✕
          </button>
        </div>
      </div>

      {/* Classic Menu Bar Strip */}
      <div className="bg-[#c0c0c0] border-b border-[#808080] px-2 py-0.5 flex items-center justify-between text-xs font-pixel">
        <div className="flex items-center gap-3">
          <button
            onClick={() => setIsSidebarOpen(!isSidebarOpen)}
            className="md:hidden win95-btn py-0.5 px-2 text-[11px]"
          >
            Programs ☰
          </button>
          <span className="hover:bg-[#000080] hover:text-white px-1.5 py-0.5 cursor-pointer">File</span>
          <span className="hover:bg-[#000080] hover:text-white px-1.5 py-0.5 cursor-pointer">Edit</span>
          <span className="hover:bg-[#000080] hover:text-white px-1.5 py-0.5 cursor-pointer">View</span>
          <span
            onClick={() => setIsMinesweeperOpen(true)}
            className="hover:bg-[#000080] hover:text-white px-1.5 py-0.5 cursor-pointer font-bold text-[#000080] hover:text-white"
          >
            💣 Minesweeper
          </span>
          <span
            onClick={() => setIsVirusAlertOpen(true)}
            className="hover:bg-[#000080] hover:text-white px-1.5 py-0.5 cursor-pointer font-bold text-red-700 hover:text-white"
          >
            ⚠️ Threat Simulation
          </span>
        </div>

        <div className="text-[11px] font-mono text-[#444] hidden md:block">
          CIC IoT-DIAD 2024 • 94,002 Empirical Test Flows
        </div>
      </div>

      {/* Retro 3D Toolbar Strip (Matching Image 1 & 3 Button Styles) */}
      <div className="p-2 bg-[#c0c0c0] flex flex-wrap items-center justify-between gap-2 border-b border-[#ffffff]">
        {/* Left: Action Buttons */}
        <div className="flex flex-wrap items-center gap-2">
          {/* Stream Toggle Button with Image 3 Media Icons */}
          <Win95Button
            onClick={() => setIsLiveTelemetryRunning(!isLiveTelemetryRunning)}
            isPressed={isLiveTelemetryRunning}
            title="Toggle Live Telemetry Stream"
            className="font-bold"
          >
            {isLiveTelemetryRunning ? (
              <>
                <RetroIcon name="media-stop" size={10} />
                <span>STOP STREAM</span>
              </>
            ) : (
              <>
                <RetroIcon name="media-play" size={10} />
                <span>START STREAM</span>
              </>
            )}
          </Win95Button>

          {/* Mode Selector */}
          <div className="inline-flex border border-t-[#808080] border-l-[#808080] border-b-white border-r-white bg-[#dfdfdf] p-0.5">
            <button
              onClick={() => setTaskMode('multiclass')}
              className={`px-2 py-0.5 text-xs font-pixel font-bold ${
                taskMode === 'multiclass'
                  ? 'bg-[#000080] text-white shadow-inner'
                  : 'text-black hover:bg-[#c0c0c0]'
              }`}
            >
              5-Class Multi
            </button>
            <button
              onClick={() => setTaskMode('binary')}
              className={`px-2 py-0.5 text-xs font-pixel font-bold ${
                taskMode === 'binary'
                  ? 'bg-[#000080] text-white shadow-inner'
                  : 'text-black hover:bg-[#c0c0c0]'
              }`}
            >
              Binary (2-Class)
            </button>
          </div>

          {/* Model Selector Dropdown */}
          <div className="flex items-center gap-1 font-pixel text-xs">
            <span className="font-bold">Model:</span>
            <select
              value={activeModelId}
              onChange={(e) => setActiveModelId(e.target.value)}
              className="win95-btn py-0.5 px-2 text-xs font-pixel font-bold bg-[#c0c0c0] focus:outline-none cursor-pointer"
            >
              {BINARY_BENCHMARKS.map((m) => (
                <option key={m.id} value={m.id} className="bg-[#c0c0c0] text-black">
                  {m.name} ({m.accuracy}%)
                </option>
              ))}
            </select>
          </div>

          {/* Wallpaper Theme Selector (Bliss Grass vs Teal vs Navy - Image 4) */}
          <div className="flex items-center gap-1 font-pixel text-xs pl-1">
            <span className="font-bold">Theme:</span>
            <select
              value={wallpaper}
              onChange={(e) => setWallpaper(e.target.value)}
              className="win95-btn py-0.5 px-2 text-xs font-pixel font-bold bg-[#c0c0c0] focus:outline-none cursor-pointer"
            >
              <option value="bliss">Bliss Grass & Sky (Image 4)</option>
              <option value="teal">Windows 95 Teal (#008080)</option>
              <option value="navy">Windows 98 Navy (#000080)</option>
              <option value="terminal">SOC Cyber Terminal</option>
            </select>
          </div>
        </div>

        {/* Right: Minesweeper-Style Latency & LED Indicators */}
        <div className="flex items-center gap-3">
          {/* Latency Digital Box */}
          <div className="flex items-center gap-1">
            <span className="text-[10px] font-pixel font-bold text-[#333]">LATENCY:</span>
            <div className="minesweeper-led text-xs">
              {String(activeModel.latencyUs).padStart(5, '0')} µs
            </div>
          </div>

          {/* Network Blinking LED */}
          <div className="flex items-center gap-1 bg-[#dfdfdf] px-2 py-1 border border-t-[#808080] border-l-[#808080] border-b-white border-r-white text-xs font-pixel">
            <span className={`w-2.5 h-2.5 rounded-full inline-block border border-black ${
              isLiveTelemetryRunning ? 'bg-[#00ff00] animate-pulse' : 'bg-[#808080]'
            }`} />
            <span className="font-bold">{backendStatus === 'connected' ? 'API LIVE' : 'DEMO PCAP'}</span>
          </div>
        </div>
      </div>
    </div>
  );
}
