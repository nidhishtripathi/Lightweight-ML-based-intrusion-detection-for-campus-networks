import React, { useState } from 'react';
import { useApp } from '../context/AppContext';
import { BINARY_BENCHMARKS } from '../data/projectMetrics';
import RetroIcon from '../components/common/RetroIcon';
import Win95Button from '../components/common/Win95Button';

export default function Settings() {
  const {
    activeModelId,
    setActiveModelId,
    taskMode,
    setTaskMode,
    backendUrl,
    setBackendUrl,
    backendStatus,
    telemetryInterval,
    setTelemetryInterval,
    settings,
    setSettings,
    wallpaper,
    setWallpaper
  } = useApp();

  const [testingConnection, setTestingConnection] = useState(false);
  const [testResult, setTestResult] = useState(null);
  const [saveSuccess, setSaveSuccess] = useState(false);

  const handleTestConnection = async () => {
    setTestingConnection(true);
    setTestResult(null);
    try {
      const res = await fetch(`${backendUrl}/api/health`, {
        method: 'GET',
        signal: AbortSignal.timeout(2000)
      });
      if (res.ok) {
        const data = await res.json();
        setTestResult({
          status: 'success',
          msg: `Connected successfully! (Server: ${data.service || 'FastAPI'}, Models: ${data.models_loaded || 6})`
        });
      } else {
        setTestResult({
          status: 'error',
          msg: `HTTP ${res.status}: Backend responded with error.`
        });
      }
    } catch (err) {
      setTestResult({
        status: 'error',
        msg: `Cannot reach backend at ${backendUrl}. Ensure FastAPI is running on port 8000.`
      });
    }
    setTestingConnection(false);
  };

  const handleSaveSettings = () => {
    setSaveSuccess(true);
    setTimeout(() => setSaveSuccess(false), 2500);
  };

  return (
    <div className="space-y-3 font-pixel max-w-4xl">
      {/* Header Window */}
      <div className="win95-window shadow">
        <div className="win95-titlebar">
          <div className="flex items-center gap-1.5">
            <RetroIcon name="paint" size={15} />
            <span>SETTINGS.CPL — Control Panel, Visual Themes & API</span>
          </div>
          <button className="win95-window-btn">✕</button>
        </div>

        <div className="p-2.5 bg-[#c0c0c0] flex items-center justify-between border-b border-[#ffffff]">
          <div>
            <div className="font-bold text-xs text-black">SYSTEM PREFERENCES & DESKTOP STYLING</div>
            <p className="text-[11px] text-[#444]">
              Configure Windows 95/98 desktop backgrounds, ML scoring engines, alert thresholds, and FastAPI connection.
            </p>
          </div>
        </div>
      </div>

      {saveSuccess && (
        <div className="p-2 bg-[#ffffcc] border border-black text-xs font-pixel flex items-center gap-2">
          <RetroIcon name="media-check" size={12} />
          <span className="font-bold">System preferences updated and committed to Windows registry.</span>
        </div>
      )}

      {/* Desktop Visual Themes Box (Matching Image 4) */}
      <div className="win95-window p-3 bg-[#c0c0c0] space-y-3 shadow">
        <div className="font-bold text-xs text-black pb-1 border-b border-[#808080] flex items-center gap-1.5">
          <RetroIcon name="paint" size={14} />
          <span>DISPLAY PROPERTIES & RETRO DESKTOP WALLPAPER (IMAGE 4)</span>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-4 gap-2 text-xs">
          {[
            { id: 'bliss', name: 'Bliss Grass & Sky', desc: 'Meadow with clouds & bubbles (Image 4)', color: 'bg-[#5ba4e5]' },
            { id: 'teal', name: 'Windows 95 Teal', desc: 'Authentic #008080 solid desktop', color: 'bg-[#008080]' },
            { id: 'navy', name: 'Windows 98 Navy', desc: 'Classic #000080 cobalt blue', color: 'bg-[#000080]' },
            { id: 'terminal', name: 'SOC Cyber Grid', desc: 'Midnight phosphor green matrix', color: 'bg-[#001108]' }
          ].map((theme) => (
            <button
              key={theme.id}
              onClick={() => setWallpaper(theme.id)}
              className={`win95-btn p-2 text-left flex flex-col justify-between h-24 ${
                wallpaper === theme.id ? 'win95-btn-pressed bg-[#dfdfdf]' : ''
              }`}
            >
              <div>
                <div className="flex items-center gap-1.5 mb-1">
                  <span className={`w-3 h-3 ${theme.color} border border-black inline-block`} />
                  <span className="font-bold text-xs">{theme.name}</span>
                </div>
                <div className="text-[10px] text-[#555] line-clamp-2">{theme.desc}</div>
              </div>
              {wallpaper === theme.id && (
                <span className="text-[9px] bg-[#000080] text-white px-1 py-0.2 self-end font-bold">
                  ACTIVE
                </span>
              )}
            </button>
          ))}
        </div>
      </div>

      {/* Model Scoring Settings Box */}
      <div className="win95-window p-3 bg-[#c0c0c0] space-y-3 shadow">
        <div className="font-bold text-xs text-black pb-1 border-b border-[#808080] flex items-center gap-1.5">
          <RetroIcon name="cd-rom" size={14} />
          <span>MACHINE LEARNING CLASSIFICATION OPTIONS</span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
          {/* Classification Mode Toggle */}
          <div className="space-y-1">
            <span className="font-bold block">Detection Mode:</span>
            <div className="space-y-1">
              <label className="flex items-center gap-2 cursor-pointer">
                <input
                  type="radio"
                  name="taskMode"
                  checked={taskMode === 'multiclass'}
                  onChange={() => setTaskMode('multiclass')}
                  className="accent-[#000080]"
                />
                <span>5-Class Multiclass (Benign, DDoS, DoS, Spoofing, Brute Force)</span>
              </label>
              <label className="flex items-center gap-2 cursor-pointer">
                <input
                  type="radio"
                  name="taskMode"
                  checked={taskMode === 'binary'}
                  onChange={() => setTaskMode('binary')}
                  className="accent-[#000080]"
                />
                <span>Binary Classification (Benign vs Attack)</span>
              </label>
            </div>
          </div>

          {/* Default Engine */}
          <div className="space-y-1">
            <span className="font-bold block">Primary Inference Engine:</span>
            <select
              value={activeModelId}
              onChange={(e) => setActiveModelId(e.target.value)}
              className="win95-btn w-full text-xs font-pixel font-bold bg-[#c0c0c0] focus:outline-none"
            >
              {BINARY_BENCHMARKS.map((m) => (
                <option key={m.id} value={m.id}>
                  {m.name} — Acc: {m.accuracy}%, Recall: {m.recall}%, Latency: {m.latencyUs} µs
                </option>
              ))}
            </select>
            <span className="text-[10px] text-[#555] block">
              Random Forest provides highest accuracy (93.74%), Decision Tree provides ultra-low latency (0.28 µs).
            </span>
          </div>
        </div>

        {/* Telemetry Stream Frequency */}
        <div className="pt-2 border-t border-[#808080] space-y-1 text-xs">
          <span className="font-bold block">Live Telemetry Packet Interval:</span>
          <div className="flex items-center gap-3">
            <input
              type="range"
              min="1000"
              max="10000"
              step="500"
              value={telemetryInterval}
              onChange={(e) => setTelemetryInterval(parseInt(e.target.value))}
              className="w-48 accent-[#000080]"
            />
            <span className="minesweeper-led text-xs">
              {(telemetryInterval / 1000).toFixed(1)}s
            </span>
          </div>
        </div>
      </div>

      {/* FastAPI Service Configuration */}
      <div className="win95-window p-3 bg-[#c0c0c0] space-y-3 shadow">
        <div className="font-bold text-xs text-black pb-1 border-b border-[#808080] flex items-center gap-1.5">
          <RetroIcon name="network" size={14} />
          <span>FASTAPI REST API INTEGRATION</span>
        </div>

        <div className="space-y-2 text-xs">
          <div>
            <span className="font-bold block mb-1">Backend Host URL:</span>
            <div className="flex flex-col sm:flex-row gap-2">
              <div className="win95-inset bg-white px-2 py-1 flex-1 font-mono">
                <input
                  type="text"
                  value={backendUrl}
                  onChange={(e) => setBackendUrl(e.target.value)}
                  className="w-full text-xs font-mono bg-transparent focus:outline-none"
                />
              </div>
              <Win95Button
                onClick={handleTestConnection}
                disabled={testingConnection}
                className="py-1 px-4 text-xs font-bold"
              >
                {testingConnection ? 'Testing...' : 'Test Connection'}
              </Win95Button>
            </div>
          </div>

          {testResult && (
            <div className={`p-2 border border-black text-xs ${
              testResult.status === 'success' ? 'bg-[#e6ffe6] text-[#006400]' : 'bg-[#ffe6e6] text-[#900]'
            }`}>
              {testResult.msg}
            </div>
          )}

          <div className="p-2 bg-[#dfdfdf] border border-t-[#808080] border-l-[#808080] border-b-white border-r-white text-[11px] text-[#333]">
            <span className="font-bold">STATUS: </span>
            <span className="font-bold font-mono">
              {backendStatus === 'connected' ? 'CONNECTED (FastAPI Online)' : 'OFFLINE (Authentic Test PCAP)'}
            </span>
          </div>
        </div>
      </div>

      {/* Action Buttons (Image 1 Style: Yes, Cancel, Ok, No) */}
      <div className="flex justify-end gap-2 pt-1">
        <Win95Button
          isDefault
          onClick={handleSaveSettings}
          className="px-6 py-1.5 font-bold text-xs"
        >
          Ok
        </Win95Button>
        <Win95Button
          onClick={() => alert('Settings changes cancelled.')}
          className="px-6 py-1.5 font-bold text-xs"
        >
          Cancel
        </Win95Button>
        <Win95Button
          onClick={handleSaveSettings}
          className="px-6 py-1.5 font-bold text-xs"
        >
          Apply
        </Win95Button>
      </div>
    </div>
  );
}
