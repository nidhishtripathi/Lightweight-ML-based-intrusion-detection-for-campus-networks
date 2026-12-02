import React, { useState } from 'react';
import { BINARY_BENCHMARKS } from '../data/projectMetrics';
import { useApp } from '../context/AppContext';
import RetroIcon from '../components/common/RetroIcon';
import Win95Button from '../components/common/Win95Button';

export default function MLModels() {
  const { activeModelId, setActiveModelId } = useApp();
  const [selectedModelTab, setSelectedModelTab] = useState('random_forest');

  const currentModel = BINARY_BENCHMARKS.find((m) => m.id === selectedModelTab) || BINARY_BENCHMARKS[0];

  return (
    <div className="space-y-3 font-pixel">
      {/* Top Header Window */}
      <div className="win95-window shadow">
        <div className="win95-titlebar">
          <div className="flex items-center gap-1.5">
            <RetroIcon name="cd-rom" size={15} />
            <span>ML_MODELS.DLL — Classifier Architecture & Deployment Specs</span>
          </div>
          <button className="win95-window-btn">✕</button>
        </div>

        <div className="p-2.5 bg-[#c0c0c0] flex flex-col md:flex-row md:items-center justify-between gap-2 border-b border-[#ffffff]">
          <div>
            <div className="font-bold text-xs text-black">
              CANDIDATE ALGORITHM BENCHMARK MATRIX
            </div>
            <p className="text-[11px] text-[#444]">
              4 lightweight architectures evaluated on 626,678 CIC IoT-DIAD 2024 flows without data leakage.
            </p>
          </div>
          <span className="minesweeper-led text-xs">ZERO LEAKAGE VERIFIED</span>
        </div>
      </div>

      {/* Model Selection Tabs (Win95 Folder Tab Style) */}
      <div className="flex gap-1 overflow-x-auto pt-1">
        {BINARY_BENCHMARKS.map((m) => {
          const isSelected = selectedModelTab === m.id;
          const isActive = activeModelId === m.id;
          return (
            <button
              key={m.id}
              onClick={() => setSelectedModelTab(m.id)}
              className={`win95-btn py-1.5 px-3 text-xs font-pixel font-bold flex items-center gap-1.5 shrink-0 ${
                isSelected ? 'win95-btn-pressed bg-[#dfdfdf]' : ''
              }`}
            >
              <span>{isActive ? '●' : '○'}</span>
              <span>{m.name}</span>
              <span className="font-mono text-[10px] text-[#000080]">({m.accuracy}%)</span>
            </button>
          );
        })}
      </div>

      {/* Main Model Profile Window */}
      <div className="win95-window p-3 bg-[#c0c0c0] space-y-3 shadow">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-2 border-b border-[#808080]">
          <div>
            <div className="flex items-center gap-2">
              <h3 className="text-base font-bold text-black">{currentModel.name}</h3>
              <span className="text-[10px] bg-[#000080] text-white px-1.5 py-0.5 border border-white font-bold">
                {currentModel.tier}
              </span>
            </div>
            <p className="text-[11px] text-[#444] font-mono mt-0.5">{currentModel.subtitle}</p>
          </div>

          <Win95Button
            isDefault
            onClick={() => setActiveModelId(currentModel.id)}
            className="px-4 py-1 text-xs font-bold"
          >
            {activeModelId === currentModel.id ? 'Active Core Engine (Ok)' : 'Set as Active Core (Ok)'}
          </Win95Button>
        </div>

        {/* 4 Digital Metric Counters */}
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
          <div className="win95-inset bg-[#dfdfdf] p-2 text-center">
            <span className="text-[10px] text-[#555] font-bold block uppercase">Accuracy</span>
            <div className="minesweeper-led text-base mt-1 text-[#00ff00]">
              {currentModel.accuracy}%
            </div>
          </div>

          <div className="win95-inset bg-[#dfdfdf] p-2 text-center">
            <span className="text-[10px] text-[#555] font-bold block uppercase">Attack Recall</span>
            <div className="minesweeper-led text-base mt-1 text-[#ff0000]">
              {currentModel.recall}%
            </div>
          </div>

          <div className="win95-inset bg-[#dfdfdf] p-2 text-center">
            <span className="text-[10px] text-[#555] font-bold block uppercase">False Alarm Rate</span>
            <div className="minesweeper-led text-base mt-1 text-[#ffff00]">
              {currentModel.fpr}%
            </div>
          </div>

          <div className="win95-inset bg-[#dfdfdf] p-2 text-center">
            <span className="text-[10px] text-[#555] font-bold block uppercase">Inference Time</span>
            <div className="minesweeper-led text-base mt-1 text-[#00ffff]">
              {currentModel.latencyUs} µs
            </div>
          </div>
        </div>

        {/* Architecture Details Grid */}
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
          {/* Key Advantages */}
          <div className="win95-inset bg-white p-2.5 space-y-1.5">
            <div className="font-bold text-xs text-[#006400] flex items-center gap-1.5 pb-1 border-b border-[#dfdfdf]">
              <RetroIcon name="media-check" size={12} />
              <span>KEY ARCHITECTURAL STRENGTHS</span>
            </div>
            <ul className="space-y-1 text-black font-sans text-xs">
              {currentModel.pros.map((pro, idx) => (
                <li key={idx} className="flex items-start gap-1.5">
                  <span className="text-green-700 font-bold shrink-0">✔</span>
                  <span>{pro}</span>
                </li>
              ))}
            </ul>
          </div>

          {/* Trade-offs & Limitations */}
          <div className="win95-inset bg-white p-2.5 space-y-1.5">
            <div className="font-bold text-xs text-[#900] flex items-center gap-1.5 pb-1 border-b border-[#dfdfdf]">
              <RetroIcon name="warning-triangle" size={12} />
              <span>HARDWARE TRADE-OFFS & LIMITATIONS</span>
            </div>
            <ul className="space-y-1 text-black font-sans text-xs">
              {currentModel.cons.map((con, idx) => (
                <li key={idx} className="flex items-start gap-1.5">
                  <span className="text-red-600 font-bold shrink-0">✕</span>
                  <span>{con}</span>
                </li>
              ))}
            </ul>
          </div>
        </div>

        {/* Hyperparameters & Disk Footprint */}
        <div className="bg-[#dfdfdf] p-2.5 border border-t-[#808080] border-l-[#808080] border-b-white border-r-white flex flex-col sm:flex-row items-center justify-between gap-2 text-xs font-mono">
          <div className="flex items-center gap-3">
            <span>RAM: <strong className="text-black">{currentModel.memory}</strong></span>
            <span>TRAIN_TIME: <strong className="text-black">{currentModel.trainTime}</strong></span>
            <span>MODEL_SIZE: <strong className="text-black">{currentModel.modelSize}</strong></span>
          </div>

          <div className="text-[10px] text-[#555] font-pixel">
            PIPELINE: RobustScaler + StandardScaler + Leakage-Safe Split
          </div>
        </div>
      </div>
    </div>
  );
}
