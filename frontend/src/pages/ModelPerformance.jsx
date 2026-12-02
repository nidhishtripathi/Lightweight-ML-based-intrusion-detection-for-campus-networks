import React, { useState } from 'react';
import { useApp } from '../context/AppContext';
import { BINARY_BENCHMARKS, MULTICLASS_BENCHMARKS } from '../data/projectMetrics';
import RetroIcon from '../components/common/RetroIcon';
import Win95Button from '../components/common/Win95Button';
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip as RechartsTooltip,
  ResponsiveContainer,
  Legend
} from 'recharts';

export default function ModelPerformance() {
  const { setActivePage } = useApp();
  const [metricView, setMetricView] = useState('binary');

  const comparisonData = BINARY_BENCHMARKS.map((m) => ({
    name: m.name.split(' ')[0],
    accuracy: m.accuracy,
    precision: m.precision,
    recall: m.recall,
    macroF1: (m.macroF1 * 100).toFixed(1),
    fpr: m.fpr,
    latency: m.latencyUs
  }));

  const latencyComparison = BINARY_BENCHMARKS.map((m) => ({
    name: m.name.split(' ')[0],
    latency: m.latencyUs,
    throughput: Math.round(m.throughput / 1000)
  }));

  return (
    <div className="space-y-3 font-pixel">
      {/* Header Window */}
      <div className="win95-window">
        <div className="win95-titlebar">
          <div className="flex items-center gap-1.5">
            <RetroIcon name="barchart-3d" size={15} />
            <span>PERFORMANCE.XLS — Empirical Evaluation Benchmark Matrix</span>
          </div>
          <button className="win95-window-btn">✕</button>
        </div>

        <div className="p-2.5 bg-[#c0c0c0] flex flex-col md:flex-row md:items-center justify-between gap-2 border-b border-[#ffffff]">
          <div>
            <div className="font-bold text-xs text-black">
              BENCHMARK EVALUATION (94,002 HELD-OUT TEST FLOWS)
            </div>
            <p className="text-[11px] text-[#444]">
              Accurately measured using training-fitted scaling pipelines and ground truth test splits.
            </p>
          </div>

          <div className="flex items-center gap-2">
            <Win95Button
              onClick={() => setMetricView('binary')}
              isPressed={metricView === 'binary'}
              className="py-1 px-3 text-xs font-bold"
            >
              Binary Benchmarks
            </Win95Button>
            <Win95Button
              onClick={() => setMetricView('multiclass')}
              isPressed={metricView === 'multiclass'}
              className="py-1 px-3 text-xs font-bold"
            >
              5-Class Multiclass
            </Win95Button>
            <Win95Button
              onClick={() => setActivePage('confusion')}
              className="py-1 px-3 text-xs font-bold text-[#000080]"
              title="Open Confusion_Matrix.sys Heatmaps"
            >
              <span>Confusion Matrix ➔</span>
            </Win95Button>
          </div>
        </div>
      </div>

      {/* Main Excel-Style Data Grid Window */}
      <div className="win95-window">
        <div className="win95-titlebar">
          <span>{metricView === 'binary' ? 'SHEET1: Binary_Classification_Metrics.csv' : 'SHEET2: Multiclass_Classification_Metrics.csv'}</span>
          <span className="text-[10px]">N = 94,002 ROWS</span>
        </div>

        <div className="p-2 bg-[#c0c0c0]">
          <div className="win95-inset bg-white overflow-x-auto">
            {metricView === 'binary' ? (
              <table className="w-full text-left border-collapse text-xs font-pixel">
                <thead>
                  <tr className="bg-[#c0c0c0] border-b-2 border-[#808080] text-[11px] font-bold text-black uppercase">
                    <th className="py-1 px-3 border-r border-[#808080]">Model Architecture</th>
                    <th className="py-1 px-3 border-r border-[#808080] text-center">Accuracy</th>
                    <th className="py-1 px-3 border-r border-[#808080] text-center">Precision</th>
                    <th className="py-1 px-3 border-r border-[#808080] text-center">Recall (DR)</th>
                    <th className="py-1 px-3 border-r border-[#808080] text-center">Specificity</th>
                    <th className="py-1 px-3 border-r border-[#808080] text-center">FPR</th>
                    <th className="py-1 px-3 border-r border-[#808080] text-center">FNR</th>
                    <th className="py-1 px-3 border-r border-[#808080] text-center">Macro F1</th>
                    <th className="py-1 px-3 border-r border-[#808080] text-center">Latency</th>
                    <th className="py-1 px-3 text-right">Throughput</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#dfdfdf] font-mono text-[11px]">
                  {BINARY_BENCHMARKS.map((m, idx) => (
                    <tr key={m.id} className={idx % 2 === 0 ? 'bg-white hover:bg-[#e0e8f5]' : 'bg-[#f7f7f7] hover:bg-[#e0e8f5]'}>
                      <td className="py-1.5 px-3 border-r border-[#eee] font-bold text-black font-pixel">
                        {m.name}
                        <span className="block text-[9px] text-[#666] font-sans font-normal">{m.tier}</span>
                      </td>
                      <td className="py-1.5 px-3 border-r border-[#eee] text-center font-bold text-[#008000]">{m.accuracy}%</td>
                      <td className="py-1.5 px-3 border-r border-[#eee] text-center">{m.precision}%</td>
                      <td className="py-1.5 px-3 border-r border-[#eee] text-center font-bold text-[#000080]">{m.recall}%</td>
                      <td className="py-1.5 px-3 border-r border-[#eee] text-center text-[#555]">{m.specificity}%</td>
                      <td className="py-1.5 px-3 border-r border-[#eee] text-center font-bold text-black">{m.fpr}%</td>
                      <td className="py-1.5 px-3 border-r border-[#eee] text-center text-[#d9534f]">{m.fnr}%</td>
                      <td className="py-1.5 px-3 border-r border-[#eee] text-center font-bold text-[#800080]">{m.macroF1}</td>
                      <td className="py-1.5 px-3 border-r border-[#eee] text-center font-bold text-black">{m.latencyUs} µs</td>
                      <td className="py-1.5 px-3 text-right text-[#333]">
                        {m.throughput.toLocaleString()} <span className="text-[9px] text-[#888]">/s</span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            ) : (
              <table className="w-full text-left border-collapse text-xs font-pixel">
                <thead>
                  <tr className="bg-[#c0c0c0] border-b-2 border-[#808080] text-[11px] font-bold text-black uppercase">
                    <th className="py-1 px-3 border-r border-[#808080]">Model Architecture</th>
                    <th className="py-1 px-3 border-r border-[#808080] text-center">Accuracy</th>
                    <th className="py-1 px-3 border-r border-[#808080] text-center">Macro F1</th>
                    <th className="py-1 px-3 border-r border-[#808080] text-center">Weighted F1</th>
                    <th className="py-1 px-3 border-r border-[#808080] text-center">Macro Precision</th>
                    <th className="py-1 px-3 border-r border-[#808080] text-center">Macro Recall</th>
                    <th className="py-1 px-3 border-r border-[#808080] text-center">Latency</th>
                    <th className="py-1 px-3 border-r border-[#808080] text-center">Model Size</th>
                    <th className="py-1 px-3 text-right">Training Time</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#dfdfdf] font-mono text-[11px]">
                  {MULTICLASS_BENCHMARKS.map((m, idx) => (
                    <tr key={m.id} className={idx % 2 === 0 ? 'bg-white hover:bg-[#e0e8f5]' : 'bg-[#f7f7f7] hover:bg-[#e0e8f5]'}>
                      <td className="py-1.5 px-3 border-r border-[#eee] font-bold text-black font-pixel">{m.name}</td>
                      <td className="py-1.5 px-3 border-r border-[#eee] text-center font-bold text-[#008000]">{m.accuracy}%</td>
                      <td className="py-1.5 px-3 border-r border-[#eee] text-center font-bold text-[#800080]">{m.macroF1}</td>
                      <td className="py-1.5 px-3 border-r border-[#eee] text-center text-[#000080]">{m.weightedF1}</td>
                      <td className="py-1.5 px-3 border-r border-[#eee] text-center">{m.macroPrecision}%</td>
                      <td className="py-1.5 px-3 border-r border-[#eee] text-center">{m.macroRecall}%</td>
                      <td className="py-1.5 px-3 border-r border-[#eee] text-center text-black font-bold">{m.latencyUs} µs</td>
                      <td className="py-1.5 px-3 border-r border-[#eee] text-center text-[#555]">{m.modelSizeMb} MB</td>
                      <td className="py-1.5 px-3 text-right text-[#555]">{m.trainingTimeSec} s</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </div>
      </div>

      {/* Visual Chart Windows */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-2">
        {/* Detection Rate vs FPR */}
        <div className="win95-window">
          <div className="win95-titlebar">
            <span>RECALL_VS_FPR.BAR — Detection Rate vs False Alarms</span>
            <button className="win95-window-btn">✕</button>
          </div>

          <div className="p-2.5 bg-[#c0c0c0]">
            <div className="win95-inset bg-white p-2 mb-2">
              <div className="h-56">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={comparisonData} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#eee" />
                    <XAxis dataKey="name" stroke="#000" fontSize={11} fontFamily="Pixelify Sans" />
                    <YAxis stroke="#000" fontSize={11} fontFamily="monospace" />
                    <RechartsTooltip contentStyle={{ backgroundColor: '#c0c0c0', borderColor: '#000', fontSize: '11px', fontFamily: 'Pixelify Sans' }} />
                    <Legend wrapperStyle={{ fontSize: '11px', fontFamily: 'Pixelify Sans' }} />
                    <Bar dataKey="recall" fill="#008000" name="Recall / DR (%)" stroke="#000" strokeWidth={1} />
                    <Bar dataKey="fpr" fill="#ff0000" name="False Alarm FPR (%)" stroke="#000" strokeWidth={1} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
            <div className="text-[11px] text-[#444]">
              Random Forest achieves 85.17% attack recall with only 1.344% false positive alarms.
            </div>
          </div>
        </div>

        {/* Latency Comparison */}
        <div className="win95-window">
          <div className="win95-titlebar">
            <span>LATENCY_PROFILE.BAR — Microseconds Per Network Flow</span>
            <button className="win95-window-btn">✕</button>
          </div>

          <div className="p-2.5 bg-[#c0c0c0]">
            <div className="win95-inset bg-white p-2 mb-2">
              <div className="h-56">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={latencyComparison} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#eee" />
                    <XAxis dataKey="name" stroke="#000" fontSize={11} fontFamily="Pixelify Sans" />
                    <YAxis stroke="#000" fontSize={11} fontFamily="monospace" />
                    <RechartsTooltip contentStyle={{ backgroundColor: '#c0c0c0', borderColor: '#000', fontSize: '11px', fontFamily: 'Pixelify Sans' }} />
                    <Legend wrapperStyle={{ fontSize: '11px', fontFamily: 'Pixelify Sans' }} />
                    <Bar dataKey="latency" fill="#000080" name="Latency (µs/flow)" stroke="#000" strokeWidth={1} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
            <div className="text-[11px] text-[#444]">
              Decision Tree executes in 0.28 µs, enabling wire-rate line speed on boundary hardware.
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
