import React, { useState } from 'react';
import { BINARY_BENCHMARKS, MULTICLASS_BENCHMARKS, DATASET_INFO } from '../data/projectMetrics';
import RetroIcon from '../components/common/RetroIcon';
import Win95Button from '../components/common/Win95Button';

export default function ConfusionMatrix() {
  const [matrixType, setMatrixType] = useState('binary');
  const [selectedModelId, setSelectedModelId] = useState('random_forest');
  const [showPercentages, setShowPercentages] = useState(false);
  const [copyFeedback, setCopyFeedback] = useState(false);

  const binaryModel =
    BINARY_BENCHMARKS.find((m) => m.id === selectedModelId) || BINARY_BENCHMARKS[0];
  const multiModel =
    MULTICLASS_BENCHMARKS.find((m) => m.id.startsWith(selectedModelId)) ||
    MULTICLASS_BENCHMARKS[0];

  const classNames = ['Benign', 'DDoS', 'DoS', 'Spoofing', 'Brute Force'];

  const getCellBg = (val, max, isDiagonal) => {
    if (val === 0) return 'bg-[#dfdfdf] text-[#888]';
    if (isDiagonal) {
      const ratio = Math.min(val / max, 1);
      if (ratio > 0.5) return 'bg-[#008000] text-white font-bold border-2 border-black';
      return 'bg-[#2e8b57] text-white font-bold border-2 border-black';
    }
    // Off-diagonal misclassifications
    if (val > 1000) return 'bg-[#ff9999] text-[#900] font-bold border-2 border-black';
    if (val > 100) return 'bg-[#ffcccc] text-[#900] font-semibold border border-black';
    return 'bg-[#fff0f0] text-[#900] border border-black';
  };

  const handleCopyMatrix = () => {
    let tsv = '';
    if (matrixType === 'binary') {
      tsv = `Metric\tValue\nModel\t${binaryModel.name}\nTrue Negatives (TN)\t${binaryModel.confusionMatrix.tn}\nFalse Positives (FP)\t${binaryModel.confusionMatrix.fp}\nFalse Negatives (FN)\t${binaryModel.confusionMatrix.fn}\nTrue Positives (TP)\t${binaryModel.confusionMatrix.tp}\nAccuracy\t${binaryModel.accuracy}%\nPrecision\t${binaryModel.precision}%\nRecall\t${binaryModel.recall}%\nFPR\t${binaryModel.fpr}%\nFNR\t${binaryModel.fnr}%\nTotal Flows\t${binaryModel.confusionMatrix.total}`;
    } else {
      tsv = `Actual\\Predicted\t${classNames.join('\t')}\tRecall\n`;
      multiModel.matrix.forEach((row, i) => {
        tsv += `${classNames[i]}\t${row.join('\t')}\t${multiModel.perClass[i].recall}%\n`;
      });
    }
    navigator.clipboard.writeText(tsv);
    setCopyFeedback(true);
    setTimeout(() => setCopyFeedback(false), 2000);
  };

  return (
    <div className="space-y-3 font-pixel">
      {/* Header Window */}
      <div className="win95-window shadow">
        <div className="win95-titlebar">
          <div className="flex items-center gap-1.5">
            <RetroIcon name="linegraph" size={15} />
            <span className="font-bold tracking-wide">
              CONFUSION_MATRIX.SYS — Diagnostic Heatmaps & Verification Engine
            </span>
          </div>
          <div className="flex gap-1">
            <button className="win95-window-btn">_</button>
            <button className="win95-window-btn">□</button>
            <button className="win95-window-btn">✕</button>
          </div>
        </div>

        <div className="p-3 bg-[#c0c0c0] flex flex-col md:flex-row md:items-center justify-between gap-3 border-b border-[#ffffff]">
          <div>
            <div className="font-bold text-xs text-black flex items-center gap-2">
              <span>TRUE POSITIVES &amp; FALSE ALARM DIAGNOSTIC MATRIX</span>
              <span className="text-[10px] bg-[#000080] text-white px-2 py-0.5 border border-white font-bold">
                94,002 HELD-OUT FLOWS
              </span>
            </div>
            <p className="text-[11px] text-[#444] mt-0.5">
              Empirical evaluation across 63 zero-leakage flow features from the retrained CIC IoT-DIAD 2024 test split.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {/* Binary vs Multiclass Toggle */}
            <Win95Button
              onClick={() => setMatrixType('binary')}
              isPressed={matrixType === 'binary'}
              className="py-1 px-3 text-xs font-bold"
            >
              2x2 Binary Matrix
            </Win95Button>
            <Win95Button
              onClick={() => {
                setMatrixType('multiclass');
                if (selectedModelId === 'decision_tree') {
                  setSelectedModelId('random_forest');
                }
              }}
              isPressed={matrixType === 'multiclass'}
              className="py-1 px-3 text-xs font-bold"
            >
              5x5 Multiclass Matrix
            </Win95Button>

            {/* Model Selector Dropdown */}
            <select
              value={selectedModelId}
              onChange={(e) => setSelectedModelId(e.target.value)}
              className="win95-btn py-1 px-2 text-xs font-pixel font-bold bg-[#c0c0c0] focus:outline-none cursor-pointer"
            >
              <option value="random_forest">Random Forest (Retrained)</option>
              {matrixType === 'binary' && (
                <option value="decision_tree">Decision Tree (Edge Tier)</option>
              )}
              <option value="linear_svm">Linear SVM</option>
              <option value="logistic_regression">Logistic Regression</option>
            </select>

            {/* Percentage Toggle */}
            <Win95Button
              onClick={() => setShowPercentages(!showPercentages)}
              isPressed={showPercentages}
              className="py-1 px-2.5 text-xs font-bold"
              title="Toggle between raw flow counts and percentages"
            >
              {showPercentages ? '% PERCENT' : '# RAW COUNTS'}
            </Win95Button>

            {/* Copy / Export */}
            <Win95Button onClick={handleCopyMatrix} className="py-1 px-2.5 text-xs font-bold">
              {copyFeedback ? '✓ COPIED!' : '📋 EXPORT TSV'}
            </Win95Button>
          </div>
        </div>
      </div>

      {matrixType === 'binary' ? (
        /* ================= 2x2 BINARY CONFUSION MATRIX ================= */
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-2">
          <div className="lg:col-span-2 win95-window p-3 bg-[#c0c0c0] flex flex-col justify-between shadow">
            <div>
              <div className="flex items-center justify-between pb-2 border-b border-[#808080] mb-3">
                <div className="flex items-center gap-2">
                  <RetroIcon name="barchart-3d" size={14} />
                  <span className="font-bold text-xs text-black">
                    {binaryModel.name} — 2x2 Binary Confusion Matrix
                  </span>
                </div>
                <div className="flex items-center gap-1.5 text-xs font-mono">
                  <span className="bg-black text-[#00ff66] px-2 py-0.5 border border-white font-bold">
                    TOTAL: {binaryModel.confusionMatrix.total.toLocaleString()} FLOWS
                  </span>
                </div>
              </div>

              {/* Axis Labels Banner */}
              <div className="text-center text-[11px] font-pixel text-[#333] mb-2 font-bold flex justify-around">
                <span className="text-[#000080]">COLUMNS = PREDICTED VERDICT</span>
                <span className="text-[#800080]">ROWS = GROUND TRUTH ACTUAL</span>
              </div>

              {/* 2x2 Grid with Beveled Win95 Cells */}
              <div className="grid grid-cols-2 gap-2.5 max-w-lg mx-auto my-3">
                {/* True Negative (TN) */}
                <div className="win95-window p-3 bg-[#e6ffe6] text-center border-2 border-black shadow">
                  <div className="flex items-center justify-between text-[10px] uppercase font-bold text-[#006400] pb-1 border-b border-[#006400]">
                    <span>True Negatives (TN)</span>
                    <span className="bg-[#008000] text-white px-1">CORRECT</span>
                  </div>
                  <div className="minesweeper-led text-2xl my-2 text-[#008000] shadow-[0_0_6px_#008000]">
                    {showPercentages
                      ? `${((binaryModel.confusionMatrix.tn / 59743) * 100).toFixed(2)}%`
                      : binaryModel.confusionMatrix.tn.toLocaleString()}
                  </div>
                  <div className="text-[11px] text-[#222] font-bold">
                    Benign Correctly Passed
                  </div>
                  <div className="text-[10px] text-[#555] font-mono mt-0.5">
                    {binaryModel.confusionMatrix.tn.toLocaleString()} / 59,743 Benign Flows ({binaryModel.specificity}% Specificity)
                  </div>
                </div>

                {/* False Positive (FP) */}
                <div className="win95-window p-3 bg-[#fff0e6] text-center border-2 border-black shadow">
                  <div className="flex items-center justify-between text-[10px] uppercase font-bold text-[#b8860b] pb-1 border-b border-[#b8860b]">
                    <span>False Positives (FP)</span>
                    <span className="bg-[#b8860b] text-white px-1">FALSE ALARM</span>
                  </div>
                  <div className="minesweeper-led text-2xl my-2 text-[#b8860b]">
                    {showPercentages
                      ? `${((binaryModel.confusionMatrix.fp / 59743) * 100).toFixed(3)}%`
                      : binaryModel.confusionMatrix.fp.toLocaleString()}
                  </div>
                  <div className="text-[11px] text-[#222] font-bold">
                    Benign Flagged as Attack
                  </div>
                  <div className="text-[10px] text-[#b8860b] font-mono font-bold mt-0.5">
                    FPR: {binaryModel.fpr}% ({binaryModel.confusionMatrix.fp.toLocaleString()} False Alarms)
                  </div>
                </div>

                {/* False Negative (FN) */}
                <div className="win95-window p-3 bg-[#ffe6e6] text-center border-2 border-black shadow">
                  <div className="flex items-center justify-between text-[10px] uppercase font-bold text-[#cc0000] pb-1 border-b border-[#cc0000]">
                    <span>False Negatives (FN)</span>
                    <span className="bg-[#cc0000] text-white px-1">MISSED ATTACK</span>
                  </div>
                  <div className="minesweeper-led text-2xl my-2 text-[#ff0000]">
                    {showPercentages
                      ? `${((binaryModel.confusionMatrix.fn / 34259) * 100).toFixed(2)}%`
                      : binaryModel.confusionMatrix.fn.toLocaleString()}
                  </div>
                  <div className="text-[11px] text-[#222] font-bold">
                    Attacks Missed as Benign
                  </div>
                  <div className="text-[10px] text-[#cc0000] font-mono font-bold mt-0.5">
                    FNR: {binaryModel.fnr}% ({binaryModel.confusionMatrix.fn.toLocaleString()} Missed / 34,259)
                  </div>
                </div>

                {/* True Positive (TP) */}
                <div className="win95-window p-3 bg-[#e6f2ff] text-center border-2 border-black shadow">
                  <div className="flex items-center justify-between text-[10px] uppercase font-bold text-[#000080] pb-1 border-b border-[#000080]">
                    <span>True Positives (TP)</span>
                    <span className="bg-[#000080] text-white px-1">DETECTED</span>
                  </div>
                  <div className="minesweeper-led text-2xl my-2 text-[#0000ff] shadow-[0_0_6px_#0000ff]">
                    {showPercentages
                      ? `${((binaryModel.confusionMatrix.tp / 34259) * 100).toFixed(2)}%`
                      : binaryModel.confusionMatrix.tp.toLocaleString()}
                  </div>
                  <div className="text-[11px] text-[#222] font-bold">
                    Attacks Correctly Quarantined
                  </div>
                  <div className="text-[10px] text-[#000080] font-mono font-bold mt-0.5">
                    {binaryModel.recall}% Recall ({binaryModel.confusionMatrix.tp.toLocaleString()} Attacks Caught)
                  </div>
                </div>
              </div>
            </div>

            <div className="text-[10px] text-[#555] font-pixel text-center pt-2 border-t border-[#808080] flex justify-between items-center">
              <span>Actual: 59,743 Benign (63.56%) + 34,259 Attack (36.44%)</span>
              <span className="font-bold text-black font-mono">
                MODEL INFERENCE LATENCY: {binaryModel.latencyUs} µs
              </span>
            </div>
          </div>

          {/* Derivation Formulas Window */}
          <div className="win95-window p-3 bg-[#c0c0c0] flex flex-col justify-between shadow">
            <div>
              <div className="font-bold text-xs pb-1 border-b border-[#808080] mb-2 flex items-center gap-1.5">
                <RetroIcon name="info" size={14} />
                <span>FORMULA VERIFICATION &amp; METRICS</span>
              </div>

              <div className="space-y-2 text-xs font-pixel">
                <div className="bg-[#dfdfdf] p-2 border border-t-[#808080] border-l-[#808080] border-b-white border-r-white">
                  <span className="text-[10px] text-[#555] block">ACCURACY:</span>
                  <span className="font-bold text-base text-[#008000]">{binaryModel.accuracy}%</span>
                  <span className="text-[9px] text-[#666] block font-mono">(TP + TN) / TOTAL = ({binaryModel.confusionMatrix.tp.toLocaleString()} + {binaryModel.confusionMatrix.tn.toLocaleString()}) / 94,002</span>
                </div>

                <div className="bg-[#dfdfdf] p-2 border border-t-[#808080] border-l-[#808080] border-b-white border-r-white">
                  <span className="text-[10px] text-[#555] block">PRECISION (PPV):</span>
                  <span className="font-bold text-base text-black">{binaryModel.precision}%</span>
                  <span className="text-[9px] text-[#666] block font-mono">TP / (TP + FP) = {binaryModel.confusionMatrix.tp.toLocaleString()} / ({binaryModel.confusionMatrix.tp.toLocaleString()} + {binaryModel.confusionMatrix.fp.toLocaleString()})</span>
                </div>

                <div className="bg-[#dfdfdf] p-2 border border-t-[#808080] border-l-[#808080] border-b-white border-r-white">
                  <span className="text-[10px] text-[#555] block">RECALL (SENSITIVITY / TPR):</span>
                  <span className="font-bold text-base text-[#000080]">{binaryModel.recall}%</span>
                  <span className="text-[9px] text-[#666] block font-mono">TP / (TP + FN) = {binaryModel.confusionMatrix.tp.toLocaleString()} / 34,259</span>
                </div>

                <div className="bg-[#dfdfdf] p-2 border border-t-[#808080] border-l-[#808080] border-b-white border-r-white">
                  <span className="text-[10px] text-[#555] block">FALSE POSITIVE RATE (FPR):</span>
                  <span className="font-bold text-base text-[#cc0000]">{binaryModel.fpr}%</span>
                  <span className="text-[9px] text-[#666] block font-mono">FP / (FP + TN) = {binaryModel.confusionMatrix.fp.toLocaleString()} / 59,743</span>
                </div>

                <div className="bg-[#dfdfdf] p-2 border border-t-[#808080] border-l-[#808080] border-b-white border-r-white">
                  <span className="text-[10px] text-[#555] block">MACRO F1-SCORE:</span>
                  <span className="font-bold text-base text-[#800080]">{binaryModel.macroF1}</span>
                  <span className="text-[9px] text-[#666] block font-mono">Harmonic Mean of Precision &amp; Recall</span>
                </div>
              </div>
            </div>

            <div className="mt-2 pt-2 border-t border-[#808080] text-[10px] text-[#444] font-mono">
              Strict Zero-Leakage: Trained on 438,674 flows • Evaluated on 94,002 test flows.
            </div>
          </div>
        </div>
      ) : (
        /* ================= 5x5 MULTICLASS CONFUSION MATRIX ================= */
        <div className="win95-window p-3 bg-[#c0c0c0] space-y-3 shadow">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between pb-2 border-b border-[#808080] gap-2">
            <div>
              <div className="flex items-center gap-1.5">
                <RetroIcon name="barchart-3d" size={14} />
                <span className="font-bold text-xs text-black">
                  {multiModel.name} — 5x5 Multiclass Confusion Matrix
                </span>
              </div>
              <p className="text-[11px] text-[#444] mt-0.5">
                Rows: Ground Truth Class (Actual) • Columns: Predicted Class
              </p>
            </div>
            <div className="flex items-center gap-2">
              <span className="text-xs font-bold bg-[#000080] text-white px-2 py-0.5 border border-white">
                OVERALL ACCURACY: {multiModel.accuracy}%
              </span>
              <span className="text-xs font-bold bg-[#008000] text-white px-2 py-0.5 border border-white">
                WEIGHTED F1: {multiModel.weightedF1}
              </span>
            </div>
          </div>

          {/* 5x5 Table Heatmap */}
          <div className="win95-inset bg-white overflow-x-auto p-2">
            <table className="w-full text-center border-collapse text-xs font-mono">
              <thead>
                <tr className="bg-[#c0c0c0] border-b-2 border-black text-[11px]">
                  <th className="py-2 px-2 text-left font-pixel font-bold text-black uppercase border-r border-[#808080]">
                    Actual \ Predicted
                  </th>
                  {classNames.map((cls) => (
                    <th
                      key={cls}
                      className="py-2 px-2 font-pixel font-bold text-black border-r border-[#808080]"
                    >
                      {cls}
                    </th>
                  ))}
                  <th className="py-2 px-2 text-right font-pixel font-bold text-[#008000] uppercase">
                    Class Recall
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#808080]">
                {multiModel.matrix.map((row, rowIdx) => {
                  const actualClass = classNames[rowIdx];
                  const classStat = multiModel.perClass[rowIdx];
                  return (
                    <tr key={actualClass} className="hover:bg-[#f0f0f0]">
                      <td className="py-2 px-2 text-left font-bold text-black font-pixel border-r border-[#808080] bg-[#e8e8e8]">
                        <div className="flex items-center justify-between">
                          <span>{actualClass}</span>
                          <span className="text-[10px] text-[#555] font-mono font-normal">
                            ({classStat.support.toLocaleString()})
                          </span>
                        </div>
                      </td>
                      {row.map((val, colIdx) => {
                        const isDiagonal = rowIdx === colIdx;
                        return (
                          <td
                            key={colIdx}
                            className={`py-2 px-2 font-bold border-r border-[#808080] ${getCellBg(
                              val,
                              classStat.support,
                              isDiagonal
                            )}`}
                          >
                            <div>{val.toLocaleString()}</div>
                            <div className="text-[9px] opacity-80 font-mono">
                              {((val / classStat.support) * 100).toFixed(1)}%
                            </div>
                          </td>
                        );
                      })}
                      <td className="py-2 px-2 text-right font-bold text-[#008000] font-mono text-sm bg-[#f9f9f9]">
                        {classStat.recall}%
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>

          {/* Per-class Diagnostic Cards */}
          <div className="grid grid-cols-2 md:grid-cols-5 gap-2 pt-2 border-t border-[#808080]">
            {multiModel.perClass.map((stat) => (
              <div
                key={stat.name}
                className="bg-[#dfdfdf] p-2 border border-t-[#808080] border-l-[#808080] border-b-white border-r-white text-xs font-pixel"
              >
                <div className="font-bold text-black border-b border-[#808080] pb-0.5 flex items-center justify-between">
                  <span>{stat.name}</span>
                  <span className="text-[10px] text-[#555] font-mono">
                    N={stat.support.toLocaleString()}
                  </span>
                </div>
                <div className="mt-1 space-y-0.5 text-[11px] font-mono">
                  <div className="flex justify-between">
                    <span className="text-[#555]">Precision:</span>
                    <span className="font-bold text-black">{stat.precision}%</span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-[#555]">Recall:</span>
                    <span className="font-bold text-[#008000]">{stat.recall}%</span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-[#555]">F1-Score:</span>
                    <span className="font-bold text-[#000080]">{stat.f1}</span>
                  </div>
                  <div className="flex justify-between text-[10px]">
                    <span className="text-[#777]">FPR:</span>
                    <span className="text-red-700">{stat.fpr}%</span>
                  </div>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Ground Truth Partition Summary Box */}
      <div className="win95-window p-3 bg-[#c0c0c0] shadow">
        <div className="flex items-center justify-between pb-1.5 border-b border-[#808080] mb-2 font-bold text-xs">
          <div className="flex items-center gap-1.5">
            <RetroIcon name="folder" size={14} />
            <span>HELD-OUT TEST SET AUDIT &amp; GROUND TRUTH DISTRIBUTION</span>
          </div>
          <span className="text-[10px] text-[#444] font-mono">DATASET: CIC IOT-DIAD 2024</span>
        </div>

        <div className="grid grid-cols-2 sm:grid-cols-5 gap-2 text-xs font-mono">
          {DATASET_INFO.verifiedClasses.map((cls) => (
            <div
              key={cls.name}
              className="bg-[#ffffff] p-2 border border-t-[#808080] border-l-[#808080] border-b-white border-r-white"
            >
              <div className="font-bold text-black font-pixel">{cls.name}</div>
              <div className="text-sm font-bold mt-0.5 text-[#000080]">
                {cls.testCount.toLocaleString()} <span className="text-[10px] text-[#555]">flows</span>
              </div>
              <div className="text-[10px] text-[#666]">
                {((cls.testCount / 94002) * 100).toFixed(2)}% of test set
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
