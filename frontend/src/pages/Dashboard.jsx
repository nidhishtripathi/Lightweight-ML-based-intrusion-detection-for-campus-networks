import React from 'react';
import { useApp } from '../context/AppContext';
import StatusBadge from '../components/common/StatusBadge';
import RetroIcon from '../components/common/RetroIcon';
import Win95Button from '../components/common/Win95Button';
import {
  PieChart,
  Pie,
  Cell,
  ResponsiveContainer,
  Tooltip as RechartsTooltip,
  AreaChart,
  Area,
  XAxis,
  YAxis,
  CartesianGrid
} from 'recharts';

export default function Dashboard() {
  const {
    sessionStats,
    activeModel,
    incidents,
    isLiveTelemetryRunning,
    setIsLiveTelemetryRunning,
    taskMode,
    setActivePage
  } = useApp();

  const attackBreakdownData = [
    { name: 'Benign', value: 59743, color: '#008000' },
    { name: 'DDoS', value: 11250, color: '#ff0000' },
    { name: 'DoS', value: 11250, color: '#d9534f' },
    { name: 'Spoofing', value: 11216, color: '#b8860b' },
    { name: 'Brute Force', value: 543, color: '#800080' }
  ];

  const timelineData = [
    { time: '12:00', benign: 4200, attacks: 1200 },
    { time: '12:05', benign: 4500, attacks: 3100 },
    { time: '12:10', benign: 5100, attacks: 1800 },
    { time: '12:15', benign: 4800, attacks: 2400 },
    { time: '12:20', benign: 6200, attacks: 1100 },
    { time: '12:25', benign: 5900, attacks: 1450 }
  ];

  return (
    <div className="space-y-3 font-pixel">
      {/* Top Banner Window: Campus Defense Status (Image 2 style) */}
      <div className="win95-window shadow-lg">
        <div className="win95-titlebar">
          <div className="flex items-center gap-1.5">
            <RetroIcon name="computer" size={15} />
            <span>STATUS.EXE — Campus Network Security Operations</span>
          </div>
          <div className="flex gap-1">
            <button className="win95-window-btn">_</button>
            <button className="win95-window-btn">□</button>
            <button className="win95-window-btn">✕</button>
          </div>
        </div>

        <div className="p-3 bg-[#c0c0c0] flex flex-col md:flex-row md:items-center justify-between gap-3">
          <div>
            <div className="flex items-center gap-2 mb-1">
              <span className="w-3 h-3 bg-green-500 inline-block border border-black animate-pulse" />
              <span className="font-bold text-sm text-black">DEFENSE SHIELD: OPERATIONAL</span>
              <span className="text-xs bg-[#000080] text-white px-2 py-0.5 border border-t-[#808080] border-l-[#808080] border-b-white border-r-white">
                93.74% ACCURACY
              </span>
            </div>
            <p className="text-xs text-[#333]">
              Monitoring Campus LAN Gateway against DDoS floods, Slowloris DoS, DNS Spoofing, and SSH Brute Force attacks.
            </p>
          </div>

          {/* Quick Action Push Buttons */}
          <div className="flex flex-wrap items-center gap-2">
            <Win95Button
              onClick={() => setIsLiveTelemetryRunning(!isLiveTelemetryRunning)}
              isPressed={isLiveTelemetryRunning}
              className="text-xs font-bold"
            >
              {isLiveTelemetryRunning ? (
                <>
                  <RetroIcon name="media-stop" size={10} />
                  <span>PAUSE STREAM</span>
                </>
              ) : (
                <>
                  <RetroIcon name="media-play" size={10} />
                  <span>START STREAM</span>
                </>
              )}
            </Win95Button>

            <Win95Button
              onClick={() => setActivePage('confusion')}
              className="text-xs font-bold text-[#000080]"
              title="Open Confusion_Matrix.sys Heatmaps"
            >
              <RetroIcon name="linegraph" size={12} />
              <span>CONFUSION MATRIX</span>
            </Win95Button>
          </div>
        </div>
      </div>

      {/* 4 Core KPI Windows (Minesweeper LED Style - Image 4) */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2">
        {/* KPI 1 */}
        <div className="win95-window p-2 bg-[#c0c0c0] shadow">
          <div className="flex items-center justify-between text-xs pb-1 border-b border-[#808080] mb-2 font-bold">
            <span className="flex items-center gap-1">
              <RetroIcon name="computer" size={12} />
              FLOWS INSPECTED
            </span>
            <span>[ 01 ]</span>
          </div>
          <div className="flex items-center justify-between">
            <div className="minesweeper-led text-xl">
              {String(sessionStats.totalFlows).padStart(6, '0')}
            </div>
            <span className="text-[10px] font-bold bg-[#dfdfdf] p-1 border border-t-[#808080] border-l-[#808080] border-b-white border-r-white">
              100% TEST
            </span>
          </div>
          <div className="text-[10px] text-[#444] mt-1.5">
            Held-out test partition + live stream
          </div>
        </div>

        {/* KPI 2 */}
        <div className="win95-window p-2 bg-[#c0c0c0] shadow">
          <div className="flex items-center justify-between text-xs pb-1 border-b border-[#808080] mb-2 font-bold text-[#006400]">
            <span className="flex items-center gap-1">
              <RetroIcon name="network" size={12} />
              BENIGN TRAFFIC
            </span>
            <span>[ 02 ]</span>
          </div>
          <div className="flex items-center justify-between">
            <div className="minesweeper-led text-xl text-[#00ff00] shadow-[0_0_4px_#00ff00]">
              {String(sessionStats.benignCount).padStart(6, '0')}
            </div>
            <span className="text-[10px] font-bold bg-[#008000] text-white p-1 border border-black">
              63.55%
            </span>
          </div>
          <div className="text-[10px] text-[#444] mt-1.5">
            Legitimate campus academic traffic
          </div>
        </div>

        {/* KPI 3 */}
        <div className="win95-window p-2 bg-[#c0c0c0] shadow">
          <div className="flex items-center justify-between text-xs pb-1 border-b border-[#808080] mb-2 font-bold text-[#cc0000]">
            <span className="flex items-center gap-1">
              <RetroIcon name="warning-triangle" size={12} />
              THREATS BLOCKED
            </span>
            <span>[ 03 ]</span>
          </div>
          <div className="flex items-center justify-between">
            <div className="minesweeper-led text-xl text-[#ff0000]">
              {String(sessionStats.attackCount).padStart(6, '0')}
            </div>
            <span className="text-[10px] font-bold bg-[#cc0000] text-white p-1 border border-black">
              36.45%
            </span>
          </div>
          <div className="text-[10px] text-[#444] mt-1.5">
            DDoS, DoS, Spoofing, Brute Force
          </div>
        </div>

        {/* KPI 4 */}
        <div className="win95-window p-2 bg-[#c0c0c0] shadow">
          <div className="flex items-center justify-between text-xs pb-1 border-b border-[#808080] mb-2 font-bold text-[#000080]">
            <span className="flex items-center gap-1">
              <RetroIcon name="linegraph" size={12} />
              FALSE ALARMS (FPR)
            </span>
            <span>[ 04 ]</span>
          </div>
          <div className="flex items-center justify-between">
            <div className="minesweeper-led text-xl text-[#ffff00] shadow-[0_0_4px_#ffff00]">
              {activeModel.fpr}%
            </div>
            <span className="text-[10px] font-bold bg-[#000080] text-white p-1 border border-black">
              LOW FPR
            </span>
          </div>
          <div className="text-[10px] text-[#444] mt-1.5">
            Only 803 false alarms on 59,743 flows
          </div>
        </div>
      </div>

      {/* Middle Section: Visual Charts in Windows 95 Frames */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-2">
        {/* Chart 1: Verified Attack Distribution Donut */}
        <div className="win95-window flex flex-col shadow">
          <div className="win95-titlebar">
            <div className="flex items-center gap-1.5">
              <RetroIcon name="barchart-3d" size={14} />
              <span>TAXONOMY.PIE — Attack Class Breakdown</span>
            </div>
            <div className="flex gap-1">
              <button className="win95-window-btn">_</button>
              <button className="win95-window-btn">✕</button>
            </div>
          </div>

          <div className="p-2.5 bg-[#c0c0c0] flex-1 flex flex-col justify-between">
            <div className="win95-inset p-2 bg-white mb-2">
              <div className="h-44 relative">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={attackBreakdownData}
                      cx="50%"
                      cy="50%"
                      innerRadius={45}
                      outerRadius={70}
                      paddingAngle={2}
                      dataKey="value"
                    >
                      {attackBreakdownData.map((entry, index) => (
                        <Cell key={`cell-${index}`} fill={entry.color} stroke="#000" strokeWidth={1} />
                      ))}
                    </Pie>
                    <RechartsTooltip
                      contentStyle={{
                        backgroundColor: '#c0c0c0',
                        borderColor: '#000',
                        borderWidth: '2px',
                        fontSize: '11px',
                        fontFamily: 'Pixelify Sans',
                        color: '#000'
                      }}
                      formatter={(val, name) => [`${val.toLocaleString()} flows`, name]}
                    />
                  </PieChart>
                </ResponsiveContainer>
                <div className="absolute inset-0 flex flex-col items-center justify-center pointer-events-none font-pixel">
                  <span className="text-[10px] text-[#555] font-bold">TOTAL</span>
                  <span className="text-xs font-bold text-black font-mono">94,002</span>
                </div>
              </div>
            </div>

            <div className="grid grid-cols-2 gap-1 text-[11px] font-pixel bg-[#dfdfdf] p-1.5 border border-t-[#808080] border-l-[#808080] border-b-white border-r-white">
              {attackBreakdownData.map((item) => (
                <div key={item.name} className="flex items-center justify-between">
                  <span className="flex items-center gap-1 font-bold">
                    <span className="w-2.5 h-2.5 inline-block border border-black" style={{ backgroundColor: item.color }} />
                    {item.name}:
                  </span>
                  <span className="font-mono text-[#333]">
                    {((item.value / 94002) * 100).toFixed(1)}%
                  </span>
                </div>
              ))}
            </div>
          </div>
        </div>

        {/* Chart 2: Real-time Traffic Velocity Area Chart */}
        <div className="lg:col-span-2 win95-window flex flex-col shadow">
          <div className="win95-titlebar">
            <div className="flex items-center gap-1.5">
              <RetroIcon name="linegraph" size={14} />
              <span>VELOCITY.DAT — Flow Rate Telemetry Over Time</span>
            </div>
            <div className="flex gap-1">
              <button className="win95-window-btn">_</button>
              <button className="win95-window-btn">✕</button>
            </div>
          </div>

          <div className="p-2.5 bg-[#c0c0c0] flex-1 flex flex-col justify-between">
            <div className="win95-inset p-2 bg-black flex-1">
              <div className="h-52">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={timelineData} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#333" />
                    <XAxis dataKey="time" stroke="#00ff66" fontSize={11} tickLine={false} fontFamily="monospace" />
                    <YAxis stroke="#00ff66" fontSize={11} tickLine={false} fontFamily="monospace" />
                    <RechartsTooltip
                      contentStyle={{
                        backgroundColor: '#000',
                        borderColor: '#00ff66',
                        fontSize: '11px',
                        fontFamily: 'VT323',
                        color: '#00ff66'
                      }}
                    />
                    <Area type="stepAfter" dataKey="benign" stroke="#00ff00" strokeWidth={2} fill="#008000" fillOpacity={0.3} name="Benign Flows" />
                    <Area type="stepAfter" dataKey="attacks" stroke="#ff0000" strokeWidth={2} fill="#ff0000" fillOpacity={0.4} name="Attack Flows" />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="flex items-center justify-between text-xs pt-1.5 px-1 font-pixel text-[#333]">
              <span className="flex items-center gap-1">
                <span className="w-2.5 h-2.5 bg-[#00ff00] border border-black inline-block" />
                <span className="font-bold text-green-900">Normal Flows</span>
              </span>
              <span className="flex items-center gap-1">
                <span className="w-2.5 h-2.5 bg-[#ff0000] border border-black inline-block" />
                <span className="font-bold text-red-900">Attack Vectors</span>
              </span>
              <span className="font-mono text-[10px] text-[#555]">SAMPLE_INTERVAL: 5min</span>
            </div>
          </div>
        </div>
      </div>

      {/* Live Campus Flow Telemetry Table (Classic Win95 Data Grid) */}
      <div className="win95-window shadow">
        <div className="win95-titlebar">
          <div className="flex items-center gap-1.5">
            <RetroIcon name="network" size={14} />
            <span>TELEMETRY_LOG.TXT — Real-Time Campus Network Packets</span>
          </div>
          <div className="flex items-center gap-2">
            <span className="text-[11px] font-mono bg-black text-[#00ff66] px-1 border border-white">
              {isLiveTelemetryRunning ? 'STREAMING ACTIVE' : 'STREAM HALTED'}
            </span>
          </div>
        </div>

        <div className="p-2 bg-[#c0c0c0]">
          <div className="win95-inset bg-white overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs font-pixel">
              <thead>
                <tr className="bg-[#c0c0c0] border-b-2 border-[#808080] text-[11px] font-bold text-black uppercase">
                  <th className="py-1 px-3 border-r border-[#808080]">Flow ID / Time</th>
                  <th className="py-1 px-3 border-r border-[#808080]">Source Host</th>
                  <th className="py-1 px-3 border-r border-[#808080]">Target Host</th>
                  <th className="py-1 px-3 border-r border-[#808080]">Protocol</th>
                  <th className="py-1 px-3 border-r border-[#808080]">Duration</th>
                  <th className="py-1 px-3 border-r border-[#808080]">Packets / Bytes</th>
                  <th className="py-1 px-3 border-r border-[#808080]">Verdict</th>
                  <th className="py-1 px-3 border-r border-[#808080]">Confidence</th>
                  <th className="py-1 px-3 text-right">Defense Mitigation</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#dfdfdf] font-mono text-[11px]">
                {incidents.slice(0, 8).map((inc, idx) => (
                  <tr key={inc.id} className={idx % 2 === 0 ? 'bg-white hover:bg-[#e0e8f5]' : 'bg-[#f7f7f7] hover:bg-[#e0e8f5]'}>
                    <td className="py-1.5 px-3 border-r border-[#eee]">
                      <span className="font-bold text-black">{inc.id}</span>
                      <span className="text-[10px] text-[#666] block font-sans">{inc.timestamp}</span>
                    </td>
                    <td className="py-1.5 px-3 border-r border-[#eee] text-[#333]">
                      <span>{inc.srcIp}</span>
                      <span className="text-[10px] text-[#888] block">:{inc.srcPort}</span>
                    </td>
                    <td className="py-1.5 px-3 border-r border-[#eee] text-[#333]">
                      <span>{inc.dstIp}</span>
                      <span className="text-[10px] text-[#888] block">:{inc.dstPort}</span>
                    </td>
                    <td className="py-1.5 px-3 border-r border-[#eee] text-[#444]">{inc.protocol}</td>
                    <td className="py-1.5 px-3 border-r border-[#eee] text-[#444]">{inc.flowDuration}</td>
                    <td className="py-1.5 px-3 border-r border-[#eee] text-[#444]">
                      {inc.packets} pkts • {inc.bytes}
                    </td>
                    <td className="py-1.5 px-3 border-r border-[#eee]">
                      <StatusBadge label={taskMode === 'multiclass' ? inc.predClass : inc.predBinary} size="xs" />
                    </td>
                    <td className="py-1.5 px-3 border-r border-[#eee] font-bold text-black">
                      {(inc.confidence * 100).toFixed(1)}%
                    </td>
                    <td className="py-1.5 px-3 text-right">
                      <span className="text-[10px] px-1.5 py-0.5 bg-[#dfdfdf] border border-t-[#808080] border-l-[#808080] border-b-white border-r-white text-[#222]">
                        {inc.actionTaken}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className="flex items-center justify-between text-[11px] text-[#444] mt-1.5 px-1 font-pixel">
            <span>SHOWING: Latest 8 network packets in FIFO ring buffer</span>
            <span className="font-mono text-[#000080] font-bold">SOURCE: CIC_IOT_DIAD_TEST_TRACE</span>
          </div>
        </div>
      </div>
    </div>
  );
}
