import React, { useState } from 'react';
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip as RechartsTooltip,
  ResponsiveContainer,
  PieChart,
  Pie,
  Cell
} from 'recharts';
import RetroIcon from '../components/common/RetroIcon';
import Win95Button from '../components/common/Win95Button';

export default function TrafficAnalysis() {
  const [protocolFilter, setProtocolFilter] = useState('all');

  const protocolData = [
    { name: 'TCP (6)', value: 512400, percent: 81.76, color: '#000080' },
    { name: 'UDP (17)', value: 110820, percent: 17.68, color: '#008000' },
    { name: 'ICMP (1)', value: 3458, percent: 0.55, color: '#b8860b' }
  ];

  const durationBuckets = [
    { range: '< 10 ms', benign: 38200, attacks: 24100, note: 'Micro-bursts & SYN floods' },
    { range: '10 - 100 ms', benign: 12400, attacks: 4800, note: 'Standard HTTP handshakes' },
    { range: '100 ms - 1 s', benign: 6800, attacks: 2100, note: 'API & DNS queries' },
    { range: '1 s - 10 s', benign: 1800, attacks: 1250, note: 'File transfers' },
    { range: '> 10 s', benign: 543, attacks: 2009, note: 'Slowloris & persistent DoS' }
  ];

  const packetSizeData = [
    { category: 'Min Size (B)', fwd: 40, bwd: 40 },
    { category: 'Mean Size (B)', fwd: 130, bwd: 1153 },
    { category: 'Max Size (B)', fwd: 840, bwd: 1460 },
    { category: 'Header Len (B)', fwd: 448, bwd: 512 }
  ];

  return (
    <div className="space-y-3 font-pixel">
      {/* Header Window */}
      <div className="win95-window shadow">
        <div className="win95-titlebar">
          <div className="flex items-center gap-1.5">
            <RetroIcon name="network" size={15} />
            <span>TRAFFIC_ANALYSIS.EXE — Protocol & Flow Feature Inspector</span>
          </div>
          <div className="flex gap-1">
            <button className="win95-window-btn">_</button>
            <button className="win95-window-btn">✕</button>
          </div>
        </div>

        <div className="p-2.5 bg-[#c0c0c0] flex flex-col md:flex-row md:items-center justify-between gap-2 border-b border-[#ffffff]">
          <div>
            <div className="font-bold text-xs text-black">
              STATISTICAL FLOW TELEMETRY — 63 BIDIRECTIONAL FEATURES
            </div>
            <p className="text-[11px] text-[#444]">
              Visual breakdown of network flow duration, protocol distributions, and payload asymmetries.
            </p>
          </div>

          <div className="flex items-center gap-1.5 text-xs">
            <span className="font-bold">Protocol Filter:</span>
            <select
              value={protocolFilter}
              onChange={(e) => setProtocolFilter(e.target.value)}
              className="win95-btn py-0.5 px-2 text-xs font-pixel font-bold bg-[#c0c0c0] focus:outline-none"
            >
              <option value="all">All Protocols (626,678 Flows)</option>
              <option value="tcp">TCP (Protocol 6)</option>
              <option value="udp">UDP (Protocol 17)</option>
              <option value="icmp">ICMP (Protocol 1)</option>
            </select>
          </div>
        </div>
      </div>

      {/* Protocols & Duration Charts */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-2">
        {/* Protocol Pie Chart Window */}
        <div className="win95-window flex flex-col shadow">
          <div className="win95-titlebar">
            <div className="flex items-center gap-1.5">
              <RetroIcon name="linegraph" size={14} />
              <span>PROTOCOLS.PIE — Layer 4 Distribution</span>
            </div>
            <button className="win95-window-btn">✕</button>
          </div>

          <div className="p-2.5 bg-[#c0c0c0] flex-1 flex flex-col justify-between">
            <div className="win95-inset p-2 bg-white mb-2">
              <div className="h-44 relative">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie data={protocolData} dataKey="value" innerRadius={40} outerRadius={65} paddingAngle={3}>
                      {protocolData.map((entry, idx) => (
                        <Cell key={idx} fill={entry.color} stroke="#000" strokeWidth={1} />
                      ))}
                    </Pie>
                    <RechartsTooltip
                      contentStyle={{ backgroundColor: '#c0c0c0', borderColor: '#000', fontSize: '11px', fontFamily: 'Pixelify Sans' }}
                      formatter={(val) => [`${val.toLocaleString()} flows`, 'Count']}
                    />
                  </PieChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="space-y-1 bg-[#dfdfdf] p-1.5 border border-t-[#808080] border-l-[#808080] border-b-white border-r-white text-xs">
              {protocolData.map((item) => (
                <div key={item.name} className="flex items-center justify-between">
                  <span className="flex items-center gap-1.5 font-bold">
                    <span className="w-2.5 h-2.5 inline-block border border-black" style={{ backgroundColor: item.color }} />
                    {item.name}:
                  </span>
                  <span className="font-mono text-[#333]">{item.percent}%</span>
                </div>
              ))}
            </div>
          </div>
        </div>

        {/* Flow Duration Buckets Window */}
        <div className="lg:col-span-2 win95-window flex flex-col shadow">
          <div className="win95-titlebar">
            <div className="flex items-center gap-1.5">
              <RetroIcon name="barchart-3d" size={14} />
              <span>BURST_DURATION.BAR — Attack Clustering vs Duration</span>
            </div>
            <button className="win95-window-btn">✕</button>
          </div>

          <div className="p-2.5 bg-[#c0c0c0] flex-1 flex flex-col justify-between">
            <div className="win95-inset p-2 bg-white flex-1 mb-2">
              <div className="h-48">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={durationBuckets} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#eee" />
                    <XAxis dataKey="range" stroke="#000" fontSize={11} fontFamily="Pixelify Sans" />
                    <YAxis stroke="#000" fontSize={11} fontFamily="monospace" />
                    <RechartsTooltip
                      contentStyle={{ backgroundColor: '#c0c0c0', borderColor: '#000', fontSize: '11px', fontFamily: 'Pixelify Sans' }}
                    />
                    <Bar dataKey="benign" fill="#008000" name="Benign Flows" stroke="#000" strokeWidth={1} />
                    <Bar dataKey="attacks" fill="#ff0000" name="Attack Flows" stroke="#000" strokeWidth={1} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="flex items-center justify-between text-xs text-[#444] px-1">
              <span>Notice volumetric attacks cluster heavily in sub-10ms burst windows.</span>
              <span className="font-bold text-[#000080]">BIN_COUNT: 5</span>
            </div>
          </div>
        </div>
      </div>

      {/* Payload Dynamics & Behavioral Signatures */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-2">
        {/* Payload Directional Bar */}
        <div className="win95-window shadow">
          <div className="win95-titlebar">
            <div className="flex items-center gap-1.5">
              <RetroIcon name="barchart-3d" size={14} />
              <span>ASYMMETRY.DAT — Forward vs Backward Payload Sizes</span>
            </div>
            <button className="win95-window-btn">✕</button>
          </div>

          <div className="p-2.5 bg-[#c0c0c0]">
            <div className="win95-inset p-2 bg-white mb-2">
              <div className="h-56">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={packetSizeData} layout="vertical" margin={{ top: 10, right: 20, left: 20, bottom: 0 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#eee" />
                    <XAxis type="number" stroke="#000" fontSize={11} fontFamily="monospace" />
                    <YAxis dataKey="category" type="category" stroke="#000" fontSize={11} width={85} fontFamily="Pixelify Sans" />
                    <RechartsTooltip
                      contentStyle={{ backgroundColor: '#c0c0c0', borderColor: '#000', fontSize: '11px', fontFamily: 'Pixelify Sans' }}
                    />
                    <Bar dataKey="fwd" fill="#000080" name="Forward Direction" stroke="#000" strokeWidth={1} />
                    <Bar dataKey="bwd" fill="#800080" name="Backward Direction" stroke="#000" strokeWidth={1} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
            <div className="text-[11px] text-[#444]">
              High asymmetry identifies normal download sessions; zero backward bytes indicates reflection attacks.
            </div>
          </div>
        </div>

        {/* Temporal Inter-Arrival Time (IAT) Signatures Box */}
        <div className="win95-window flex flex-col justify-between shadow">
          <div>
            <div className="win95-titlebar">
              <div className="flex items-center gap-1.5">
                <RetroIcon name="network" size={14} />
                <span>TEMPORAL_SIGNATURES.TXT — Flow IAT Diagnostics</span>
              </div>
              <button className="win95-window-btn">✕</button>
            </div>

            <div className="p-2.5 bg-[#c0c0c0] space-y-2">
              <div className="win95-inset-dark p-2 text-xs">
                <div className="flex justify-between text-[#ff3333] font-bold">
                  <span>[!] DDoS SYN Flood Saturation:</span>
                  <span>MEAN IAT: 16.9 µs</span>
                </div>
                <div className="text-[#00ff66] text-[11px] mt-0.5">
                  Automated packet burst machine generation. Std deviation near zero (5.4 µs).
                </div>
              </div>

              <div className="win95-inset-dark p-2 text-xs">
                <div className="flex justify-between text-[#00ff66] font-bold">
                  <span>[*] Normal Campus HTTPS Session:</span>
                  <span>MEAN IAT: 4,429 µs</span>
                </div>
                <div className="text-[#00ff66] text-[11px] mt-0.5">
                  Variable packet arrival times dictated by user browser rendering and TLS round-trips.
                </div>
              </div>

              <div className="win95-inset-dark p-2 text-xs">
                <div className="flex justify-between text-[#ffaa00] font-bold">
                  <span>[!] Slowloris HTTP Connection Starvation:</span>
                  <span>MEAN IAT: 1,595,609 µs</span>
                </div>
                <div className="text-[#00ff66] text-[11px] mt-0.5">
                  Artificially stretched pauses (~1.6s) to hold server threads open indefinitely.
                </div>
              </div>
            </div>
          </div>

          <div className="p-2 bg-[#dfdfdf] border-t border-[#808080] text-[10px] text-[#444] font-mono flex items-center justify-between">
            <span>FLOW_METRICS: Flow IAT Mean, Flow IAT Std, Flow IAT Max</span>
            <div className="flex gap-1">
              <Win95Button className="win95-btn-square w-5 h-5 text-[10px]">
                <RetroIcon name="arrow-left" size={8} />
              </Win95Button>
              <Win95Button className="win95-btn-square w-5 h-5 text-[10px]">
                <RetroIcon name="arrow-right" size={8} />
              </Win95Button>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
