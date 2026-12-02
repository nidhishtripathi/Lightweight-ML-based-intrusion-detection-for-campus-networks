import React, { useState, useEffect } from 'react';
import { useApp } from '../context/AppContext';
import RetroIcon from '../components/common/RetroIcon';
import Win95Button from '../components/common/Win95Button';
import StatusBadge from '../components/common/StatusBadge';

const PRESET_PROBES = [
  {
    id: 'http',
    name: 'Live Web Request (HTTP GET)',
    targetHost: '127.0.0.1',
    targetPort: 8000,
    expected: 'Benign',
    desc: 'Performs live HTTP socket handshake; tests normal campus web browsing detection.',
    icon: 'network'
  },
  {
    id: 'port_scan',
    name: 'Multi-Port SYN Scan',
    targetHost: '127.0.0.1',
    targetPort: 80,
    expected: 'DDoS / Anomaly',
    desc: 'Sends rapid SYN bursts across ports 80, 443, 22, 53; tests micro-burst recon detection.',
    icon: 'warning-triangle'
  },
  {
    id: 'dns_flood',
    name: 'DNS Query Burst (UDP 53)',
    targetHost: '8.8.8.8',
    targetPort: 53,
    expected: 'Spoofing / Flood',
    desc: 'Sends high-frequency UDP DNS packets; tests DNS cache poisoning & reflection detection.',
    icon: 'warning'
  },
  {
    id: 'slowloris',
    name: 'Slowloris Connection Hold',
    targetHost: '127.0.0.1',
    targetPort: 8000,
    expected: 'DoS (Resource Starvation)',
    desc: 'Transmits partial HTTP headers with 1.2s artificial pauses; tests IAT starvation detection.',
    icon: 'error-x'
  },
  {
    id: 'brute_force',
    name: 'SSH Auth Burst (Port 22)',
    targetHost: '127.0.0.1',
    targetPort: 22,
    expected: 'Brute Force',
    desc: 'Repeats rapid connection attempts to port 22; tests credential dictionary attack detection.',
    icon: 'computer'
  }
];

function resolveForensics(flow) {
  if (!flow) return null;

  const hasBackendMeta = flow.subtype && flow.explanation && flow.indicators;
  const f = flow.features || {};
  const predClass = flow.predClass || (flow.predBinary === 'Attack' ? 'DDoS' : 'Benign');
  const sig = (flow.signature || '').toLowerCase();
  const path = (flow.path || '').toLowerCase();
  const dstPort = Number(flow.dstPort) || 8000;
  const proto = (flow.protocol || '').toLowerCase();

  const ackCount = f['ACK Flag Count'] || 0;
  const synCount = f['SYN Flag Count'] || 0;
  const rstCount = f['RST Flag Count'] || 0;
  const flowIat = f['Flow IAT Mean'] || 0;
  const duration = f['Flow Duration'] || 0;
  const totalPkts = (f['Total Fwd Packet'] || 0) + (f['Total Bwd packets'] || 0);

  if (hasBackendMeta) {
    return {
      subtype: flow.subtype,
      categoryFamily: predClass,
      severity: flow.severity || (predClass === 'DDoS' ? 'CRITICAL' : predClass === 'Benign' ? 'INFO' : 'HIGH'),
      explanation: flow.explanation,
      indicators: Array.isArray(flow.indicators) ? flow.indicators : [flow.indicators],
      mitigation: flow.mitigation || 'Evaluate against campus security policies.'
    };
  }

  let subtype = '';
  let explanation = '';
  let indicators = [];
  let mitigation = '';
  let severity = 'INFO';

  if (predClass === 'DDoS') {
    severity = 'CRITICAL';
    if (sig.includes('ack') || path.includes('ack') || ackCount >= 6) {
      subtype = 'TCP ACK Fragmentation Flood';
      explanation = 'High volume of TCP ACK packets transmitted without preceding 3-way handshake. Intended to saturate state tables and CPU memory on network firewalls and web servers.';
      indicators = [
        `Elevated ACK Flag Ratio (${ackCount}) without SYN handshake`,
        `Low Inter-Arrival Time (${flowIat > 0 ? (flowIat / 1000).toFixed(1) + ' ms' : '< 10 ms'})`,
        `Flow Duration: ${(duration / 1000).toFixed(1)} ms`,
        'Fragmented TCP payload structure'
      ];
      mitigation = 'Deploy TCP SYN/ACK cookies, activate stateful firewall inspection, and rate-limit source IP.';
    } else if (sig.includes('syn') || synCount > 1) {
      subtype = 'TCP SYN Volumetric Flood';
      explanation = 'Repeated SYN packets sent to consume the host TCP backlog queue without completing the 3-way handshake.';
      indicators = [
        `SYN Flag Count: ${synCount}`,
        `Total Packets: ${totalPkts}`,
        'Incomplete half-open TCP connections'
      ];
      mitigation = 'Enable OS syncookies, reduce TCP SYN-ACK timeout retries, rate-limit ingress SYN requests.';
    } else if (proto.includes('udp') || f['Protocol'] === 17) {
      subtype = 'UDP Volumetric Bandwidth Flood';
      explanation = 'High-frequency unacknowledged UDP datagrams flooding ingress bandwidth to cause packet drops.';
      indicators = [
        'Protocol: UDP (Stateless / Unchecked)',
        `Flow Packets/s: ${f['Flow Packets/s'] || 'Elevated'}`,
        'High packet rate exceeding normal campus threshold'
      ];
      mitigation = 'Drop unrequested UDP traffic at edge router, apply BGP Flowspec filtering.';
    } else {
      subtype = 'High-Rate HTTP Request Flood (L7 DDoS)';
      explanation = 'Rapid automated HTTP request loop generated from command-line scripts or botnets, designed to deplete web server worker threads.';
      indicators = [
        `Inter-Arrival Time: ${flowIat > 0 ? (flowIat / 1000).toFixed(1) + ' ms' : '< 100 ms'} (automated script speed)`,
        'Burst Velocity: Rapid arrival within 5s window',
        'Target: Web Server Root / Diagnostic Port'
      ];
      mitigation = 'Activate Layer 7 rate-limiting (e.g. max 10 req/s), apply Cloudflare / WAF challenge, block source IP.';
    }
  } else if (predClass === 'DoS') {
    severity = 'HIGH';
    if (sig.includes('slow') || duration > 100000) {
      subtype = 'Slowloris (L7 Connection Starvation)';
      explanation = 'Low-bandwidth attack holding HTTP sockets open as long as possible with artificial header delays, exhausting worker thread pools.';
      indicators = [
        `Extended Flow Duration: ${(duration / 1000).toFixed(1)} ms`,
        'Small fragmented HTTP headers with artificial pauses',
        'Persistent socket hold pattern'
      ];
      mitigation = 'Enforce strict HTTP header timeouts, limit minimum transfer rate (mod_reqtimeout), restrict max connections per IP.';
    } else {
      subtype = 'TCP State Exhaustion / RST Teardown';
      explanation = 'Premature connection aborts or socket resets designed to force server state clearing and desynchronization.';
      indicators = [
        `RST Flag Count: ${rstCount}`,
        `Duration: ${(duration / 1000).toFixed(1)} ms`
      ];
      mitigation = 'Inspect RST packet sequence numbers, drop out-of-window TCP packets.';
    }
  } else if (predClass === 'Brute Force') {
    severity = 'HIGH';
    if (sig.includes('admin') || sig.includes('login') || path.includes('admin') || path.includes('login') || dstPort === 8000 || dstPort === 80) {
      subtype = 'HTTP Web Admin Credential Spraying';
      explanation = 'Automated dictionary or password guessing attack targeting administrative endpoints (/admin, /login, /auth) to hijack privileged accounts.';
      indicators = [
        `Target Endpoint: ${path || '/admin'} (Sensitive Admin/Auth Route)`,
        'POST/GET Credential Transmission',
        `Window Size: Automated scanner window (${f['FWD Init Win Bytes'] || 1259} bytes)`
      ];
      mitigation = 'Enforce Account Lockout Policy (fail2ban after 5 attempts), mandate Multi-Factor Authentication (MFA), rate-limit /admin.';
    } else if (dstPort === 22 || sig.includes('ssh')) {
      subtype = 'SSH Remote Dictionary Probing (Port 22)';
      explanation = 'Rapid iterative SSH authentication attempts testing default root and administrator passwords.';
      indicators = [
        'Destination Port: 22 (Standard SSH)',
        'Flow Pattern: Short-lived authentication negotiation handshakes'
      ];
      mitigation = 'Change default SSH port, disable password authentication (enforce SSH keys), deploy fail2ban.';
    } else {
      subtype = 'Authentication / Protocol Brute Force';
      explanation = 'Systematic password guessing or token brute-forcing targeting campus network services.';
      indicators = [
        `Service Port: ${dstPort}`,
        'Pattern: High-frequency authentication queries'
      ];
      mitigation = 'Deploy IP-based rate limiting and alert Security Operations Center (SOC).';
    }
  } else if (predClass === 'Spoofing') {
    severity = 'MEDIUM';
    if (dstPort === 53 || sig.includes('dns') || proto.includes('udp')) {
      subtype = 'DNS Query Burst / Cache Poisoning';
      explanation = 'High-frequency forged DNS queries intended to poison recursive resolver caches or amplify reflection attacks against target hosts.';
      indicators = [
        'Target Port: 53 (DNS Service)',
        'Protocol: UDP Datagram Stream',
        'Payload: Query reflection pattern'
      ];
      mitigation = 'Configure Response Rate Limiting (RRL) on DNS servers, enable DNSSEC validation, restrict open recursion.';
    } else if (sig.includes('scan') || sig.includes('port') || dstPort === 8888) {
      subtype = 'Multi-Port TCP Reconnaissance Scan';
      explanation = 'Rapid probing across multiple network ports (e.g. 80, 443, 22, 8888) to discover open services and software versions prior to exploitation.';
      indicators = [
        'SYN Scan Signature: Rapid connection attempts with short IAT',
        `Target Port: ${dstPort} (Recon Probe)`,
        'Pattern: Port discovery without normal browser data transfer'
      ];
      mitigation = 'Block scanning IP address at perimeter firewall, implement port-knocking or honeypot deception.';
    } else {
      subtype = 'IP / Protocol Header Spoofing';
      explanation = 'Packets crafted with forged source attributes or manipulated header flags to bypass ingress security filters.';
      indicators = [
        'Header Inconsistency: Mismatched window or sequence attributes',
        'Source Validation: Unverified origin path'
      ];
      mitigation = 'Enable Unicast Reverse Path Forwarding (uRPF) on border switches to drop forged source IPs.';
    }
  } else {
    // BENIGN
    severity = 'INFO';
    if (sig.includes('ping') || path.includes('ping')) {
      subtype = 'Network Health Diagnostic (HTTP Ping)';
      explanation = 'Routine system heartbeat verifying server availability and network connectivity. Clean 3-way handshake and normal payload.';
      indicators = [
        'Clean full 3-way TCP handshake (SYN-ACK-ACK)',
        'Normal interactive latency baseline',
        'Standard diagnostic /ping response'
      ];
      mitigation = 'Traffic verified clean. Whitelisted for normal delivery.';
    } else if (dstPort === 443 || sig.includes('https')) {
      subtype = 'Encrypted HTTPS / TLS Web Session';
      explanation = 'Legitimate secure student/faculty web traffic utilizing standard Transport Layer Security negotiation.';
      indicators = [
        'Port: 443 (HTTPS Secure Transport)',
        'Standard TCP Window Negotiation',
        'Normal bidirectional data exchange'
      ];
      mitigation = 'Normal clean traffic. No action required.';
    } else {
      subtype = 'Standard Campus Web Browsing (Clean HTTP)';
      explanation = 'Authorized student/faculty web browsing across campus intranet. Flow metrics fall within normal behavioral baselines.';
      indicators = [
        `Flow Duration: ${(duration / 1000).toFixed(1)} ms (standard HTTP transaction)`,
        `Packet Count: ${totalPkts} pkts (normal client-server exchange)`,
        'Flags: Standard SYN-ACK-FIN lifecycle'
      ];
      mitigation = 'Clean benign flow. Whitelisted for normal delivery.';
    }
  }

  return {
    subtype,
    categoryFamily: predClass,
    severity,
    explanation,
    indicators,
    mitigation
  };
}

export default function LiveNetwork() {
  const {
    activeModel,
    taskMode,
    backendStatus,
    backendUrl,
    activeModelId
  } = useApp();

  // Sniffer State
  const [isSniffing, setIsSniffing] = useState(false);
  const [interfaces, setInterfaces] = useState([]);
  const [selectedInterface, setSelectedInterface] = useState('all');
  const [liveFlows, setLiveFlows] = useState([]);
  const [stats, setStats] = useState({
    packets: 0,
    alerts: 0,
    flows: 0
  });

  // Probe Generator State
  const [selectedProbeId, setSelectedProbeId] = useState('http');
  const [customHost, setCustomHost] = useState('127.0.0.1');
  const [customPort, setCustomPort] = useState('8000');
  const [isProbing, setIsProbing] = useState(false);
  const [latestProbeResult, setLatestProbeResult] = useState(null);

  // Inbound Live Radar State
  const [primaryIp, setPrimaryIp] = useState('172.16.52.112');
  const [isCopied, setIsCopied] = useState(false);
  const [isInboundTesting, setIsInboundTesting] = useState(false);
  const [dismissedInboundId, setDismissedInboundId] = useState(null);

  // Inspector Modal State
  const [inspectedFlow, setInspectedFlow] = useState(null);
  const [featureSearch, setFeatureSearch] = useState('');
  const [isCopiedForensics, setIsCopiedForensics] = useState(false);

  // 1. Fetch Network Interfaces on load
  useEffect(() => {
    const fetchInterfaces = async () => {
      try {
        const res = await fetch(`${backendUrl}/api/network/interfaces`, {
          signal: AbortSignal.timeout(2000)
        });
        if (res.ok) {
          const data = await res.json();
          setInterfaces(data.interfaces || []);
          if (data.primary_ip) {
            setPrimaryIp(data.primary_ip);
          }
        }
      } catch {
        // Fallback interface list when backend is offline
        setInterfaces([
          { id: 'all', name: 'All Active Adapters (Promiscuous)', ip: '0.0.0.0' },
          { id: 'loopback', name: 'Local Loopback Adapter', ip: '127.0.0.1' },
          { id: 'wifi', name: 'Wi-Fi / Campus Wireless (172.16.52.112)', ip: '172.16.52.112', isPrimary: true }
        ]);
      }
    };
    fetchInterfaces();
  }, [backendUrl, backendStatus]);

  // 2. Poll live flows continuously when backend is connected
  useEffect(() => {
    let interval;
    if (backendStatus === 'connected') {
      const poll = async () => {
        try {
          const res = await fetch(`${backendUrl}/api/network/flows`, {
            signal: AbortSignal.timeout(1500)
          });
          if (res.ok) {
            const data = await res.json();
            setLiveFlows(data.flows || []);
            if (data.primary_ip) setPrimaryIp(data.primary_ip);
          }

          const statusRes = await fetch(`${backendUrl}/api/network/status`, {
            signal: AbortSignal.timeout(1500)
          });
          if (statusRes.ok) {
            const sData = await statusRes.json();
            setStats({
              packets: sData.total_packets || 0,
              alerts: sData.alerts_triggered || 0,
              flows: sData.total_flows || 0
            });
            if (sData.primary_ip) setPrimaryIp(sData.primary_ip);
          }
        } catch (err) {
          console.warn('Live poll error:', err);
        }
      };
      poll();
      interval = setInterval(poll, 1500);
    }
    return () => clearInterval(interval);
  }, [backendStatus, backendUrl]);

  // Handle Start/Stop Sniffer
  const handleToggleSniffer = async () => {
    const action = isSniffing ? 'stop' : 'start';
    if (backendStatus === 'connected') {
      try {
        const res = await fetch(`${backendUrl}/api/network/${action}`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ interface: selectedInterface })
        });
        if (res.ok) {
          setIsSniffing(!isSniffing);
        }
      } catch (e) {
        alert(`Failed to ${action} sniffer: ${e.message}`);
      }
    } else {
      // Offline simulation mode
      setIsSniffing(!isSniffing);
    }
  };

  // Handle Flush Logs
  const handleClearLogs = async () => {
    if (backendStatus === 'connected') {
      try {
        await fetch(`${backendUrl}/api/network/clear`, { method: 'POST' });
      } catch {}
    }
    setLiveFlows([]);
    setLatestProbeResult(null);
  };

  // Handle Live Probe Execution
  const handleRunProbe = async (presetId = null) => {
    setIsProbing(true);
    const probeToRun = presetId || selectedProbeId;
    const currentPreset = PRESET_PROBES.find((p) => p.id === probeToRun);
    const targetHost = currentPreset ? currentPreset.targetHost : customHost;
    const targetPort = currentPreset ? currentPreset.targetPort : customPort;

    if (backendStatus === 'connected') {
      try {
        const res = await fetch(`${backendUrl}/api/network/probe`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            probe_type: probeToRun,
            target_host: targetHost,
            target_port: parseInt(targetPort) || 80
          })
        });
        if (res.ok) {
          const data = await res.json();
          setLatestProbeResult(data.flow);
          setLiveFlows((prev) => [data.flow, ...prev.slice(0, 49)]);
          setStats((prev) => ({
            ...prev,
            packets: prev.packets + (data.flow.packets || 4),
            alerts: data.flow.predBinary === 'Attack' ? prev.alerts + 1 : prev.alerts,
            flows: prev.flows + 1
          }));
          setIsProbing(false);
          return;
        }
      } catch (err) {
        console.warn('Probe backend call failed:', err);
      }
    }

    // Local in-browser fallback if backend is not yet started
    setTimeout(() => {
      const isAttack = probeToRun !== 'http';
      const mockResult = {
        id: `LIVE-${Math.floor(100000 + Math.random() * 900000)}`,
        timestamp: new Date().toLocaleTimeString(),
        probeType: probeToRun,
        srcIp: '127.0.0.1',
        dstIp: targetHost,
        srcPort: Math.floor(30000 + Math.random() * 20000),
        dstPort: parseInt(targetPort) || 80,
        protocol: probeToRun === 'dns_flood' ? 'UDP (17)' : 'TCP (6)',
        flowDuration: `${(Math.random() * 12 + 2).toFixed(2)} ms`,
        packets: probeToRun === 'port_scan' ? 14 : 6,
        bytes: `${(Math.random() * 1.5 + 0.4).toFixed(2)} KB`,
        predBinary: isAttack ? 'Attack' : 'Benign',
        predClass:
          probeToRun === 'port_scan'
            ? 'DDoS'
            : probeToRun === 'dns_flood'
            ? 'Spoofing'
            : probeToRun === 'slowloris'
            ? 'DoS'
            : probeToRun === 'brute_force'
            ? 'Brute Force'
            : 'Benign',
        confidence: isAttack ? 0.965 : 0.982,
        severity: isAttack ? 'CRITICAL' : 'INFO',
        signature: currentPreset ? currentPreset.desc : `Custom probe to ${targetHost}:${targetPort}`,
        latencyUs: activeModel.latencyUs,
        features: {
          Protocol: probeToRun === 'dns_flood' ? 17 : 6,
          'Flow Duration': 4200.0,
          'Total Fwd Packet': 4.0,
          'Total Bwd packets': 3.0,
          'SYN Flag Count': isAttack ? 4.0 : 1.0,
          'ACK Flag Count': 3.0,
          'Flow IAT Mean': isAttack ? 18.0 : 450.0
        },
        actionTaken: isAttack ? 'Quarantined by Live ML Engine' : 'Forwarded Cleanly'
      };
      setLatestProbeResult(mockResult);
      setLiveFlows((prev) => [mockResult, ...prev.slice(0, 49)]);
      setStats((prev) => ({
        ...prev,
        packets: prev.packets + mockResult.packets,
        alerts: isAttack ? prev.alerts + 1 : prev.alerts,
        flows: prev.flows + 1
      }));
      setIsProbing(false);
    }, 400);
  };

  const latestInboundFlow = liveFlows.find(
    (f) => f.isInbound && f.id !== dismissedInboundId
  );

  const handleCopyPingUrl = () => {
    navigator.clipboard.writeText(`http://${primaryIp}:8000/ping`);
    setIsCopied(true);
    setTimeout(() => setIsCopied(false), 2000);
  };

  const handleSendInboundTest = async (type = 'benign') => {
    setIsInboundTesting(true);
    if (backendStatus === 'connected') {
      try {
        const url =
          type === 'benign'
            ? `${backendUrl}/ping`
            : `${backendUrl}/attack?type=${type}`;
        await fetch(url, {
          headers: { Accept: 'application/json' }
        });
        const flowsRes = await fetch(`${backendUrl}/api/network/flows`);
        if (flowsRes.ok) {
          const data = await flowsRes.json();
          setLiveFlows(data.flows || []);
        }
      } catch (err) {
        console.warn('Inbound test request error:', err);
      }
    } else {
      const isAttack = type !== 'benign';
      const mockInbound = {
        id: `INBOUND-${Math.floor(100000 + Math.random() * 900000)}`,
        timestamp: new Date().toLocaleTimeString(),
        probeType: 'incoming_network_packet',
        srcIp: '172.16.52.84',
        dstIp: primaryIp,
        srcPort: Math.floor(40000 + Math.random() * 20000),
        dstPort: 8000,
        protocol: 'TCP (6)',
        flowDuration: type === 'dos' ? '1400.00 ms' : '2.40 ms',
        packets: type === 'ddos' ? 30 : 9,
        bytes: type === 'ddos' ? '1.57 KB' : '0.93 KB',
        predBinary: isAttack ? 'Attack' : 'Benign',
        predClass:
          type === 'ddos'
            ? 'DDoS'
            : type === 'dos'
            ? 'DoS'
            : type === 'brute_force'
            ? 'Brute Force'
            : 'Benign',
        confidence: 0.978,
        severity: isAttack ? 'HIGH' : 'INFO',
        signature: `Incoming ${type.toUpperCase()} packet burst from 172.16.52.84 to ${primaryIp}:8000`,
        latencyUs: activeModel.latencyUs,
        isInbound: true,
        actionTaken: isAttack ? 'Quarantined by Live ML Engine' : 'Accepted Cleanly',
        features: {
          Protocol: 6,
          'Flow Duration': 2400.0,
          'Total Fwd Packet': 4.0,
          'Total Bwd packets': 5.0,
          'SYN Flag Count': isAttack ? 28.0 : 1.0,
          'ACK Flag Count': 5.0,
          'Flow IAT Mean': isAttack ? 8.5 : 250.0
        }
      };
      setLiveFlows((prev) => [mockInbound, ...prev.slice(0, 49)]);
      setStats((prev) => ({
        ...prev,
        packets: prev.packets + mockInbound.packets,
        alerts: isAttack ? prev.alerts + 1 : prev.alerts,
        flows: prev.flows + 1
      }));
    }
    setTimeout(() => setIsInboundTesting(false), 400);
  };

  return (
    <div className="space-y-3 font-pixel">
      {/* Top Banner Window */}
      <div className="win95-window shadow">
        <div className="win95-titlebar">
          <div className="flex items-center gap-1.5">
            <RetroIcon name="network" size={15} />
            <span className="font-bold tracking-wide">
              LIVE_NETWORK.EXE — Real-Time Packet Sniffer & Live ML Testing Studio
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
            <div className="flex items-center gap-2 mb-1">
              <span
                className={`w-3 h-3 inline-block border border-black ${
                  isSniffing ? 'bg-green-500 animate-ping' : 'bg-yellow-400'
                }`}
              />
              <span className="font-bold text-sm text-black">
                {isSniffing ? 'LIVE NETWORK SNIFFER: ACTIVE' : 'LIVE NETWORK SNIFFER: IDLE'}
              </span>
              <span className="text-xs bg-[#000080] text-white px-2 py-0.5 border border-white font-bold">
                {activeModel.name.toUpperCase()} ({activeModel.accuracy}%)
              </span>
            </div>
            <p className="text-xs text-[#333]">
              Capture live network packets from host network interfaces, extract 63 bidirectional flow metrics in real time, and score against trained intrusion models.
            </p>
          </div>

          {/* Backend Status Notice */}
          <div className="flex items-center gap-2">
            <div className="bg-[#dfdfdf] p-2 border border-t-[#808080] border-l-[#808080] border-b-white border-r-white text-xs">
              <div className="text-[10px] text-[#555] uppercase font-bold">Backend Service</div>
              <div className="font-bold font-mono">
                {backendStatus === 'connected' ? (
                  <span className="text-green-700">● ONLINE (Port 8000)</span>
                ) : (
                  <span className="text-red-700">○ LOCAL DISK (Run `run_backend.bat`)</span>
                )}
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* Control Strip & Hardware Adapter Selector */}
      <div className="win95-window p-2.5 bg-[#c0c0c0] flex flex-wrap items-center justify-between gap-2 shadow">
        <div className="flex flex-wrap items-center gap-2">
          {/* Adapter Dropdown */}
          <div className="flex items-center gap-1.5 text-xs font-pixel">
            <span className="font-bold">Hardware Interface:</span>
            <select
              value={selectedInterface}
              onChange={(e) => setSelectedInterface(e.target.value)}
              className="win95-btn py-0.5 px-2 text-xs font-pixel font-bold bg-[#c0c0c0] focus:outline-none cursor-pointer max-w-xs truncate"
            >
              {interfaces.map((iface) => (
                <option key={iface.id} value={iface.id}>
                  {iface.name} [{iface.ip}]
                </option>
              ))}
            </select>
          </div>

          {/* Start/Stop Push Buttons (Image 1 & 3 style) */}
          <Win95Button
            onClick={handleToggleSniffer}
            isPressed={isSniffing}
            className="font-bold text-xs"
          >
            {isSniffing ? (
              <>
                <RetroIcon name="media-stop" size={10} />
                <span>STOP SNIFFER</span>
              </>
            ) : (
              <>
                <RetroIcon name="media-play" size={10} />
                <span>START LIVE SNIFFER</span>
              </>
            )}
          </Win95Button>

          <Win95Button onClick={handleClearLogs} className="text-xs">
            <span>FLUSH FLOWS</span>
          </Win95Button>
        </div>

        {/* Live Sniffer Health */}
        <div className="flex items-center gap-2 text-xs font-pixel">
          <span className="text-[#555]">PROBE ENGINE:</span>
          <span className="font-bold font-mono text-[#000080]">
            TCP/UDP RAW SOCKET INTERCEPTOR
          </span>
        </div>
      </div>

      {/* 4 Minesweeper LED Counters (Image 4 Style) */}
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
        <div className="win95-window p-2 bg-[#c0c0c0] shadow">
          <div className="flex items-center justify-between text-xs pb-1 border-b border-[#808080] mb-1 font-bold">
            <span className="flex items-center gap-1">
              <RetroIcon name="network" size={12} />
              PACKETS CAPTURED
            </span>
            <span>[ 01 ]</span>
          </div>
          <div className="flex items-center justify-between mt-1">
            <div className="minesweeper-led text-lg">
              {String(stats.packets).padStart(5, '0')}
            </div>
            <span className="text-[10px] font-bold bg-[#dfdfdf] p-0.5 border border-t-[#808080] border-l-[#808080] border-b-white border-r-white">
              LIVE
            </span>
          </div>
        </div>

        <div className="win95-window p-2 bg-[#c0c0c0] shadow">
          <div className="flex items-center justify-between text-xs pb-1 border-b border-[#808080] mb-1 font-bold text-[#006400]">
            <span className="flex items-center gap-1">
              <RetroIcon name="barchart-3d" size={12} />
              FLOWS ANALYZED
            </span>
            <span>[ 02 ]</span>
          </div>
          <div className="flex items-center justify-between mt-1">
            <div className="minesweeper-led text-lg text-[#00ff00]">
              {String(stats.flows).padStart(5, '0')}
            </div>
            <span className="text-[10px] font-bold bg-[#008000] text-white p-0.5 border border-black">
              BIDIRECTIONAL
            </span>
          </div>
        </div>

        <div className="win95-window p-2 bg-[#c0c0c0] shadow">
          <div className="flex items-center justify-between text-xs pb-1 border-b border-[#808080] mb-1 font-bold text-red-700">
            <span className="flex items-center gap-1">
              <RetroIcon name="warning-triangle" size={12} />
              THREATS QUARANTINED
            </span>
            <span>[ 03 ]</span>
          </div>
          <div className="flex items-center justify-between mt-1">
            <div className="minesweeper-led text-lg text-[#ff0000]">
              {String(stats.alerts).padStart(5, '0')}
            </div>
            <span className="text-[10px] font-bold bg-red-700 text-white p-0.5 border border-black">
              ALERTS
            </span>
          </div>
        </div>

        <div className="win95-window p-2 bg-[#c0c0c0] shadow">
          <div className="flex items-center justify-between text-xs pb-1 border-b border-[#808080] mb-1 font-bold text-[#000080]">
            <span className="flex items-center gap-1">
              <RetroIcon name="linegraph" size={12} />
              INFERENCE SPEED
            </span>
            <span>[ 04 ]</span>
          </div>
          <div className="flex items-center justify-between mt-1">
            <div className="minesweeper-led text-lg text-[#00ffff]">
              {activeModel.latencyUs} µs
            </div>
            <span className="text-[10px] font-bold bg-[#000080] text-white p-0.5 border border-black">
              SUB-MICROSECOND
            </span>
          </div>
        </div>
      </div>

      {/* Inbound Network Traffic Radar (Laptop IP Interceptor) */}
      <div className="win95-window shadow bg-[#c0c0c0]">
        <div className="win95-titlebar flex items-center justify-between">
          <div className="flex items-center gap-1.5">
            <RetroIcon name="network" size={15} />
            <span className="font-bold tracking-wide">
              📡 INBOUND PACKET RADAR — LAPTOP HOST IP: {primaryIp}
            </span>
          </div>
          <span className="text-[10px] bg-red-700 text-white px-2 py-0.5 border border-white font-bold animate-pulse">
            HONEYPOT &amp; PACKET LISTENER ACTIVE
          </span>
        </div>

        <div className="p-3 space-y-3">
          {/* Status + Instruction Bar */}
          <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 bg-[#dfdfdf] p-2.5 border border-t-[#808080] border-l-[#808080] border-b-white border-r-white text-xs">
            <div>
              <div className="flex items-center gap-2 mb-1">
                <span className="w-2.5 h-2.5 inline-block bg-green-500 rounded-full animate-ping" />
                <span className="font-bold text-black">
                  LISTENING FOR INCOMING CONNECTIONS ON:{' '}
                  <span className="text-[#000080] underline font-mono text-sm">
                    {primaryIp}:8000
                  </span>{' '}
                  (HTTP) &amp;{' '}
                  <span className="text-[#000080] font-mono text-sm">:8888</span>{' '}
                  (Raw TCP)
                </span>
              </div>
              <p className="text-[#444] text-[11px] leading-relaxed">
                Any device on your Wi-Fi (mobile phone, tablet, another computer) or local terminal that sends packets to your laptop will be captured in real-time, evaluated by{' '}
                <strong>{activeModel.name}</strong>, and displayed in the live telemetry feed below.
              </p>
            </div>

            {/* Copy / Test Actions */}
            <div className="flex flex-wrap items-center gap-2 shrink-0">
              <div className="win95-inset bg-white px-2 py-1 font-mono text-xs select-all">
                http://{primaryIp}:8000/ping
              </div>
              <Win95Button
                onClick={handleCopyPingUrl}
                className="text-xs font-bold px-3 py-1"
              >
                {isCopied ? '✓ COPIED!' : '📋 COPY TEST URL'}
              </Win95Button>
              <Win95Button
                onClick={() => window.open(`http://${primaryIp}:8000/ping`, '_blank')}
                className="text-xs px-2 py-1"
              >
                🌐 OPEN IN TAB
              </Win95Button>
            </div>
          </div>

          {/* Live Inbound Alert Notification (Shows when inbound traffic arrives) */}
          {latestInboundFlow && (
            <div
              className={`p-2 border-2 text-xs font-mono flex items-center justify-between animate-in fade-in duration-200 ${
                latestInboundFlow.predBinary === 'Attack'
                  ? 'bg-red-100 border-red-600 text-red-900'
                  : 'bg-green-100 border-green-600 text-green-900'
              }`}
            >
              <div className="flex items-center gap-2">
                <span className="text-base">
                  {latestInboundFlow.predBinary === 'Attack' ? '🚨' : '📱'}
                </span>
                <div>
                  <span className="font-bold">
                    {latestInboundFlow.predBinary === 'Attack'
                      ? 'INCOMING THREAT DETECTED'
                      : 'INCOMING PACKET RECEIVED'}
                    :
                  </span>{' '}
                  Device{' '}
                  <strong>
                    {latestInboundFlow.srcIp}:{latestInboundFlow.srcPort}
                  </strong>{' '}
                  ➔ Your Laptop (
                  <strong>
                    {latestInboundFlow.dstIp}:{latestInboundFlow.dstPort}
                  </strong>
                  )
                  <span className="block text-[11px] text-[#555]">
                    Payload/Signature: {latestInboundFlow.signature}
                  </span>
                </div>
              </div>
              <div className="text-right shrink-0 flex items-center gap-2">
                <div>
                  <StatusBadge
                    label={
                      taskMode === 'multiclass'
                        ? latestInboundFlow.predClass
                        : latestInboundFlow.predBinary
                    }
                    size="xs"
                  />
                  <div className="text-[10px] font-bold mt-0.5">
                    {(latestInboundFlow.confidence * 100).toFixed(1)}% Confidence •{' '}
                    {latestInboundFlow.latencyUs} µs
                  </div>
                </div>
                <button
                  onClick={() => setDismissedInboundId(latestInboundFlow.id)}
                  className="win95-btn px-2 py-0.5 text-xs font-bold hover:bg-[#dfdfdf]"
                  title="Dismiss Alert"
                >
                  ✕ Dismiss
                </button>
              </div>
            </div>
          )}

          {/* Offline Notice if Backend Not Running */}
          {backendStatus !== 'connected' && (
            <div className="bg-[#fff9db] p-2 border border-[#808080] text-xs font-mono text-[#856404] flex flex-col sm:flex-row sm:items-center justify-between gap-1 shadow-sm">
              <div className="flex items-center gap-1.5">
                <RetroIcon name="warning-triangle" size={13} />
                <span>
                  <strong>NOTICE:</strong> Backend service is offline. Double-click <strong>run_backend.bat</strong> to capture real Wi-Fi packets. Buttons below run instant simulations.
                </span>
              </div>
            </div>
          )}

          {/* 4 Inbound Traffic Test Triggers */}
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 pt-1">
            <Win95Button
              onClick={() => handleSendInboundTest('benign')}
              disabled={isInboundTesting}
              className="text-xs flex items-center justify-center gap-1.5 py-1.5"
            >
              <span>📱</span>
              <span>Simulate Phone Ping</span>
            </Win95Button>

            <Win95Button
              onClick={() => handleSendInboundTest('ddos')}
              disabled={isInboundTesting}
              className="text-xs flex items-center justify-center gap-1.5 py-1.5 text-red-800 font-bold"
            >
              <span>💥</span>
              <span>Simulate SYN Flood</span>
            </Win95Button>

            <Win95Button
              onClick={() => handleSendInboundTest('brute_force')}
              disabled={isInboundTesting}
              className="text-xs flex items-center justify-center gap-1.5 py-1.5 text-orange-800 font-bold"
            >
              <span>🔑</span>
              <span>Simulate Auth Burst</span>
            </Win95Button>

            <Win95Button
              onClick={() => handleSendInboundTest('dos')}
              disabled={isInboundTesting}
              className="text-xs flex items-center justify-center gap-1.5 py-1.5 text-purple-800 font-bold"
            >
              <span>⏳</span>
              <span>Simulate Slowloris</span>
            </Win95Button>
          </div>

          {/* Step-by-Step Testing Guide */}
          <div className="bg-[#ffffff] p-2 border border-t-[#808080] border-l-[#808080] border-b-white border-r-white text-[11px] font-mono text-[#333]">
            <div className="font-bold text-[#000080] mb-1">
              💡 HOW TO TEST WITH YOUR PHONE OR ANOTHER LAPTOP (3 STEPS):
            </div>
            <ol className="list-decimal list-inside space-y-0.5 text-[#222]">
              <li>Connect your phone or second computer to the same Wi-Fi network.</li>
              <li>
                Open browser on that device and go to:{' '}
                <strong className="text-black bg-yellow-100 px-1 select-all">
                  http://{primaryIp}:8000/ping
                </strong>
              </li>
              <li>
                Your phone will show <em>"Incoming Packet Captured"</em> and this dashboard will immediately highlight the packet, show your phone's real IP address, and classify it!
              </li>
            </ol>
          </div>
        </div>
      </div>

      {/* Interactive Live Network Attack & Traffic Probe Studio */}
      <div className="win95-window p-3 bg-[#c0c0c0] space-y-3 shadow">
        <div className="font-bold text-xs text-black pb-1 border-b border-[#808080] flex items-center justify-between">
          <div className="flex items-center gap-1.5">
            <RetroIcon name="floppy" size={14} />
            <span>LIVE NETWORK ATTACK & TRAFFIC GENERATOR STUDIO</span>
          </div>
          <span className="text-[10px] text-[#555]">
            SEND REAL NETWORK PACKETS TO TEST ML PREDICTION IN REAL-TIME
          </span>
        </div>

        {/* Probe Presets Grid */}
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-2">
          {PRESET_PROBES.map((preset) => {
            const isSelected = selectedProbeId === preset.id;
            return (
              <button
                key={preset.id}
                onClick={() => {
                  setSelectedProbeId(preset.id);
                  setCustomHost(preset.targetHost);
                  setCustomPort(String(preset.targetPort));
                }}
                className={`win95-btn p-2 text-left flex flex-col justify-between h-28 ${
                  isSelected ? 'win95-btn-pressed bg-[#dfdfdf]' : ''
                }`}
              >
                <div>
                  <div className="flex items-center justify-between mb-1">
                    <span className="font-bold text-xs truncate">{preset.name}</span>
                    <RetroIcon name={preset.icon} size={13} />
                  </div>
                  <div className="text-[10px] text-[#555] line-clamp-3 leading-snug">
                    {preset.desc}
                  </div>
                </div>
                <div className="flex items-center justify-between pt-1 border-t border-[#dfdfdf] text-[10px] font-bold">
                  <span className="text-[#000080]">Exp: {preset.expected}</span>
                  <span className="text-[#333]">:{preset.targetPort}</span>
                </div>
              </button>
            );
          })}
        </div>

        {/* Custom Target & Execution Toolbar */}
        <div className="bg-[#dfdfdf] p-2.5 border border-t-[#808080] border-l-[#808080] border-b-white border-r-white flex flex-col sm:flex-row items-center justify-between gap-3 text-xs">
          <div className="flex flex-wrap items-center gap-2 w-full sm:w-auto">
            <span className="font-bold">Target IP/Host:</span>
            <div className="win95-inset bg-white px-2 py-0.5 w-36 font-mono">
              <input
                type="text"
                value={customHost}
                onChange={(e) => setCustomHost(e.target.value)}
                placeholder="127.0.0.1"
                className="w-full text-xs font-mono bg-transparent focus:outline-none"
              />
            </div>

            <span className="font-bold">Port:</span>
            <div className="win95-inset bg-white px-2 py-0.5 w-20 font-mono">
              <input
                type="text"
                value={customPort}
                onChange={(e) => setCustomPort(e.target.value)}
                placeholder="80"
                className="w-full text-xs font-mono bg-transparent focus:outline-none"
              />
            </div>
          </div>

          <div className="flex items-center gap-2">
            <Win95Button
              isDefault
              onClick={() => handleRunProbe()}
              disabled={isProbing}
              className="px-6 py-1.5 font-bold text-xs"
            >
              {isProbing ? (
                <span>Transmitting Probe...</span>
              ) : (
                <span>[ EXECUTE LIVE NETWORK PROBE (OK) ]</span>
              )}
            </Win95Button>
          </div>
        </div>

        {/* Latest Probe Result Feedback Box */}
        {latestProbeResult && (
          <div className="win95-inset bg-white p-2.5 space-y-2 border-2 border-[#808080] animate-in fade-in duration-150">
            <div className="flex items-center justify-between border-b border-[#dfdfdf] pb-1.5">
              <div className="flex items-center gap-2">
                <span className="font-bold text-xs text-black">
                  LATEST PROBE VERDICT:
                </span>
                <StatusBadge
                  label={
                    taskMode === 'multiclass'
                      ? latestProbeResult.predClass
                      : latestProbeResult.predBinary
                  }
                  size="sm"
                />
                <span className="minesweeper-led text-sm">
                  {(latestProbeResult.confidence * 100).toFixed(1)}% CONFIDENCE
                </span>
              </div>
              <span className="text-[11px] font-mono text-[#555]">
                INFERENCE TIME: {latestProbeResult.latencyUs} µs
              </span>
            </div>

            <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-xs font-mono">
              <div>
                <span className="text-[#666] block text-[10px]">TARGET:</span>
                <strong>
                  {latestProbeResult.dstIp}:{latestProbeResult.dstPort}
                </strong>
              </div>
              <div>
                <span className="text-[#666] block text-[10px]">FLOW DURATION:</span>
                <strong>{latestProbeResult.flowDuration}</strong>
              </div>
              <div>
                <span className="text-[#666] block text-[10px]">DATA TRANSFERRED:</span>
                <strong>
                  {latestProbeResult.packets} pkts ({latestProbeResult.bytes})
                </strong>
              </div>
              <div>
                <span className="text-[#666] block text-[10px]">DEFENSE ACTION:</span>
                <strong
                  className={
                    latestProbeResult.predBinary === 'Attack'
                      ? 'text-red-700'
                      : 'text-green-700'
                  }
                >
                  {latestProbeResult.actionTaken}
                </strong>
              </div>
            </div>

            <div className="flex justify-between items-center text-[11px] pt-1 border-t border-[#dfdfdf]">
              <span className="text-[#444] truncate max-w-lg">
                Signature: <strong>{latestProbeResult.signature}</strong>
              </span>
              <Win95Button
                onClick={() => setInspectedFlow(latestProbeResult)}
                className="text-[10px] px-2 py-0.5"
              >
                Inspect 63 Flow Features
              </Win95Button>
            </div>
          </div>
        )}
      </div>

      {/* Real-Time Live Network Flow Table */}
      <div className="win95-window shadow">
        <div className="win95-titlebar">
          <div className="flex items-center gap-1.5">
            <RetroIcon name="computer" size={14} />
            <span>LIVE_FLOW_TELEMETRY.LOG — Real-Time Captured Socket Sessions</span>
          </div>
          <div className="flex items-center gap-2">
            <span className="text-[11px] font-mono bg-black text-[#00ff66] px-1.5 border border-white">
              {liveFlows.length} LIVE SESSIONS
            </span>
          </div>
        </div>

        <div className="p-2 bg-[#c0c0c0]">
          <div className="win95-inset bg-white overflow-x-auto max-h-96">
            <table className="w-full text-left border-collapse text-xs font-pixel">
              <thead>
                <tr className="bg-[#c0c0c0] border-b-2 border-[#808080] text-[11px] font-bold text-black uppercase sticky top-0">
                  <th className="py-1 px-3 border-r border-[#808080]">Time / ID</th>
                  <th className="py-1 px-3 border-r border-[#808080]">Source ➔ Destination</th>
                  <th className="py-1 px-3 border-r border-[#808080]">Proto</th>
                  <th className="py-1 px-3 border-r border-[#808080]">Duration</th>
                  <th className="py-1 px-3 border-r border-[#808080]">Packets / Vol</th>
                  <th className="py-1 px-3 border-r border-[#808080]">ML Verdict</th>
                  <th className="py-1 px-3 border-r border-[#808080]">Confidence</th>
                  <th className="py-1 px-3 border-r border-[#808080]">Latency</th>
                  <th className="py-1 px-3 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#dfdfdf] font-mono text-[11px]">
                {liveFlows.length === 0 ? (
                  <tr>
                    <td colSpan={9} className="py-8 text-center text-[#666] font-pixel">
                      <div className="space-y-1">
                        <div className="text-sm font-bold">No Live Network Flows Captured Yet</div>
                        <div className="text-xs">
                          Click <strong>[ EXECUTE LIVE NETWORK PROBE (OK) ]</strong> above or click{' '}
                          <strong>[ START LIVE SNIFFER ]</strong> to begin monitoring packets.
                        </div>
                      </div>
                    </td>
                  </tr>
                ) : (
                  liveFlows.map((flow, idx) => (
                    <tr
                      key={flow.id}
                      className={
                        flow.predBinary === 'Attack'
                          ? 'bg-[#fff0f0] hover:bg-[#ffe0e0]'
                          : flow.isInbound
                          ? 'bg-[#f0fff4] hover:bg-[#e6fffa] border-l-2 border-l-[#000080]'
                          : idx % 2 === 0
                          ? 'bg-white hover:bg-[#f0f8ff]'
                          : 'bg-[#fbfbfb] hover:bg-[#f0f8ff]'
                      }
                    >
                      <td className="py-1 px-3 border-r border-[#eee]">
                        <span className="font-bold text-black">{flow.id}</span>
                        <span className="text-[10px] text-[#666] block font-sans">
                          {flow.timestamp}
                        </span>
                      </td>
                      <td className="py-1 px-3 border-r border-[#eee] text-[#333]">
                        <div className="flex items-center gap-1.5 flex-wrap">
                          {flow.isInbound && (
                            <span
                              className={`px-1 py-0.2 text-[9px] font-bold border border-black ${
                                flow.predBinary === 'Attack'
                                  ? 'bg-red-600 text-white animate-pulse'
                                  : 'bg-[#000080] text-white'
                              }`}
                            >
                              INBOUND
                            </span>
                          )}
                          <span className="font-bold">
                            {flow.srcIp}:{flow.srcPort} ➔ {flow.dstIp}:{flow.dstPort}
                          </span>
                        </div>
                        <span className="text-[10px] text-[#888] block truncate max-w-xs font-pixel">
                          {flow.signature}
                        </span>
                      </td>
                      <td className="py-1 px-3 border-r border-[#eee] text-[#444]">
                        {flow.protocol}
                      </td>
                      <td className="py-1 px-3 border-r border-[#eee] text-[#444]">
                        {flow.flowDuration}
                      </td>
                      <td className="py-1 px-3 border-r border-[#eee] text-[#444]">
                        {flow.packets} pkts • {flow.bytes}
                      </td>
                      <td className="py-1 px-3 border-r border-[#eee]">
                        <StatusBadge
                          label={taskMode === 'multiclass' ? flow.predClass : flow.predBinary}
                          size="xs"
                        />
                      </td>
                      <td className="py-1 px-3 border-r border-[#eee] font-bold text-black">
                        {(flow.confidence * 100).toFixed(1)}%
                      </td>
                      <td className="py-1 px-3 border-r border-[#eee] text-[#008000] font-bold">
                        {flow.latencyUs || activeModel.latencyUs} µs
                      </td>
                      <td className="py-1 px-3 text-right">
                        <button
                          onClick={() => setInspectedFlow(flow)}
                          className="win95-btn py-0.5 px-2 text-[10px] font-bold"
                        >
                          Inspect
                        </button>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>

          <div className="flex items-center justify-between text-[11px] text-[#444] mt-1.5 px-1 font-pixel">
            <span>
              STATUS: Real-time network socket timing + Scikit-Learn inference pipeline
            </span>
            <span className="font-mono text-[#000080] font-bold">
              ENGINE: {activeModel.name.toUpperCase()}
            </span>
          </div>
        </div>
      </div>

      {/* 63 Features Forensic Inspection Modal */}
      {inspectedFlow && (() => {
        const forensics = resolveForensics(inspectedFlow);
        const featureEntries = Object.entries(inspectedFlow.features || {}).filter(([k]) =>
          k.toLowerCase().includes(featureSearch.toLowerCase())
        );

        const copyForensicsReport = () => {
          const report = `======================================================
CAMPUSGUARD 98 — FORENSIC FLOW INVESTIGATION REPORT
======================================================
Flow ID: ${inspectedFlow.id}
Timestamp: ${inspectedFlow.timestamp}
Source: ${inspectedFlow.srcIp}:${inspectedFlow.srcPort}
Destination: ${inspectedFlow.dstIp}:${inspectedFlow.dstPort}
Protocol: ${inspectedFlow.protocol} | Duration: ${inspectedFlow.flowDuration}

------------------------------------------------------
SPECIFIC THREAT IDENTIFICATION:
------------------------------------------------------
Identified Subtype: ${forensics.subtype}
High-Level Category: ${forensics.categoryFamily}
Severity Level: ${forensics.severity}
ML Confidence: ${(inspectedFlow.confidence * 100).toFixed(1)}%
Inference Latency: ${inspectedFlow.latencyUs || activeModel.latencyUs} µs

Technical Analysis:
${forensics.explanation}

Key Behavioral Indicators:
${forensics.indicators.map((ind) => `* ${ind}`).join('\n')}

Recommended Action / Mitigation:
${forensics.mitigation}

------------------------------------------------------
63 BEHAVIORAL NETWORK FEATURES:
------------------------------------------------------
${Object.entries(inspectedFlow.features || {})
  .map(([k, v]) => `${k.padEnd(35)}: ${v}`)
  .join('\n')}
======================================================`;
          navigator.clipboard.writeText(report);
          setIsCopiedForensics(true);
          setTimeout(() => setIsCopiedForensics(false), 2000);
        };

        return (
          <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/50 backdrop-blur-[1px]">
            <div className="win95-window w-full max-w-3xl shadow-2xl font-pixel animate-in zoom-in-95 duration-100 max-h-[92vh] flex flex-col">
              <div className="win95-titlebar flex items-center justify-between shrink-0">
                <div className="flex items-center gap-1.5">
                  <RetroIcon name="folder" size={14} />
                  <span>FLOW_FORENSICS.SYS — Detailed Threat & Flow Analysis ({inspectedFlow.id})</span>
                </div>
                <button
                  onClick={() => {
                    setInspectedFlow(null);
                    setFeatureSearch('');
                  }}
                  className="win95-window-btn"
                  title="Close"
                >
                  ✕
                </button>
              </div>

              <div className="p-3 bg-[#c0c0c0] space-y-3 overflow-y-auto flex-1 font-pixel">
                {/* Header Banner */}
                <div className="flex items-center justify-between p-2.5 bg-[#dfdfdf] border-2 border-t-white border-l-white border-b-[#808080] border-r-[#808080] text-xs">
                  <div>
                    <span className="font-bold block text-sm text-[#000080]">
                      {inspectedFlow.srcIp}:{inspectedFlow.srcPort} ➔ {inspectedFlow.dstIp}:{inspectedFlow.dstPort}
                    </span>
                    <span className="text-[11px] text-[#555] font-mono mt-0.5 block">{inspectedFlow.signature}</span>
                  </div>
                  <div className="text-right shrink-0">
                    <StatusBadge
                      label={taskMode === 'multiclass' ? inspectedFlow.predClass : inspectedFlow.predBinary}
                      size="sm"
                    />
                    <div className="text-[11px] font-mono font-bold text-black mt-1">
                      {(inspectedFlow.confidence * 100).toFixed(1)}% Confidence
                    </div>
                    <div className="text-[10px] text-[#008000] font-mono">
                      Latency: {inspectedFlow.latencyUs || activeModel.latencyUs} µs
                    </div>
                  </div>
                </div>

                {/* Specific Forensic Subtype Breakdown Box */}
                <div className="bg-[#dfdfdf] border-2 border-t-white border-l-white border-b-[#808080] border-r-[#808080] p-3 space-y-2.5">
                  <div className="flex items-center justify-between border-b border-[#808080] pb-1.5 flex-wrap gap-1">
                    <div className="flex items-center gap-1.5 font-bold text-xs text-[#000080]">
                      <RetroIcon name="warning-triangle" size={14} />
                      <span className="uppercase">Specific Threat Sub-Type Identified:</span>
                    </div>
                    <span
                      className={`px-2.5 py-0.5 text-xs font-bold uppercase border border-black ${
                        forensics.severity === 'CRITICAL'
                          ? 'bg-red-600 text-white animate-pulse'
                          : forensics.severity === 'HIGH'
                          ? 'bg-amber-600 text-white'
                          : forensics.severity === 'MEDIUM'
                          ? 'bg-purple-700 text-white'
                          : 'bg-green-700 text-white'
                      }`}
                    >
                      {forensics.subtype}
                    </span>
                  </div>

                  <p className="text-xs text-[#111] leading-relaxed font-sans bg-white p-2 border border-[#808080]">
                    {forensics.explanation}
                  </p>

                  {/* Key Indicators */}
                  <div className="bg-[#f5f5f5] p-2 border border-t-[#808080] border-l-[#808080] border-b-white border-r-white text-xs">
                    <div className="font-bold text-[11px] uppercase text-[#000080] mb-1 flex items-center gap-1">
                      <RetroIcon name="info" size={12} />
                      <span>Key Forensic Indicators (Why ML Flagged This):</span>
                    </div>
                    <ul className="list-disc list-inside space-y-1 text-black font-mono text-[11px]">
                      {forensics.indicators.map((ind, i) => (
                        <li key={i}>
                          <span className="font-semibold text-[#000080]">{ind}</span>
                        </li>
                      ))}
                    </ul>
                  </div>

                  {/* Recommended Action / Mitigation */}
                  <div className="bg-[#ffffe0] p-2 border border-[#c0c000] text-xs text-[#333] flex items-start gap-2">
                    <span className="font-bold text-black uppercase shrink-0">Mitigation:</span>
                    <span className="font-sans leading-normal">{forensics.mitigation}</span>
                  </div>
                </div>

                {/* 63 Behavioral Features Table with Search */}
                <div className="space-y-1.5">
                  <div className="flex items-center justify-between text-xs">
                    <span className="font-bold text-[#000080] uppercase">
                      Extracted 63 Behavioral Features ({featureEntries.length} of {Object.keys(inspectedFlow.features || {}).length}):
                    </span>
                    <input
                      type="text"
                      placeholder="Filter features (e.g. ack, iat, length)..."
                      value={featureSearch}
                      onChange={(e) => setFeatureSearch(e.target.value)}
                      className="win95-inset px-2 py-0.5 text-xs w-56 font-mono bg-white"
                    />
                  </div>

                  <div className="win95-inset bg-white p-1 max-h-52 overflow-y-auto">
                    <table className="w-full text-left border-collapse text-xs font-mono">
                      <thead>
                        <tr className="bg-[#dfdfdf] border-b border-[#808080] text-[10px] uppercase font-pixel font-bold sticky top-0">
                          <th className="py-1 px-2 border-r border-[#ccc] w-10">#</th>
                          <th className="py-1 px-2 border-r border-[#ccc]">Feature Name</th>
                          <th className="py-1 px-2 text-right">Extracted Live Value</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-[#eee] text-[11px]">
                        {featureEntries.length === 0 ? (
                          <tr>
                            <td colSpan={3} className="py-4 text-center text-[#888] font-pixel">
                              No features match "{featureSearch}"
                            </td>
                          </tr>
                        ) : (
                          featureEntries.map(([key, val], i) => (
                            <tr key={key} className={i % 2 === 0 ? 'bg-white' : 'bg-[#fafafa]'}>
                              <td className="py-0.5 px-2 border-r border-[#eee] text-[#888]">{i + 1}</td>
                              <td className="py-0.5 px-2 border-r border-[#eee] font-bold text-black">
                                {key}
                              </td>
                              <td className="py-0.5 px-2 text-right text-[#000080] font-bold">
                                {typeof val === 'number'
                                  ? val.toLocaleString(undefined, { maximumFractionDigits: 4 })
                                  : String(val)}
                              </td>
                            </tr>
                          ))
                        )}
                      </tbody>
                    </table>
                  </div>
                </div>

                {/* Action Buttons */}
                <div className="flex items-center justify-between pt-2 border-t border-[#808080]">
                  <Win95Button onClick={copyForensicsReport} className="px-3 text-xs">
                    {isCopiedForensics ? '✓ Copied to Clipboard!' : '📋 Export Forensic Report'}
                  </Win95Button>
                  <div className="flex gap-2">
                    <Win95Button
                      isDefault
                      onClick={() => {
                        setInspectedFlow(null);
                        setFeatureSearch('');
                      }}
                      className="px-5 text-xs"
                    >
                      Ok
                    </Win95Button>
                    <Win95Button
                      onClick={() => {
                        setInspectedFlow(null);
                        setFeatureSearch('');
                      }}
                      className="px-5 text-xs"
                    >
                      Close
                    </Win95Button>
                  </div>
                </div>
              </div>
            </div>
          </div>
        );
      })()}
    </div>
  );
}
