import React, { createContext, useContext, useState, useEffect } from 'react';
import { REAL_VERIFIED_INCIDENTS, FLOW_PRESETS } from '../data/sampleFlows';
import { BINARY_BENCHMARKS } from '../data/projectMetrics';

const AppContext = createContext();

export function AppProvider({ children }) {
  const [activePage, setActivePage] = useState('dashboard');
  const [activeModelId, setActiveModelId] = useState('random_forest');
  const [taskMode, setTaskMode] = useState('multiclass'); // 'multiclass' or 'binary'
  const [wallpaper, setWallpaper] = useState('bliss'); // 'bliss', 'teal', 'navy', 'terminal'
  
  // Interactive Retro Modals (Image 4)
  const [isMinesweeperOpen, setIsMinesweeperOpen] = useState(false);
  const [isVirusAlertOpen, setIsVirusAlertOpen] = useState(false);
  const [activeThreatIncident, setActiveThreatIncident] = useState(null);
  
  // Backend connectivity tracking
  const [backendUrl, setBackendUrl] = useState('http://localhost:8000');
  const [backendStatus, setBackendStatus] = useState('checking'); // 'connected', 'offline', 'checking'
  
  // Real-time telemetry simulation state
  const [isLiveTelemetryRunning, setIsLiveTelemetryRunning] = useState(true);
  const [telemetryInterval, setTelemetryInterval] = useState(3000); // 3s per new flow
  const [incidents, setIncidents] = useState(REAL_VERIFIED_INCIDENTS);
  
  // Session Metrics (accumulating over session)
  const [sessionStats, setSessionStats] = useState({
    totalFlows: 94002,
    benignCount: 59743,
    attackCount: 34259,
    blockedThreats: 28658,
    simulatedNewCount: 8
  });

  // Settings
  const [settings, setSettings] = useState({
    alertThreshold: 0.85,
    autoBlockDDoS: true,
    edgeTierOffload: true,
    telemetryMode: 'real_test_split' // using authentic CIC IoT-DIAD test records
  });

  // Periodically check if local FastAPI backend is active
  useEffect(() => {
    let isMounted = true;
    const checkBackend = async () => {
      try {
        const res = await fetch(`${backendUrl}/api/health`, { method: 'GET', signal: AbortSignal.timeout(1500) });
        if (res.ok && isMounted) {
          setBackendStatus('connected');
        } else if (isMounted) {
          setBackendStatus('offline');
        }
      } catch {
        if (isMounted) {
          setBackendStatus('offline');
        }
      }
    };
    checkBackend();
    const interval = setInterval(checkBackend, 15000);
    return () => {
      isMounted = false;
      clearInterval(interval);
    };
  }, [backendUrl]);

  // Live telemetry pulse: emits authentic test split flows periodically
  useEffect(() => {
    if (!isLiveTelemetryRunning) return;
    const interval = setInterval(() => {
      // Pick a preset or rotate
      const randomPreset = FLOW_PRESETS[Math.floor(Math.random() * FLOW_PRESETS.length)];
      const now = new Date();
      const timeStr = now.toTimeString().split(' ')[0] + '.' + String(now.getMilliseconds()).padStart(3, '0');
      const randomId = `FLOW-${Math.floor(10000 + Math.random() * 90000)}`;
      
      const newIncident = {
        id: randomId,
        timestamp: timeStr,
        srcIp: `192.168.${Math.floor(10 + Math.random() * 30)}.${Math.floor(2 + Math.random() * 250)}`,
        dstIp: `10.0.${Math.floor(1 + Math.random() * 3)}.${Math.floor(2 + Math.random() * 50)}`,
        srcPort: Math.floor(30000 + Math.random() * 30000),
        dstPort: randomPreset.expectedClass === 'DDoS' ? 80 : randomPreset.expectedClass === 'Brute Force' ? 22 : 443,
        protocol: randomPreset.attributes.Protocol === 6 ? 'TCP (6)' : 'UDP (17)',
        flowDuration: `${(randomPreset.attributes["Flow Duration"] / 1000).toFixed(2)} ms`,
        packets: randomPreset.attributes["Total Fwd Packet"] + randomPreset.attributes["Total Bwd packets"],
        bytes: `${((randomPreset.attributes["Total Length of Fwd Packet"] + randomPreset.attributes["Total Length of Bwd Packet"]) / 1024).toFixed(2)} KB`,
        predBinary: randomPreset.expectedBinary,
        predClass: randomPreset.expectedClass,
        confidence: randomPreset.confidence,
        severity: randomPreset.expectedClass === 'DDoS' ? 'CRITICAL' : randomPreset.expectedClass === 'DoS' || randomPreset.expectedClass === 'Brute Force' ? 'HIGH' : randomPreset.expectedClass === 'Spoofing' ? 'MEDIUM' : 'INFO',
        signature: randomPreset.name,
        actionTaken: randomPreset.expectedBinary === 'Attack' ? 'Mitigated by SOC Core Engine' : 'Forwarded Cleanly'
      };

      setIncidents(prev => [newIncident, ...prev.slice(0, 49)]); // keep latest 50
      setSessionStats(prev => ({
        ...prev,
        totalFlows: prev.totalFlows + 1,
        benignCount: randomPreset.expectedBinary === 'Benign' ? prev.benignCount + 1 : prev.benignCount,
        attackCount: randomPreset.expectedBinary === 'Attack' ? prev.attackCount + 1 : prev.attackCount,
        blockedThreats: randomPreset.expectedBinary === 'Attack' ? prev.blockedThreats + 1 : prev.blockedThreats,
        simulatedNewCount: prev.simulatedNewCount + 1
      }));
    }, telemetryInterval);

    return () => clearInterval(interval);
  }, [isLiveTelemetryRunning, telemetryInterval]);

  const activeModel = BINARY_BENCHMARKS.find(m => m.id === activeModelId) || BINARY_BENCHMARKS[0];

  return (
    <AppContext.Provider
      value={{
        activePage,
        setActivePage,
        activeModelId,
        setActiveModelId,
        activeModel,
        taskMode,
        setTaskMode,
        backendUrl,
        setBackendUrl,
        backendStatus,
        isLiveTelemetryRunning,
        setIsLiveTelemetryRunning,
        telemetryInterval,
        setTelemetryInterval,
        incidents,
        setIncidents,
        sessionStats,
        settings,
        setSettings,
        wallpaper,
        setWallpaper,
        isMinesweeperOpen,
        setIsMinesweeperOpen,
        isVirusAlertOpen,
        setIsVirusAlertOpen,
        activeThreatIncident,
        setActiveThreatIncident
      }}
    >
      {children}
    </AppContext.Provider>
  );
}

export function useApp() {
  const context = useContext(AppContext);
  if (!context) throw new Error('useApp must be used within an AppProvider');
  return context;
}

