import React, { useState } from 'react';
import { AppProvider, useApp } from './context/AppContext';
import Sidebar from './components/layout/Sidebar';
import Taskbar from './components/layout/Taskbar';
import Dashboard from './pages/Dashboard';
import LiveNetwork from './pages/LiveNetwork';
import TrafficAnalysis from './pages/TrafficAnalysis';
import ThreatDetection from './pages/ThreatDetection';
import MLModels from './pages/MLModels';
import ModelPerformance from './pages/ModelPerformance';
import ConfusionMatrix from './pages/ConfusionMatrix';
import DatasetExplorer from './pages/DatasetExplorer';
import PredictionLab from './pages/PredictionLab';
import Settings from './pages/Settings';

function MainContent() {
  const {
    activePage,
    wallpaper
  } = useApp();
  const [isSidebarOpen, setIsSidebarOpen] = useState(false);

  const renderActivePage = () => {
    switch (activePage) {
      case 'dashboard':
        return <Dashboard />;
      case 'live_network':
        return <LiveNetwork />;
      case 'traffic':
        return <TrafficAnalysis />;
      case 'threats':
        return <ThreatDetection />;
      case 'models':
        return <MLModels />;
      case 'performance':
        return <ModelPerformance />;
      case 'confusion':
        return <ConfusionMatrix />;
      case 'dataset':
        return <DatasetExplorer />;
      case 'prediction':
        return <PredictionLab />;
      case 'settings':
        return <Settings />;
      default:
        return <Dashboard />;
    }
  };

  const getWallpaperClass = () => {
    switch (wallpaper) {
      case 'bliss':
        return 'wallpaper-bliss';
      case 'navy':
        return 'wallpaper-navy';
      case 'terminal':
        return 'wallpaper-terminal';
      default:
        return 'wallpaper-teal';
    }
  };

  return (
    <div className={`min-h-screen text-black flex flex-col font-pixel pb-12 transition-all duration-300 ${getWallpaperClass()}`}>
      {/* Main OS Desktop Area (Vertically Stacked with Top Programs Bar - Full Width) */}
      <div className="flex-1 flex flex-col p-2 md:p-3 w-full">
        {/* Programs Explorer Window on Top Side */}
        <Sidebar />

        <main className="flex-1 w-full">
          {renderActivePage()}
        </main>
      </div>

      {/* Authentic Windows 95 Bottom Taskbar */}
      <Taskbar />
    </div>
  );
}

export default function App() {
  return (
    <AppProvider>
      <MainContent />
    </AppProvider>
  );
}
