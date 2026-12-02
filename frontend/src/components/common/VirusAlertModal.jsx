import React from 'react';
import RetroIcon from './RetroIcon';
import Win95Button from './Win95Button';

/**
 * Authentic Retro Intrusion / Virus Warning Dialog
 * Direct recreation of the "VIRUS!! - GhostInTheMachine.exe" window in User Screenshot 4.
 */
export default function VirusAlertModal({ isOpen, onClose, incident, onQuarantine }) {
  if (!isOpen) return null;

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/40 backdrop-blur-[1px]">
      <div className="win95-window shadow-2xl max-w-md w-full font-pixel animate-in zoom-in-95 duration-100 select-none">
        {/* Title Bar */}
        <div className="win95-titlebar flex items-center justify-between">
          <div className="flex items-center gap-1.5 truncate">
            <span className="text-red-300 font-bold">☠</span>
            <span className="font-bold tracking-wider truncate">
              VIRUS!! - GhostInTheMachine.exe
            </span>
          </div>
          <button onClick={onClose} className="win95-window-btn" title="Close Window">
            ✕
          </button>
        </div>

        {/* Window Content */}
        <div className="p-3 bg-[#c0c0c0] space-y-3">
          {/* Eye Graphic Box (Directly from Image 4) */}
          <div className="win95-inset bg-white p-2 flex flex-col items-center justify-center border-2 border-[#808080]">
            <RetroIcon name="virus-eye" size={120} className="text-black" />
            <div className="text-[10px] text-gray-500 font-mono mt-1 tracking-widest">
              [ CAMPUS INTRUSION SENSOR ACTIVE ]
            </div>
          </div>

          {/* Warning Text */}
          <div className="space-y-1 text-xs">
            <p className="font-bold text-red-700 uppercase tracking-wide">
              WARNING: High-Risk Flow Anomaly Detected
            </p>
            <p className="text-gray-800 leading-snug">
              {incident ? (
                <>
                  Vector <span className="font-bold text-black">[{incident.signature}]</span> from{' '}
                  <span className="font-mono font-bold text-red-900">{incident.srcIp}</span> to{' '}
                  <span className="font-mono text-black">{incident.dstIp}:{incident.dstPort}</span>.
                  Confidence score: <span className="font-bold text-black">{incident.confidence}</span>.
                </>
              ) : (
                'You can shut down the system, but tbh we will be here waiting for you when you get back...'
              )}
            </p>
          </div>

          {/* Action Buttons from User Screenshot 4: [Plead for Mercy] [Pay Now!] [Cry :'(] */}
          <div className="grid grid-cols-3 gap-1.5 pt-1">
            <Win95Button
              onClick={() => alert("The SOC neural core shows mercy! Traffic packet quarantined.")}
              className="text-[11px] px-1 py-1"
            >
              Plead for Mercy
            </Win95Button>
            <Win95Button
              onClick={() => alert("Nice try! CampusGuard SOC is 100% free and open-source ML defense.")}
              className="text-[11px] px-1 py-1"
            >
              Pay Now!
            </Win95Button>
            <Win95Button
              onClick={() => alert("No tears required — Lightweight Random Forest has blocked this packet in 0.85 ms.")}
              className="text-[11px] px-1 py-1"
            >
              Cry :'(
            </Win95Button>
          </div>

          {/* Main Dismiss / Quarantine Buttons (Image 1 Style: Yes, Cancel, Ok, No) */}
          <div className="flex justify-end gap-2 pt-2 border-t border-[#808080]">
            <Win95Button
              isDefault
              onClick={() => {
                if (onQuarantine && incident) onQuarantine(incident.id);
                onClose();
              }}
              className="px-3"
            >
              Quarantine Threat (Ok)
            </Win95Button>
            <Win95Button onClick={onClose} className="px-3">
              Dismiss
            </Win95Button>
          </div>
        </div>
      </div>
    </div>
  );
}

