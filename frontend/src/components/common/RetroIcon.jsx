import React from 'react';

/**
 * Pixel-perfect SVG icons modeled after authentic Windows 95/98 icons (Image 2 & 4).
 * All icons use shapeRendering="crispEdges" to prevent blurriness and keep sharp pixel edges.
 */
export default function RetroIcon({ name, size = 16, className = '' }) {
  switch (name) {
    // 4-Color Windows Flag Logo (Start Button & Titlebars)
    case 'win-flag':
      return (
        <svg width={size} height={size} viewBox="0 0 16 16" className={className} shapeRendering="crispEdges">
          <rect x="1" y="2" width="6" height="5" fill="#ff0000" />
          <rect x="8" y="2" width="6" height="5" fill="#00aa00" />
          <rect x="1" y="8" width="6" height="5" fill="#0000aa" />
          <rect x="8" y="8" width="6" height="5" fill="#ffff00" />
          {/* Black separating grid lines */}
          <rect x="7" y="1" width="1" height="13" fill="#000000" />
          <rect x="1" y="7" width="13" height="1" fill="#000000" />
          {/* Outer pixel contour */}
          <rect x="0" y="2" width="1" height="11" fill="#000000" />
          <rect x="14" y="2" width="1" height="11" fill="#000000" />
          <rect x="1" y="1" width="13" height="1" fill="#000000" />
          <rect x="1" y="13" width="13" height="1" fill="#000000" />
        </svg>
      );

    // CRT PC / Computer (My Computer)
    case 'computer':
    case 'pc':
      return (
        <svg width={size} height={size} viewBox="0 0 16 16" className={className} shapeRendering="crispEdges">
          {/* Monitor case */}
          <rect x="2" y="1" width="12" height="9" fill="#c0c0c0" stroke="#000" strokeWidth="1" />
          {/* Screen */}
          <rect x="3" y="2" width="10" height="7" fill="#000080" />
          <rect x="4" y="3" width="8" height="5" fill="#008080" />
          <rect x="5" y="4" width="2" height="1" fill="#ffffff" />
          {/* Stand */}
          <rect x="6" y="10" width="4" height="2" fill="#808080" />
          <rect x="5" y="11" width="6" height="1" fill="#c0c0c0" />
          {/* Desktop Tower unit */}
          <rect x="1" y="12" width="14" height="3" fill="#c0c0c0" stroke="#000" strokeWidth="1" />
          <rect x="3" y="13" width="5" height="1" fill="#000" />
          <rect x="11" y="13" width="1" height="1" fill="#00ff00" />
          <rect x="13" y="13" width="1" height="1" fill="#ff0000" />
        </svg>
      );

    // Network Neighborhood (3 Connected Computers)
    case 'network':
      return (
        <svg width={size} height={size} viewBox="0 0 16 16" className={className} shapeRendering="crispEdges">
          {/* Center PC */}
          <rect x="5" y="1" width="6" height="5" fill="#c0c0c0" stroke="#000" strokeWidth="0.8" />
          <rect x="6" y="2" width="4" height="3" fill="#008080" />
          {/* Left PC */}
          <rect x="1" y="9" width="5" height="5" fill="#c0c0c0" stroke="#000" strokeWidth="0.8" />
          <rect x="2" y="10" width="3" height="3" fill="#008080" />
          {/* Right PC */}
          <rect x="10" y="9" width="5" height="5" fill="#c0c0c0" stroke="#000" strokeWidth="0.8" />
          <rect x="11" y="10" width="3" height="3" fill="#008080" />
          {/* Connecting network cable bus */}
          <rect x="7" y="6" width="2" height="3" fill="#000" />
          <rect x="3" y="8" width="10" height="1" fill="#000" />
          <rect x="3" y="8" width="1" height="1" fill="#000" />
          <rect x="12" y="8" width="1" height="1" fill="#000" />
        </svg>
      );

    // Yellow Manila Folder
    case 'folder':
      return (
        <svg width={size} height={size} viewBox="0 0 16 16" className={className} shapeRendering="crispEdges">
          {/* Tab */}
          <rect x="1" y="2" width="6" height="2" fill="#ffd700" stroke="#000" strokeWidth="0.8" />
          {/* Body */}
          <rect x="1" y="4" width="14" height="10" fill="#ffcc00" stroke="#000" strokeWidth="0.8" />
          <rect x="2" y="5" width="12" height="8" fill="#ffe066" />
          <rect x="2" y="5" width="12" height="1" fill="#ffffff" />
        </svg>
      );

    // Open Folder with Paper
    case 'folder-open':
      return (
        <svg width={size} height={size} viewBox="0 0 16 16" className={className} shapeRendering="crispEdges">
          <rect x="1" y="2" width="6" height="2" fill="#ffd700" stroke="#000" strokeWidth="0.8" />
          <rect x="1" y="4" width="14" height="10" fill="#c0a000" />
          {/* Sheet of paper */}
          <rect x="3" y="1" width="9" height="7" fill="#ffffff" stroke="#000" strokeWidth="0.8" />
          <rect x="5" y="3" width="5" height="1" fill="#000080" />
          <rect x="5" y="5" width="5" height="1" fill="#808080" />
          {/* Front flap */}
          <polygon points="1,14 3,7 15,7 13,14" fill="#ffcc00" stroke="#000" strokeWidth="0.8" />
        </svg>
      );

    // Recycle Bin (Full/Empty mesh wire bin)
    case 'recycle-bin':
    case 'trash':
      return (
        <svg width={size} height={size} viewBox="0 0 16 16" className={className} shapeRendering="crispEdges">
          {/* Rim */}
          <rect x="2" y="2" width="12" height="2" fill="#c0c0c0" stroke="#000" strokeWidth="0.8" />
          {/* Basket Mesh */}
          <polygon points="3,4 13,4 12,14 4,14" fill="#dfdfdf" stroke="#000" strokeWidth="0.8" />
          {/* Mesh diamond grid */}
          <line x1="5" y1="4" x2="11" y2="14" stroke="#808080" strokeWidth="0.8" />
          <line x1="8" y1="4" x2="12" y2="10" stroke="#808080" strokeWidth="0.8" />
          <line x1="11" y1="4" x2="5" y2="14" stroke="#808080" strokeWidth="0.8" />
          <line x1="8" y1="4" x2="4" y2="10" stroke="#808080" strokeWidth="0.8" />
          {/* Green recycle arrows */}
          <circle cx="8" cy="9" r="2.5" fill="none" stroke="#008000" strokeWidth="1" strokeDasharray="3 1" />
        </svg>
      );

    // Minesweeper Bomb (Mine with spikes and red fuse)
    case 'mine':
    case 'bomb':
      return (
        <svg width={size} height={size} viewBox="0 0 16 16" className={className} shapeRendering="crispEdges">
          {/* Main sphere */}
          <circle cx="8" cy="8" r="4.5" fill="#000000" />
          <rect x="6" y="6" width="2" height="2" fill="#ffffff" />
          {/* Spikes */}
          <line x1="8" y1="1" x2="8" y2="15" stroke="#000000" strokeWidth="1.5" />
          <line x1="1" y1="8" x2="15" y2="8" stroke="#000000" strokeWidth="1.5" />
          <line x1="3" y1="3" x2="13" y2="13" stroke="#000000" strokeWidth="1.5" />
          <line x1="13" y1="3" x2="3" y2="13" stroke="#000000" strokeWidth="1.5" />
          {/* Fuse spark */}
          <rect x="10" y="2" width="2" height="2" fill="#ff0000" />
        </svg>
      );

    // Minesweeper Smiley Face Button
    case 'smiley':
      return (
        <svg width={size} height={size} viewBox="0 0 16 16" className={className} shapeRendering="crispEdges">
          <circle cx="8" cy="8" r="6.5" fill="#ffff00" stroke="#000" strokeWidth="0.8" />
          {/* Eyes */}
          <rect x="5" y="5" width="2" height="2" fill="#000" />
          <rect x="9" y="5" width="2" height="2" fill="#000" />
          {/* Smile */}
          <path d="M5 10 Q8 13 11 10" fill="none" stroke="#000" strokeWidth="1.2" strokeLinecap="round" />
        </svg>
      );
    case 'smiley-dead':
      return (
        <svg width={size} height={size} viewBox="0 0 16 16" className={className} shapeRendering="crispEdges">
          <circle cx="8" cy="8" r="6.5" fill="#ffff00" stroke="#000" strokeWidth="0.8" />
          {/* X Eyes */}
          <text x="4" y="8" fontSize="6" fontFamily="monospace" fontWeight="bold">✕</text>
          <text x="9" y="8" fontSize="6" fontFamily="monospace" fontWeight="bold">✕</text>
          {/* Frown */}
          <path d="M5 12 Q8 9 11 12" fill="none" stroke="#000" strokeWidth="1.2" />
        </svg>
      );
    case 'smiley-cool':
      return (
        <svg width={size} height={size} viewBox="0 0 16 16" className={className} shapeRendering="crispEdges">
          <circle cx="8" cy="8" r="6.5" fill="#ffff00" stroke="#000" strokeWidth="0.8" />
          {/* Sunglasses */}
          <rect x="4" y="5" width="3" height="3" fill="#000" />
          <rect x="9" y="5" width="3" height="3" fill="#000" />
          <line x1="7" y1="6" x2="9" y2="6" stroke="#000" strokeWidth="1" />
          {/* Big Smile */}
          <path d="M5 10 Q8 13 11 10" fill="none" stroke="#000" strokeWidth="1.2" />
        </svg>
      );

    // Floppy Disk (3.5 inch diskette)
    case 'floppy':
      return (
        <svg width={size} height={size} viewBox="0 0 16 16" className={className} shapeRendering="crispEdges">
          <polygon points="1,1 12,1 14,3 14,14 1,14" fill="#000080" stroke="#000" strokeWidth="0.8" />
          {/* Metal sliding shutter */}
          <rect x="4" y="1" width="6" height="5" fill="#c0c0c0" stroke="#000" strokeWidth="0.8" />
          <rect x="6" y="2" width="2" height="3" fill="#000" />
          {/* Paper Label */}
          <rect x="3" y="7" width="8" height="6" fill="#ffffff" stroke="#000" strokeWidth="0.8" />
          <rect x="4" y="9" width="6" height="1" fill="#ff0000" />
          <rect x="4" y="11" width="5" height="1" fill="#000080" />
        </svg>
      );

    // CD-ROM with Music Note (Image 2 & 4)
    case 'cd-rom':
      return (
        <svg width={size} height={size} viewBox="0 0 16 16" className={className} shapeRendering="crispEdges">
          <circle cx="8" cy="8" r="7" fill="#dfdfdf" stroke="#000" strokeWidth="0.8" />
          {/* Rainbow sheen segments */}
          <path d="M8 1 A7 7 0 0 1 15 8 L12 8 A4 4 0 0 0 8 4 Z" fill="#b0e0e6" opacity="0.8" />
          <path d="M8 8 L1 8 A7 7 0 0 1 8 1 Z" fill="#dda0dd" opacity="0.6" />
          <circle cx="8" cy="8" r="3" fill="#ffffff" stroke="#808080" strokeWidth="0.8" />
          <circle cx="8" cy="8" r="1.5" fill="#c0c0c0" />
          {/* Music note */}
          <rect x="9" y="3" width="1" height="4" fill="#000080" />
          <circle cx="9" cy="7" r="1.5" fill="#000080" />
        </svg>
      );

    // 3D Bar Chart (Blue, Purple, Cyan - Image 2)
    case 'barchart-3d':
    case 'chart':
      return (
        <svg width={size} height={size} viewBox="0 0 16 16" className={className} shapeRendering="crispEdges">
          {/* Bar 1 (Green/Cyan) */}
          <rect x="2" y="8" width="3" height="6" fill="#00aa88" stroke="#000" strokeWidth="0.8" />
          <polygon points="2,8 4,6 7,6 5,8" fill="#00ffcc" />
          {/* Bar 2 (Purple/Magenta) */}
          <rect x="6" y="5" width="3" height="9" fill="#800080" stroke="#000" strokeWidth="0.8" />
          <polygon points="6,5 8,3 11,3 9,5" fill="#ff00ff" />
          {/* Bar 3 (Blue) */}
          <rect x="10" y="2" width="3" height="12" fill="#0000aa" stroke="#000" strokeWidth="0.8" />
          <polygon points="10,2 12,0 15,0 13,2" fill="#3399ff" />
          {/* Axes */}
          <line x1="1" y1="14" x2="15" y2="14" stroke="#000" strokeWidth="1" />
          <line x1="1" y1="1" x2="1" y2="14" stroke="#000" strokeWidth="1" />
        </svg>
      );

    // Purple Area / Line Graph (Image 2)
    case 'linegraph':
      return (
        <svg width={size} height={size} viewBox="0 0 16 16" className={className} shapeRendering="crispEdges">
          <rect x="1" y="1" width="14" height="14" fill="#ffffff" stroke="#000" strokeWidth="0.8" />
          <line x1="1" y1="5" x2="15" y2="5" stroke="#dfdfdf" strokeWidth="0.8" />
          <line x1="1" y1="9" x2="15" y2="9" stroke="#dfdfdf" strokeWidth="0.8" />
          {/* Area fill */}
          <polygon points="2,13 2,9 5,7 8,11 11,4 14,8 14,13" fill="#dda0dd" opacity="0.6" />
          {/* Line */}
          <polyline points="2,9 5,7 8,11 11,4 14,8" fill="none" stroke="#800080" strokeWidth="1.5" />
        </svg>
      );

    // Yellow Warning Triangle (⚠️ - Image 4)
    case 'warning':
    case 'warning-triangle':
      return (
        <svg width={size} height={size} viewBox="0 0 16 16" className={className} shapeRendering="crispEdges">
          <polygon points="8,1 15,14 1,14" fill="#ffff00" stroke="#000000" strokeWidth="1" />
          <polygon points="8,3 13,13 3,13" fill="#ffe600" />
          {/* Exclamation point */}
          <rect x="7" y="5" width="2" height="4" fill="#000000" />
          <rect x="7" y="10" width="2" height="2" fill="#000000" />
        </svg>
      );

    // Red Error Circle (✕ - Image 4 "IT'S NOT FAIR")
    case 'error':
    case 'error-x':
      return (
        <svg width={size} height={size} viewBox="0 0 16 16" className={className} shapeRendering="crispEdges">
          <circle cx="8" cy="8" r="7" fill="#ff0000" stroke="#000" strokeWidth="1" />
          <circle cx="8" cy="8" r="5.5" fill="#cc0000" />
          {/* White X */}
          <line x1="5" y1="5" x2="11" y2="11" stroke="#ffffff" strokeWidth="2" strokeLinecap="square" />
          <line x1="11" y1="5" x2="5" y2="11" stroke="#ffffff" strokeWidth="2" strokeLinecap="square" />
        </svg>
      );

    // Blue Information Circle (ℹ)
    case 'info':
    case 'information':
      return (
        <svg width={size} height={size} viewBox="0 0 16 16" className={className} shapeRendering="crispEdges">
          <circle cx="8" cy="8" r="7" fill="#000080" stroke="#000" strokeWidth="1" />
          <rect x="7" y="4" width="2" height="2" fill="#ffffff" />
          <rect x="7" y="7" width="2" height="5" fill="#ffffff" />
          <rect x="6" y="7" width="1" height="1" fill="#ffffff" />
          <rect x="6" y="11" width="4" height="1" fill="#ffffff" />
        </svg>
      );

    // Dithered Surveillance Eye (VIRUS!! - GhostInTheMachine.exe - Image 4)
    case 'eye':
    case 'virus-eye':
      return (
        <svg width={size} height={size} viewBox="0 0 24 16" className={className} shapeRendering="crispEdges">
          {/* Outer eye boundary */}
          <ellipse cx="12" cy="8" rx="11" ry="6" fill="#ffffff" stroke="#000000" strokeWidth="1.2" />
          {/* Iris */}
          <circle cx="12" cy="8" r="4.5" fill="#808080" stroke="#000000" strokeWidth="1" />
          {/* Pupil */}
          <circle cx="12" cy="8" r="2.2" fill="#000000" />
          {/* Reflection highlight */}
          <rect x="10.5" y="6.5" width="1.2" height="1.2" fill="#ffffff" />
          {/* Dither shading dashes */}
          <line x1="4" y1="8" x2="6" y2="8" stroke="#000" strokeWidth="0.8" />
          <line x1="18" y1="8" x2="20" y2="8" stroke="#000" strokeWidth="0.8" />
        </svg>
      );

    // Paint Palette (Image 2 & 4)
    case 'paint':
      return (
        <svg width={size} height={size} viewBox="0 0 16 16" className={className} shapeRendering="crispEdges">
          <ellipse cx="7" cy="8" rx="6" ry="5.5" fill="#d2b48c" stroke="#000" strokeWidth="0.8" />
          <circle cx="11" cy="9" r="1.5" fill="#008080" />
          {/* Color spots */}
          <circle cx="4" cy="5" r="1" fill="#ff0000" />
          <circle cx="7" cy="4" r="1" fill="#ffff00" />
          <circle cx="9" cy="5" r="1" fill="#0000ff" />
          <circle cx="4" cy="8" r="1" fill="#008000" />
          {/* Paint brush */}
          <line x1="8" y1="14" x2="14" y2="4" stroke="#8b4513" strokeWidth="1.5" strokeLinecap="round" />
          <rect x="13" y="3" width="2" height="2" fill="#333" />
        </svg>
      );

    // Tamagotchi Virtual Pet (Image 4)
    case 'tamagotchi':
      return (
        <svg width={size} height={size} viewBox="0 0 16 18" className={className} shapeRendering="crispEdges">
          {/* Egg Body */}
          <ellipse cx="8" cy="10" rx="7" ry="7.5" fill="#00cccc" stroke="#000" strokeWidth="1" />
          {/* Screen Inset */}
          <rect x="4" y="6" width="8" height="6" fill="#e0f8f8" stroke="#000" strokeWidth="0.8" />
          {/* Pixel Heart */}
          <polygon points="6,8 7,7 8,8 9,7 10,8 10,9 8,11 6,9" fill="#ff0066" />
          {/* 3 Buttons */}
          <circle cx="5" cy="14" r="0.8" fill="#ffff00" stroke="#000" strokeWidth="0.5" />
          <circle cx="8" cy="15" r="0.8" fill="#ffff00" stroke="#000" strokeWidth="0.5" />
          <circle cx="11" cy="14" r="0.8" fill="#ffff00" stroke="#000" strokeWidth="0.5" />
        </svg>
      );

    // Pixel Navigation Arrows (Up, Down, Left, Right - Image 2)
    case 'arrow-up':
      return (
        <svg width={size} height={size} viewBox="0 0 12 12" className={className} shapeRendering="crispEdges">
          <polygon points="6,2 10,8 2,8" fill="#000000" />
        </svg>
      );
    case 'arrow-down':
      return (
        <svg width={size} height={size} viewBox="0 0 12 12" className={className} shapeRendering="crispEdges">
          <polygon points="2,4 10,4 6,10" fill="#000000" />
        </svg>
      );
    case 'arrow-left':
      return (
        <svg width={size} height={size} viewBox="0 0 12 12" className={className} shapeRendering="crispEdges">
          <polygon points="8,2 8,10 2,6" fill="#000000" />
        </svg>
      );
    case 'arrow-right':
      return (
        <svg width={size} height={size} viewBox="0 0 12 12" className={className} shapeRendering="crispEdges">
          <polygon points="4,2 10,6 4,10" fill="#000000" />
        </svg>
      );

    // Media Control Buttons (Image 3)
    case 'media-play':
      return (
        <svg width={size} height={size} viewBox="0 0 12 12" className={className} shapeRendering="crispEdges">
          <polygon points="3,2 10,6 3,10" fill="#000000" />
        </svg>
      );
    case 'media-pause':
      return (
        <svg width={size} height={size} viewBox="0 0 12 12" className={className} shapeRendering="crispEdges">
          <rect x="3" y="2" width="2" height="8" fill="#000000" />
          <rect x="7" y="2" width="2" height="8" fill="#000000" />
        </svg>
      );
    case 'media-stop':
      return (
        <svg width={size} height={size} viewBox="0 0 12 12" className={className} shapeRendering="crispEdges">
          <rect x="2" y="2" width="8" height="8" fill="#000000" />
        </svg>
      );
    case 'media-power':
      return (
        <svg width={size} height={size} viewBox="0 0 12 12" className={className} shapeRendering="crispEdges">
          <path d="M4 3 A4 4 0 1 0 8 3" fill="none" stroke="#000000" strokeWidth="1.5" />
          <line x1="6" y1="1" x2="6" y2="6" stroke="#000000" strokeWidth="1.5" />
        </svg>
      );
    case 'media-check':
      return (
        <svg width={size} height={size} viewBox="0 0 12 12" className={className} shapeRendering="crispEdges">
          <polyline points="2,6 5,9 10,3" fill="none" stroke="#008000" strokeWidth="2" />
        </svg>
      );

    // Default Fallback
    default:
      return (
        <svg width={size} height={size} viewBox="0 0 16 16" className={className} shapeRendering="crispEdges">
          <rect x="2" y="2" width="12" height="12" fill="#c0c0c0" stroke="#000" strokeWidth="1" />
          <text x="5" y="11" fontSize="9" fontFamily="monospace">?</text>
        </svg>
      );
  }
}

