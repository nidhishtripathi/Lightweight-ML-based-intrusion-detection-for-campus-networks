import React from 'react';

export default function StatusBadge({ label, size = 'sm' }) {
  const norm = String(label || '').toLowerCase();
  
  let styles = 'bg-[#c0c0c0] text-black border-t-white border-l-white border-b-black border-r-black';
  let dotColor = 'bg-slate-700';

  if (norm.includes('benign')) {
    styles = 'bg-[#008000] text-white border-t-[#80ff80] border-l-[#80ff80] border-b-[#004000] border-r-[#004000]';
    dotColor = 'bg-[#ffffff]';
  } else if (norm.includes('ddos')) {
    styles = 'bg-[#ff0000] text-white border-t-[#ff8080] border-l-[#ff8080] border-b-[#800000] border-r-[#800000] animate-pulse';
    dotColor = 'bg-[#ffff00]';
  } else if (norm.includes('dos')) {
    styles = 'bg-[#d9534f] text-white border-t-[#ff9999] border-l-[#ff9999] border-b-[#800000] border-r-[#800000]';
    dotColor = 'bg-[#ffffff]';
  } else if (norm.includes('spoof')) {
    styles = 'bg-[#b8860b] text-white border-t-[#ffd700] border-l-[#ffd700] border-b-[#553b00] border-r-[#553b00]';
    dotColor = 'bg-[#ffffff]';
  } else if (norm.includes('brute')) {
    styles = 'bg-[#800080] text-white border-t-[#da70d6] border-l-[#da70d6] border-b-[#4b0082] border-r-[#4b0082]';
    dotColor = 'bg-[#ffff00]';
  } else if (norm.includes('attack')) {
    styles = 'bg-[#cc0000] text-white border-t-[#ff6666] border-l-[#ff6666] border-b-[#660000] border-r-[#660000]';
    dotColor = 'bg-[#ffffff]';
  }

  const sizeClasses = size === 'xs' ? 'px-2 py-0.5 text-xs' : 'px-2.5 py-1 text-sm';

  return (
    <span className={`inline-flex items-center gap-1 font-pixel font-bold uppercase border-2 shadow-sm ${styles} ${sizeClasses}`}>
      <span className={`w-1.5 h-1.5 ${dotColor} inline-block`} />
      {label}
    </span>
  );
}
