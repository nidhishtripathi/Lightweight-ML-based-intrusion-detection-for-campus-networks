import React from 'react';

/**
 * Authentic Windows 95/98 3D Beveled Push Button
 * Modeled precisely on User Screenshots 1 & 3:
 * - 1px black outer border
 * - 2px white top/left highlight, 2px dark grey bottom/right shadow
 * - Inverts bevel and shifts 1px on press
 * - Dotted 1px focus rectangle on active/default
 */
export default function Win95Button({
  children,
  onClick,
  variant = 'default', // 'default', 'wide', 'square', 'primary'
  isDefault = false,   // adds dotted focus outline like Image 4 [OK] button
  isPressed = false,
  disabled = false,
  title = '',
  className = '',
  style = {},
  ...props
}) {
  const getVariantClass = () => {
    switch (variant) {
      case 'wide':
        return 'win95-btn win95-btn-wide';
      case 'square':
        return 'win95-btn win95-btn-square';
      case 'sm':
        return 'win95-btn text-xs px-2 py-0.5';
      default:
        return 'win95-btn';
    }
  };

  return (
    <button
      onClick={disabled ? undefined : onClick}
      disabled={disabled}
      title={title}
      style={style}
      className={`
        ${getVariantClass()}
        ${isPressed ? 'win95-btn-pressed' : ''}
        ${isDefault ? 'win95-btn-focused font-bold' : ''}
        ${disabled ? 'opacity-50 text-[#808080] shadow-none cursor-not-allowed' : ''}
        ${className}
      `}
      {...props}
    >
      {children}
    </button>
  );
}

