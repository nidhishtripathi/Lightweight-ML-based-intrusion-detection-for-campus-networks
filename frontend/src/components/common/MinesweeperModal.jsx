import React, { useState, useEffect } from 'react';
import RetroIcon from './RetroIcon';
import Win95Button from './Win95Button';

const ROWS = 9;
const COLS = 9;
const MINES_COUNT = 10;

function createBoard() {
  const board = Array(ROWS).fill(null).map(() =>
    Array(COLS).fill(null).map(() => ({
      isMine: false,
      isRevealed: false,
      isFlagged: false,
      neighborMines: 0
    }))
  );

  // Place mines randomly
  let placed = 0;
  while (placed < MINES_COUNT) {
    const r = Math.floor(Math.random() * ROWS);
    const c = Math.floor(Math.random() * COLS);
    if (!board[r][c].isMine) {
      board[r][c].isMine = true;
      placed++;
    }
  }

  // Calculate neighbor counts
  for (let r = 0; r < ROWS; r++) {
    for (let c = 0; c < COLS; c++) {
      if (board[r][c].isMine) continue;
      let count = 0;
      for (let dr = -1; dr <= 1; dr++) {
        for (let dc = -1; dc <= 1; dc++) {
          const nr = r + dr;
          const nc = c + dc;
          if (nr >= 0 && nr < ROWS && nc >= 0 && nc < COLS && board[nr][nc].isMine) {
            count++;
          }
        }
      }
      board[r][c].neighborMines = count;
    }
  }
  return board;
}

export default function MinesweeperModal({ isOpen, onClose }) {
  const [board, setBoard] = useState(createBoard);
  const [gameState, setGameState] = useState('playing'); // 'playing', 'won', 'lost'
  const [timer, setTimer] = useState(0);
  const [flagsPlaced, setFlagsPlaced] = useState(0);
  const [isPressingFace, setIsPressingFace] = useState(false);

  // Timer effect
  useEffect(() => {
    if (!isOpen || gameState !== 'playing') return;
    const interval = setInterval(() => {
      setTimer((prev) => Math.min(999, prev + 1));
    }, 1000);
    return () => clearInterval(interval);
  }, [isOpen, gameState]);

  if (!isOpen) return null;

  const restartGame = () => {
    setBoard(createBoard());
    setGameState('playing');
    setTimer(0);
    setFlagsPlaced(0);
  };

  const revealCell = (r, c) => {
    if (gameState !== 'playing') return;
    const cell = board[r][c];
    if (cell.isRevealed || cell.isFlagged) return;

    const newBoard = board.map(row => row.map(col => ({ ...col })));

    if (newBoard[r][c].isMine) {
      // Hit a mine! Reveal all mines and trigger Game Over
      for (let i = 0; i < ROWS; i++) {
        for (let j = 0; j < COLS; j++) {
          if (newBoard[i][j].isMine) newBoard[i][j].isRevealed = true;
        }
      }
      setBoard(newBoard);
      setGameState('lost');
      return;
    }

    // Flood fill recursive reveal for 0-neighbor cells
    const queue = [[r, c]];
    newBoard[r][c].isRevealed = true;

    while (queue.length > 0) {
      const [currR, currC] = queue.shift();
      const current = newBoard[currR][currC];

      if (current.neighborMines === 0) {
        for (let dr = -1; dr <= 1; dr++) {
          for (let dc = -1; dc <= 1; dc++) {
            const nr = currR + dr;
            const nc = currC + dc;
            if (nr >= 0 && nr < ROWS && nc >= 0 && nc < COLS) {
              const neighbor = newBoard[nr][nc];
              if (!neighbor.isRevealed && !neighbor.isFlagged && !neighbor.isMine) {
                neighbor.isRevealed = true;
                if (neighbor.neighborMines === 0) {
                  queue.push([nr, nc]);
                }
              }
            }
          }
        }
      }
    }

    // Check for win condition
    let unrevealedSafe = 0;
    for (let i = 0; i < ROWS; i++) {
      for (let j = 0; j < COLS; j++) {
        if (!newBoard[i][j].isMine && !newBoard[i][j].isRevealed) {
          unrevealedSafe++;
        }
      }
    }

    if (unrevealedSafe === 0) {
      setGameState('won');
    }

    setBoard(newBoard);
  };

  const handleContextMenu = (e, r, c) => {
    e.preventDefault();
    if (gameState !== 'playing') return;
    const cell = board[r][c];
    if (cell.isRevealed) return;

    const newBoard = board.map(row => row.map(col => ({ ...col })));
    const currentlyFlagged = newBoard[r][c].isFlagged;
    newBoard[r][c].isFlagged = !currentlyFlagged;
    setFlagsPlaced(prev => currentlyFlagged ? prev - 1 : prev + 1);
    setBoard(newBoard);
  };

  const getNumberColor = (num) => {
    switch (num) {
      case 1: return '#0000ff';
      case 2: return '#008000';
      case 3: return '#ff0000';
      case 4: return '#000080';
      case 5: return '#800000';
      case 6: return '#008080';
      case 7: return '#000000';
      case 8: return '#808080';
      default: return '#000000';
    }
  };

  const remainingMines = Math.max(0, MINES_COUNT - flagsPlaced);

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/40 backdrop-blur-[1px]">
      {/* Authentic Windows 95 Minesweeper Window (Image 4) */}
      <div className="win95-window shadow-2xl w-auto select-none font-pixel animate-in zoom-in-95 duration-100">
        {/* Title Bar */}
        <div className="win95-titlebar flex items-center justify-between">
          <div className="flex items-center gap-1.5">
            <RetroIcon name="mine" size={14} />
            <span className="font-bold tracking-wider">Minesweeper</span>
          </div>
          <div className="flex items-center gap-0.5">
            <button className="win95-window-btn" title="Minimize">_</button>
            <button className="win95-window-btn" title="Maximize">□</button>
            <button onClick={onClose} className="win95-window-btn" title="Close">✕</button>
          </div>
        </div>

        {/* Menu Bar */}
        <div className="flex gap-3 px-2 py-0.5 text-xs border-b border-t-white border-b-[#808080] font-pixel text-black bg-[#c0c0c0]">
          <span onClick={restartGame} className="hover:bg-[#000080] hover:text-white px-1 cursor-pointer">Game</span>
          <span className="hover:bg-[#000080] hover:text-white px-1 cursor-pointer">Help</span>
        </div>

        {/* Main Game Container */}
        <div className="p-2 space-y-2 bg-[#c0c0c0]">
          {/* Status Header Frame (Mines Counter, Smiley, Timer) */}
          <div className="win95-window p-1 flex items-center justify-between bg-[#c0c0c0]">
            {/* Left Mine Counter */}
            <div className="minesweeper-led">
              {String(remainingMines).padStart(3, '0')}
            </div>

            {/* Center Smiley Button */}
            <button
              onClick={restartGame}
              onMouseDown={() => setIsPressingFace(true)}
              onMouseUp={() => setIsPressingFace(false)}
              className="win95-btn p-1 w-7 h-7 flex items-center justify-center"
              title="Reset Game"
            >
              <RetroIcon
                name={
                  gameState === 'won'
                    ? 'smiley-cool'
                    : gameState === 'lost'
                    ? 'smiley-dead'
                    : 'smiley'
                }
                size={18}
              />
            </button>

            {/* Right Timer Counter */}
            <div className="minesweeper-led">
              {String(timer).padStart(3, '0')}
            </div>
          </div>

          {/* 9x9 Grid Frame */}
          <div className="win95-window p-1 bg-[#c0c0c0] inline-block">
            <div
              className="grid gap-[1px] bg-[#808080] p-[2px]"
              style={{ gridTemplateColumns: `repeat(${COLS}, 22px)` }}
            >
              {board.map((row, r) =>
                row.map((cell, c) => (
                  <button
                    key={`${r}-${c}`}
                    onClick={() => revealCell(r, c)}
                    onContextMenu={(e) => handleContextMenu(e, r, c)}
                    className={`w-[22px] h-[22px] flex items-center justify-center text-xs font-bold leading-none select-none transition-none ${
                      cell.isRevealed
                        ? 'bg-[#c0c0c0] border border-[#808080]'
                        : 'win95-btn p-0'
                    }`}
                  >
                    {cell.isRevealed ? (
                      cell.isMine ? (
                        <span className="text-red-600">💣</span>
                      ) : cell.neighborMines > 0 ? (
                        <span style={{ color: getNumberColor(cell.neighborMines) }}>
                          {cell.neighborMines}
                        </span>
                      ) : null
                    ) : cell.isFlagged ? (
                      <span className="text-red-600 text-[11px]">🚩</span>
                    ) : null}
                  </button>
                ))
              )}
            </div>
          </div>

          {/* Game Outcome Ribbon */}
          {gameState !== 'playing' && (
            <div className="text-center p-1 font-bold text-xs">
              {gameState === 'won' ? (
                <div className="text-green-800 bg-green-100 border border-green-700 py-0.5">
                  🎉 ALL 10 THREAT MINES DEFUSED!
                </div>
              ) : (
                <div className="text-red-800 bg-red-100 border border-red-700 py-0.5">
                  💥 NETWORK MINE DETONATED!
                </div>
              )}
            </div>
          )}

          {/* Dialog Action Buttons (Image 1 style: Ok, Cancel) */}
          <div className="flex justify-end gap-2 pt-1 border-t border-[#808080]">
            <Win95Button isDefault onClick={restartGame}>
              New Game (Ok)
            </Win95Button>
            <Win95Button onClick={onClose}>
              Close
            </Win95Button>
          </div>
        </div>
      </div>
    </div>
  );
}

