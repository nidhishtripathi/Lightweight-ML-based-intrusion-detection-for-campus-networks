@echo off
title CampusGuard 98 Complete Suite Launcher
cd /d "%~dp0"
echo ========================================================
echo Starting CampusGuard 98 Complete SOC Suite...
echo 1. Launching Backend Live ML Sniffer on http://0.0.0.0:8000
echo 2. Launching Frontend Retro OS on http://localhost:5173
echo ========================================================
start "CampusGuard Backend Engine" cmd /k python backend\live_server.py 8000
timeout /t 2 /nobreak >nul
start "CampusGuard Frontend Dashboard" cmd /k npm run dev
echo ========================================================
echo Both services launched! Keep the command windows open.
echo ========================================================
pause
