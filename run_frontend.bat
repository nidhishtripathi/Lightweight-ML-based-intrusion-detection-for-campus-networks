@echo off
title CampusGuard SOC Dashboard
cd /d "%~dp0"
echo ========================================================
echo Starting CampusGuard SOC Frontend Dashboard...
echo URL: http://localhost:5173
echo ========================================================
cd frontend
npm run dev
pause
