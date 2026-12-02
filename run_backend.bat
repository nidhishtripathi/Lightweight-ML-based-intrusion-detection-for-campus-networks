@echo off
title CampusGuard 98 Live Network Sniffer Backend
cd /d "%~dp0"
echo ========================================================
echo Starting CampusGuard 98 Live Network Sniffer Service...
echo Host: http://127.0.0.1:8000
echo Primary Wi-Fi Inbound: http://172.16.52.112:8000/ping
echo Raw TCP Port: 172.16.52.112:8888
echo ========================================================
python backend/live_server.py 8000
pause
