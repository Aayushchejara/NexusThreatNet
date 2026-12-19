@echo off
cd /d "%~dp0"
echo Starting NexusThreatNet 2-Bank Live P2P Demo (Bank Alpha + Bank Beta)...
node scripts\launch_dual_consortium_demo.js --reset --open
pause
