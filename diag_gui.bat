@echo off
chcp 65001 >nul
title Diag readout analyzer (close this window to stop)
python "%~dp0diag_gui.py" %*
if errorlevel 1 pause
