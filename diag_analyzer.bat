@echo off
chcp 65001 >nul
python "%~dp0diag_analyzer.py" %*
