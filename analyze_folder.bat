@echo off
chcp 65001 >nul
rem Drag a folder (CDD / PDX / BLF / zip / docx) onto this file.
rem Output: <folder>\diag_report\report_EN.html, report_CN.html, analysis.json
if "%~1"=="" (
  echo Drag a folder with CDD / PDX / BLF / zip / docx files onto this .bat file.
  pause
  exit /b 1
)
set "IN=%~1"
set "NOTES="
if exist "%IN%\notes.json" set "NOTES=--notes "%IN%\notes.json""
python "%~dp0diag_analyzer.py" analyze "%IN%" --out "%IN%\diag_report" %NOTES%
pause
