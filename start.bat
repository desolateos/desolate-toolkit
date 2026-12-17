@echo off
color 0D
title desolateos OSINT Toolkit
python "%~dp0desolateos.py" %*
if "%~1"=="" exit /b 0
pause
