@echo off
rem Starts SYSWATCH (portable) and opens its dashboard in your browser.
start "" "%~dp0syswatch.exe"
timeout /t 2 /nobreak >nul
start "" http://127.0.0.1:8080
