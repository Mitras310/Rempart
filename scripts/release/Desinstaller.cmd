@echo off
rem Rempart - desinstallation (le script demande les droits administrateur)
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0uninstall.ps1"
