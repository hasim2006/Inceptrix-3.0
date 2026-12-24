@echo off
cd /d "%~dp0web"
start http://127.0.0.1:4173
node server.mjs
