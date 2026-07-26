@echo off
setlocal
set "MYIRTEAM_ROOT=%~dp0"
python "%~dp0portable_mcp.py" %*
