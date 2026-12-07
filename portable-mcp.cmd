@echo off
setlocal
rem Do not let a python.exe in the current directory win the PATH search.
set "NoDefaultCurrentDirectoryInExePath=1"
set "MYIRTEAM_ROOT=%~dp0"
python -B -E "%~dp0portable_mcp.py" %*
