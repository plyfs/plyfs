@echo off
setlocal
set "SCRIPT_DIR=%~dp0"
where py >nul 2>&1
if %ERRORLEVEL%==0 (
    py -3 "%SCRIPT_DIR%mkfs-tool.py" %*
    exit /b %ERRORLEVEL%
)
python "%SCRIPT_DIR%mkfs-tool.py" %*
exit /b %ERRORLEVEL%
