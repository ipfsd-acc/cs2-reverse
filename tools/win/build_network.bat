@echo off
REM build_network.bat - compile game\network\*.cpp through build_module.bat (same flags, same objects).
call "%~dp0build_module.bat" network
exit /b %errorlevel%
