@echo off
REM build_client.bat - compile game\client\*.cpp through build_module.bat (same flags, same objects).
call "%~dp0build_module.bat" client
exit /b %errorlevel%
