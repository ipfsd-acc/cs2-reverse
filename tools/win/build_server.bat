@echo off
REM build_server.bat - compile game\server\*.cpp through build_module.bat (same flags, same objects).
call "%~dp0build_module.bat" server
exit /b %errorlevel%
