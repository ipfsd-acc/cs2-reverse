@echo off
REM build_engine2.bat - compile game\engine2\*.cpp through build_module.bat (same flags, same objects).
call "%~dp0build_module.bat" engine2
exit /b %errorlevel%
