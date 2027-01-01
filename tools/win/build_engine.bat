@echo off
REM build_engine.bat - compile game\engine\*.cpp through build_module.bat (same flags, same objects).
call "%~dp0build_module.bat" engine
exit /b %errorlevel%
