@echo off
REM build_schemasystem.bat - compile game\schemasystem\*.cpp through build_module.bat (same flags, same objects).
call "%~dp0build_module.bat" schemasystem
exit /b %errorlevel%
