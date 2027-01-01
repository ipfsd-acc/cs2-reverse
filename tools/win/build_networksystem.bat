@echo off
REM build_networksystem.bat - compile game\networksystem\*.cpp through build_module.bat (same flags, same objects).
call "%~dp0build_module.bat" networksystem
exit /b %errorlevel%
