@echo off
REM build_particles.bat - compile game\particles\*.cpp through build_module.bat (same flags, same objects).
call "%~dp0build_module.bat" particles
exit /b %errorlevel%
