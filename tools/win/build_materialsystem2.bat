@echo off
REM build_materialsystem2.bat - compile game\materialsystem2\*.cpp through build_module.bat (same flags, same objects).
call "%~dp0build_module.bat" materialsystem2
exit /b %errorlevel%
