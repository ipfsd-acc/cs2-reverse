@echo off
rem ============================================================================
rem  switch_branch.bat -- move between my-work and the PR branch without
rem  creating a commit for the signature DB every single time.
rem
rem  Why: merge_candidates.py --apply and import_signatures.py rewrite
rem  data\function_signatures.json, so "git checkout" aborts with "local
rem  changes would be overwritten".  The DB is stashed instead of committed --
rem  no commit noise, the working copy comes back untouched.
rem
rem  Usage:
rem      tools\win\switch_branch.bat pr     stash DB, checkout pr branch
rem      tools\win\switch_branch.bat work   checkout my-work, restore DB
rem ============================================================================
setlocal
set "REPO=%~dp0..\.."
cd /d "%REPO%" || exit /b 1
set "MODE=%~1"

if /i "%MODE%"=="pr" goto to_pr
if /i "%MODE%"=="work" goto to_work
echo usage: switch_branch.bat [pr^|work]
exit /b 1

:to_pr
echo [1/2] stash data\function_signatures.json
git stash push -m signature-db -- data\function_signatures.json
if errorlevel 1 echo        nothing to stash, continuing
echo [2/2] checkout pr/particles-conditions
git checkout pr/particles-conditions || exit /b 1
echo.
echo Now copy the three files from the workspace and commit them.
echo Return with:  tools\win\switch_branch.bat work
exit /b 0

:to_work
echo [1/2] checkout my-work
git checkout my-work || exit /b 1
echo [2/2] restore the signature DB
git stash list | findstr /c:"signature-db" >nul
if errorlevel 1 (
    echo        no stash found, DB is as committed
) else (
    git stash pop || exit /b 1
)
exit /b 0
