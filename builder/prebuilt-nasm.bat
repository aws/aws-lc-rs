REM -- Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
REM -- SPDX-License-Identifier: Apache-2.0 OR ISC
@echo off
set "ScriptDir=%~dp0"
set "ScriptDir=%ScriptDir:~0,-1%"
:loop
set "arg1=%~1"
if "%arg1%"=="-o" goto end
if "%arg1%"=="" goto failure
shift
goto loop
:end
shift
set "path=%~1"
for %%f in ("%path%") do set "filename=%%~nxf"
REM Extract the base filename before the first dot, similar to the shell script
for /f "tokens=1 delims=." %%a in ("%filename%") do set "basename=%%a"
REM A failed copy must fail the build: exiting 0 here would silently
REM link whatever stale object already sits at %path%. (Hash verification
REM of the source objects is done by the Rust build script before CMake
REM invokes this script; cmd has no portable SHA-256 tool to re-check here.)
copy "%ScriptDir%\prebuilt-nasm\%basename%.obj" "%path%"
if %ERRORLEVEL% neq 0 exit /b 1
exit 0

:failure
echo PATH: %path% 1>&2
echo FILENAME: %filename% 1>&2
echo ScriptDir: %ScriptDir% 1>&2
exit 1
