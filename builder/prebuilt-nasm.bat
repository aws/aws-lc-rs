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
REM Not named `path`: cmd variable names are case-insensitive, so that would clobber PATH.
set "outpath=%~1"
for %%f in ("%outpath%") do set "filename=%%~nxf"
REM Extract the base filename before the first dot, similar to the shell script
for /f "tokens=1 delims=." %%a in ("%filename%") do set "basename=%%a"
copy "%ScriptDir%\prebuilt-nasm\%basename%.obj" "%outpath%"
REM Fail loudly: CMake would otherwise go on to link a missing or stale object
REM as though this step had succeeded.
if errorlevel 1 exit 1
exit 0

:failure
echo PATH: %outpath% 1>&2
echo FILENAME: %filename% 1>&2
echo ScriptDir: %ScriptDir% 1>&2
exit 1
