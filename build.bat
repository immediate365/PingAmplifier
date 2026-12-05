@echo off
setlocal
rem Builds PingAmplifier.asi (32-bit DLL) with MSVC Build Tools.

set "VSDIR="
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
for /f "usebackq tokens=*" %%i in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "VSDIR=%%i"
if not defined VSDIR (
    echo MSVC x86 build tools not found.
    exit /b 1
)

call "%VSDIR%\VC\Auxiliary\Build\vcvarsall.bat" x86 >nul || exit /b 1

cd /d "%~dp0"
if not exist build mkdir build

cl /nologo /std:c++17 /O2 /MT /EHsc /W3 /DWIN32 /D_WINDOWS /DNDEBUG ^
   main.cpp /LD /Fobuild\ /Febuild\PingAmplifier.asi ^
   /link user32.lib kernel32.lib || exit /b 1

echo Built build\PingAmplifier.asi
