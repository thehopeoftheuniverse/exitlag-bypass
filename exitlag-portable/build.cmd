@echo off
setlocal
set "CSC=%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
if not exist "%CSC%" set "CSC=%WINDIR%\Microsoft.NET\Framework\v4.0.30319\csc.exe"
if not exist "%CSC%" (
    echo [-] csc.exe not found; install .NET Framework 4.x
    exit /b 1
)

rem x64 is not optional: the target process is 64-bit and a 32-bit tool
rem cannot enumerate or patch its modules.
"%CSC%" /nologo /target:exe /platform:x64 /optimize+ /debug- /warn:4 ^
    /r:System.dll /r:System.Core.dll ^
    /out:"ExitLagPatch.exe" ^
    "src\Program.cs"

if errorlevel 1 (
    echo [-] build failed
    exit /b 1
)

echo [+] built ExitLagPatch.exe
for %%F in ("ExitLagPatch.exe") do echo [+] size %%~zF bytes
