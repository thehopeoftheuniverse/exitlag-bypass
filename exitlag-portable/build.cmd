@echo off
setlocal
set "CSC=%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
if not exist "%CSC%" set "CSC=%WINDIR%\Microsoft.NET\Framework\v4.0.30319\csc.exe"
if not exist "%CSC%" (
    echo [-] csc.exe not found; install .NET Framework 4.x
    exit /b 1
)

"%CSC%" /nologo /target:exe /platform:anycpu /optimize+ /debug- /warn:4 ^
    /r:System.dll /r:System.Core.dll /r:System.Windows.Forms.dll /r:System.Drawing.dll ^
    /out:"ExitLagSpoofer.exe" ^
    "src\Program.cs"

if errorlevel 1 (
    echo [-] build failed
    exit /b 1
)

echo [+] built ExitLagSpoofer.exe
for %%F in ("ExitLagSpoofer.exe") do echo [+] size %%~zF bytes
