@echo off
rem Builds with the C# compiler that ships with Windows. No Visual Studio needed.
cd /d "%~dp0"
set CSC=%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe
if not exist "%CSC%" set CSC=%WINDIR%\Microsoft.NET\Framework\v4.0.30319\csc.exe
if not exist dist mkdir dist
"%CSC%" /nologo /codepage:65001 /target:winexe /out:dist\FileSplitter.exe /win32icon:assets\app.ico /r:System.Windows.Forms.dll /r:System.Drawing.dll /r:System.IO.Compression.dll /r:System.IO.Compression.FileSystem.dll src\FileSplitter.cs || exit /b 1
echo Built dist\FileSplitter.exe
