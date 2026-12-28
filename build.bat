@echo off
rem build.bat        builds BNIT.exe
rem build.bat test   builds and runs the engine tests (a few minutes: passphrases are slow on purpose)
setlocal
cd /d "%~dp0"
where clang >nul 2>nul || for /d %%D in ("%USERPROFILE%\c-tools\llvm-mingw-*") do set "PATH=%%D\bin;%PATH%"
where clang >nul 2>nul || (echo llvm-mingw was not found. See README.md. & exit /b 1)
set "F=-std=c11 -D_WIN32_WINNT=0x0A00 -DWINVER=0x0A00 -O2 -Wall -Wextra -Wno-missing-field-initializers -static"
if /i "%~1"=="test" (
  clang %F% -Wno-sign-compare -o test.exe core.c gz.c test.c -lbcrypt -lnormaliz || exit /b 1
  .\test.exe
  exit /b
)
windres app.rc -O coff -o app.res.o || exit /b 1
clang %F% -s -municode -mwindows -o BNIT.exe core.c gz.c main.c app.res.o -lbcrypt -lnormaliz -lcomctl32 -lshell32 -lshlwapi -lole32 -luuid -lgdi32 -luser32 || exit /b 1
del app.res.o
echo Built BNIT.exe
