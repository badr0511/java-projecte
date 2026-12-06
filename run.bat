@echo off
setlocal enabledelayedexpansion

echo ============================================================================
echo   Security Log Analyzer ^& FIM - SOC Edition
echo   Pure Java Build ^& Run Script
echo ============================================================================

set SRC_DIR=src
set OUT_DIR=out
set MAIN_CLASS=com.security.analyzer.Main

echo [1/3] Checking Java environment...
where javac >nul 2>nul
if errorlevel 1 (
    echo [ERROR] javac not found. Install JDK 17 or higher and add it to PATH.
    pause
    exit /b 1
)

echo [2/3] Compiling Java sources...
if exist "%OUT_DIR%" rmdir /s /q "%OUT_DIR%"
mkdir "%OUT_DIR%"
dir /s /B "%SRC_DIR%\*.java" > sources.txt
javac -encoding UTF-8 -d "%OUT_DIR%" @sources.txt
if errorlevel 1 (
    echo [ERROR] Compilation failed!
    del sources.txt 2>nul
    pause
    exit /b 1
)
del sources.txt 2>nul

echo [3/3] Starting AEGIS SOC Server on http://localhost:8080 ...
java -cp "%OUT_DIR%" %MAIN_CLASS%