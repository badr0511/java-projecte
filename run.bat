@echo off
REM ============================================================================
REM Security Log Analyzer & FIM - SOC Edition
REM Build and Run Script (Windows)
REM ============================================================================
REM Pure Java (JDK 17+) - No external dependencies, no Maven/Gradle required
REM ============================================================================

setlocal enabledelayedexpansion

REM Configuration
set PROJECT_NAME=security-log-analyzer
set SRC_DIR=src
set OUT_DIR=out
set MAIN_CLASS=com.security.analyzer.Main
set JAVA_VERSION_REQUIRED=17

REM Colors for output
set RED=\033[91m
set GREEN=\033[92m
set YELLOW=\033[93m
set BLUE=\033[94m
set CYAN=\033[96m
set RESET=\033[0m
set BOLD=\033[1m

REM Enable ANSI colors on Windows 10+
for /f "tokens=2 delims=[]" %%a in ('ver') do set VERSION=%%a
if "%VERSION:~0,1%" geq "1" (
    REM Windows 10+ supports ANSI
) else (
    set RED=
    set GREEN=
    set YELLOW=
    set BLUE=
    set CYAN=
    set RESET=
    set BOLD=
)

echo %BOLD%%CYAN%
echo ╔══════════════════════════════════════════════════════════════════════════════╗
echo ║        Security Log Analyzer & FIM - SOC Edition v1.0.0                    ║
echo ║        Pure Java Build Script (No Maven/Gradle/External JARs)              ║
echo ╚══════════════════════════════════════════════════════════════════════════════╝
echo %RESET%

REM Check for JDK
echo %BLUE%[1/5] Checking Java environment...%RESET%
where java >nul 2>nul
if %errorlevel% neq 0 (
    echo %RED%[ERROR] Java not found in PATH. Please install JDK %JAVA_VERSION_REQUIRED%+ and add to PATH.%RESET%
    exit /b 1
)

where javac >nul 2>nul
if %errorlevel% neq 0 (
    echo %RED%[ERROR] javac not found. Please install JDK (not just JRE) %JAVA_VERSION_REQUIRED%+.%RESET%
    exit /b 1
)

REM Check Java version
for /f "tokens=3" %%a in ('java -version 2^>^&1 ^| findstr /i "version"') do set JAVA_VER=%%a
set JAVA_VER=%JAVA_VER:"=%
echo %GREEN%[OK] Found Java: %JAVA_VER%%RESET%

REM Extract major version
for /f "tokens=2 delims=." %%a in ("%JAVA_VER%") do set JAVA_MAJOR=%%a
if "%JAVA_MAJOR%"=="" (
    for /f "tokens=1 delims=." %%a in ("%JAVA_VER%") do set JAVA_MAJOR=%%a
)

if %JAVA_MAJOR% LSS %JAVA_VERSION_REQUIRED% (
    echo %RED%[ERROR] Java %JAVA_VERSION_REQUIRED%+ required. Found: %JAVA_VER%%RESET%
    exit /b 1
)

echo %GREEN%[OK] Java version %JAVA_MAJOR% meets requirement (>= %JAVA_VERSION_REQUIRED%)%RESET%

REM Clean previous build
echo %BLUE%[2/5] Cleaning previous build...%RESET%
if exist "%OUT_DIR%" (
    rmdir /s /q "%OUT_DIR%" >nul 2>nul
    echo %GREEN%[OK] Cleaned %OUT_DIR% directory%RESET%
) else (
    echo %YELLOW%[INFO] No previous build to clean%RESET%
)

REM Create output directory
mkdir "%OUT_DIR%" >nul 2>nul

REM Compile
echo %BLUE%[3/5] Compiling Java sources...%RESET%
echo %CYAN%       Source directory: %SRC_DIR%%RESET%
echo %CYAN%       Output directory: %OUT_DIR%%RESET%

REM Find all Java files
set SOURCE_FILES=
for /r "%SRC_DIR%" %%f in (*.java) do (
    set SOURCE_FILES=!SOURCE_FILES! "%%f"
)

if "%SOURCE_FILES%"=="" (
    echo %RED%[ERROR] No Java source files found in %SRC_DIR%%RESET%
    exit /b 1
)

REM Count source files
set FILE_COUNT=0
for %%f in (%SOURCE_FILES%) do set /a FILE_COUNT+=1
echo %CYAN%       Found %FILE_COUNT% Java source file(s)%RESET%

REM Compile with javac
javac -d "%OUT_DIR%" -sourcepath "%SRC_DIR%" -encoding UTF-8 %SOURCE_FILES% 2>&1
if %errorlevel% neq 0 (
    echo %RED%[ERROR] Compilation failed!%RESET%
    exit /b 1
)

echo %GREEN%[OK] Compilation successful (%FILE_COUNT% file(s) compiled)%RESET%

REM Verify main class exists
if not exist "%OUT_DIR%\%MAIN_CLASS:.=\%.class" (
    echo %RED%[ERROR] Main class not found: %MAIN_CLASS%%RESET%
    exit /b 1
)

REM Run the application
echo %BLUE%[4/5] Starting application...%RESET%
echo %CYAN%       Main class: %MAIN_CLASS%%RESET%
echo %CYAN%       Classpath: %OUT_DIR%%RESET%
echo.

echo %GREEN%[5/5] Launching Security Log Analyzer & FIM...%RESET%
echo.

REM Run with any passed arguments
java -cp "%OUT_DIR%" %MAIN_CLASS% %*

REM Capture exit code
set EXIT_CODE=%errorlevel%

echo.
if %EXIT_CODE% equ 0 (
    echo %GREEN%[OK] Application exited normally%RESET%
) else (
    echo %RED%[ERROR] Application exited with code %EXIT_CODE%%RESET%
)

exit /b %EXIT_CODE%