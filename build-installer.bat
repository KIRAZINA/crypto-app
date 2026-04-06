@echo off
setlocal enabledelayedexpansion

echo =============================================
echo   Crypto App - EXE Installer Builder
echo =============================================
echo.

REM Check JAVA_HOME
if "%JAVA_HOME%"=="" (
    echo ERROR: JAVA_HOME is not set.
    echo Please set JAVA_HOME to your JDK installation directory.
    echo Example: set JAVA_HOME=C:\Program Files\Java\jdk-17
    echo.
    echo You can also set it permanently:
    echo   setx JAVA_HOME "C:\Path\To\Your\JDK"
    pause
    exit /b 1
)

echo [1/6] JAVA_HOME: %JAVA_HOME%
java -version
echo.

REM Check if jpackage exists
if not exist "%JAVA_HOME%\bin\jpackage.exe" (
    echo ERROR: jpackage.exe not found in %JAVA_HOME%\bin\
    echo jpackage is required and available since JDK 14.
    echo Please use JDK 17 or later.
    pause
    exit /b 1
)

echo [2/6] jpackage found: %JAVA_HOME%\bin\jpackage.exe
echo.

REM Clean and build JAR
echo [3/6] Building project JAR...
call mvn clean package -Pdist-jar -DskipTests
if errorlevel 1 (
    echo ERROR: Maven build failed!
    pause
    exit /b 1
)
echo.

REM Check if the shaded JAR was created
set "SHADED_JAR=target\CryptoApp-1.0.1.jar"
if not exist "%SHADED_JAR%" (
    echo ERROR: Shaded JAR not found at %SHADED_JAR%
    echo Make sure the 'dist-jar' profile ran successfully.
    pause
    exit /b 1
)

echo [4/6] JAR created: %SHADED_JAR%
echo.

REM Create dependencies folder and copy JAR
echo [5/6] Preparing installer input...
mkdir target\dependencies 2>nul
copy "%SHADED_JAR%" target\dependencies\ >nul

REM Check if icon exists, create a placeholder if not
set "ICON_PATH=src\main\resources\com\project021\demo1\icon.ico"
if not exist "%ICON_PATH%" (
    echo WARNING: Icon file not found at %ICON_PATH%
    echo The installer will be created without a custom icon.
    echo To add an icon, place a .ico file at:
    echo   %ICON_PATH%
    echo.
    set "ICON_ARG="
) else (
    set "ICON_ARG=--icon"
)

echo.
echo [6/6] Building EXE installer...
echo This may take a few minutes...
echo.

"%JAVA_HOME%\bin\jpackage" ^
    --type exe ^
    --input target\dependencies ^
    --main-jar CryptoApp-1.0.1.jar ^
    --main-class com.project021.demo1.Launcher ^
    --name CryptoApp ^
    --app-version 1.0.1 ^
    --vendor "Project021" ^
    --description "Desktop JavaFX application for text and file encryption/decryption" ^
    --win-dir target\installer ^
    --win-menu ^
    --win-shortcut ^
    --win-per-user-install ^
    --java-options -Xmx512m

if errorlevel 1 (
    echo.
    echo ERROR: jpackage failed!
    echo.
    echo Common issues:
    echo   - Missing WiX Toolset (required for EXE on Windows)
    echo     Download from: https://wixtoolset.org/releases/
    echo   - WIX environment variable not set
    echo     Set WIX to your WiX installation directory
    echo.
    echo Alternative: Use the portable JAR distribution instead.
    echo Run: mvn clean package -Pdist-jar
    echo The JAR will be in: target\CryptoApp-1.0.1.jar
    echo.
    pause
    exit /b 1
)

echo.
echo =============================================
echo   Installer created successfully!
echo =============================================
echo.
echo Installer location: target\installer\
echo.
echo Files created:
dir /b target\installer\ 2>nul
echo.
echo =============================================
echo   Distribution ready!
echo =============================================
echo.
echo To distribute as ZIP:
echo   1. Create a folder: CryptoApp-1.0.1
echo   2. Copy the installer EXE into it
echo   3. Add README.md and LICENSE
echo   4. Zip the folder
echo.
pause
