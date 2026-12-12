@echo off
setlocal enabledelayedexpansion

echo =============================================
echo   Crypto App - Portable JAR Distribution Builder
echo =============================================
echo.

REM Keep in sync with <version> in pom.xml
set "APP_VERSION=1.0.1"

REM Clean and build
echo [1/3] Building project...
call mvn clean package -Pdist-jar -DskipTests
if errorlevel 1 (
    echo ERROR: Maven build failed!
    pause
    exit /b 1
)
echo.

REM Check if the JAR was created
set "JAR=target\CryptoApp-%APP_VERSION%.jar"
if not exist "%JAR%" (
    echo ERROR: JAR not found at %JAR%
    pause
    exit /b 1
)

echo [2/3] JAR created: %JAR%
echo.

REM Create distribution folder
set "DIST_DIR=target\CryptoApp-%APP_VERSION%-Portable"
echo [3/3] Creating distribution package...

rmdir /s /q "%DIST_DIR%" 2>nul
mkdir "%DIST_DIR%"
mkdir "%DIST_DIR%\lib"

REM Copy JAR
copy "%JAR%" "%DIST_DIR%\" >nul

REM Create run script
(
echo @echo off
echo echo Starting Crypto App...
echo java -jar CryptoApp-%APP_VERSION%.jar
echo if errorlevel 1 ^(
echo     echo.
echo     echo ERROR: Failed to start the application.
echo     echo Please make sure Java 17 or later is installed.
echo     echo Download Java from: https://adoptium.net/
echo     pause
echo     exit /b 1
echo ^)
) > "%DIST_DIR%\run.bat"

REM Create run script with more memory
(
echo @echo off
echo echo Starting Crypto App ^(512MB RAM^)...
echo java -Xmx512m -jar CryptoApp-%APP_VERSION%.jar
echo if errorlevel 1 ^(
echo     echo.
echo     echo ERROR: Failed to start the application.
echo     pause
echo     exit /b 1
echo ^)
) > "%DIST_DIR%\run-512m.bat"

REM Copy README
if exist "README.md" (
    copy "README.md" "%DIST_DIR%\" >nul
)

REM Copy LICENSE if exists
if exist "LICENSE" (
    copy "LICENSE" "%DIST_DIR%\" >nul
)

echo.
echo =============================================
echo   Distribution package created!
echo =============================================
echo.
echo Location: %DIST_DIR%\
echo.
echo Contents:
dir /b "%DIST_DIR%" 2>nul
echo.
echo To create ZIP:
echo   cd target
echo   "C:\Program Files\7-Zip\7z.exe" a -tzip CryptoApp-%APP_VERSION%-Portable.zip CryptoApp-%APP_VERSION%-Portable\
echo.
echo Or simply right-click the folder and send to Compressed ^(zipped^) folder.
echo.
echo Users can run the app by:
echo   1. Double-clicking run.bat
echo   2. Or running: java -jar CryptoApp-%APP_VERSION%.jar
echo.
pause
