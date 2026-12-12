# Release Guide — Crypto App

This guide explains how to build and distribute Crypto App for end users.

---

## Prerequisites

| Requirement | Version | Notes |
|-------------|---------|-------|
| **Java JDK** | 17+ | Must have `JAVA_HOME` set |
| **Maven** | 3.8+ | For building the project |
| **WiX Toolset** | 3.11+ | **Only for EXE installer** (Windows) |

### Setting up JAVA_HOME (Windows)

```cmd
setx JAVA_HOME "C:\Path\To\Your\JDK"
```

Then restart your terminal.

### Installing WiX Toolset (for EXE installer only)

1. Download from: https://wixtoolset.org/releases/
2. Install to: `C:\Program Files (x86)\WiX Toolset v3.11`
3. Set environment variable:
   ```cmd
   setx WIX "C:\Program Files (x86)\WiX Toolset v3.11"
   ```

---

## Distribution Options

### Option 1: Portable JAR (Recommended for GitHub Releases)

**Best for:** Users who have Java installed. Simple, cross-platform.

```bash
# Using the helper script (Windows)
build-portable.bat

# Or manually
mvn clean package -Pdist-jar -DskipTests
```

**Output:** `target/CryptoApp-1.0.1-Portable/`

**To create ZIP:**
```bash
# Using 7-Zip
cd target
"C:\Program Files\7-Zip\7z.exe" a -tzip CryptoApp-1.0.1-Portable.zip CryptoApp-1.0.1-Portable\

# Or using PowerShell
Compress-Archive -Path target\CryptoApp-1.0.1-Portable -DestinationPath target\CryptoApp-1.0.1-Portable.zip
```

**Users run it by:**
- Double-clicking `run.bat`
- Or: `java -jar CryptoApp-1.0.1.jar`

---

### Option 2: Windows EXE Installer

**Best for:** Windows users who want a native installer with Start Menu integration.

```bash
# Using the helper script (Windows)
build-installer.bat

# Or manually
mvn clean package -Pdist-jar -DskipTests
mkdir target\dependencies
copy target\CryptoApp-1.0.1.jar target\dependencies\

"%JAVA_HOME%\bin\jpackage" ^
    --type exe ^
    --input target\dependencies ^
    --main-jar CryptoApp-1.0.1.jar ^
    --main-class com.project021.demo1.Launcher ^
    --name CryptoApp ^
    --app-version 1.0.1 ^
    --vendor "Project021" ^
    --win-dir target\installer ^
    --win-menu ^
    --win-shortcut ^
    --win-per-user-install
```

**Output:** `target/installer/CryptoApp-1.0.1.exe`

**To create release ZIP:**
1. Create folder: `CryptoApp-1.0.1/`
2. Copy `target/installer/CryptoApp-1.0.1.exe` into it
3. Add `README.md` and `LICENSE`
4. Zip the folder

---

## Release Checklist

Before publishing a release on GitHub:

- [ ] Update version in `pom.xml`
- [ ] Update `CHANGELOG.md` with release notes
- [ ] Run all tests: `mvn clean test`
- [ ] Build distribution: `build-portable.bat` or `build-installer.bat`
- [ ] Test the built distribution manually
- [ ] Create a Git tag: `git tag -a v1.0.1 -m "Release v1.0.1"`
- [ ] Push tag: `git push origin v1.0.1`
- [ ] Create GitHub Release with:
  - Release notes from `CHANGELOG.md`
  - Attached ZIP file
  - Binary installer (if applicable)

---

## Creating a GitHub Release

### Via Web UI

1. Go to: **GitHub → Repository → Releases → Draft a new release**
2. Tag version: `v1.0.1`
3. Release title: `Crypto App v1.0.1`
4. Description: Copy from `CHANGELOG.md`
5. Attach binaries:
   - `CryptoApp-1.0.1-Portable.zip`
   - `CryptoApp-1.0.1-Setup.exe` (if built)
6. Click **Publish release**

### Via GitHub CLI

```bash
gh release create v1.0.1 \
  --title "Crypto App v1.0.1" \
  --notes "See CHANGELOG.md for details" \
  target/CryptoApp-1.0.1-Portable.zip
```

---

## User Installation Instructions

### For Portable ZIP Distribution

1. **Download** `CryptoApp-1.0.1-Portable.zip`
2. **Extract** to any folder
3. **Requirements:** Java 17+ installed
   - Download from: https://adoptium.net/
4. **Run:** Double-click `run.bat` or execute:
   ```bash
   java -jar CryptoApp-1.0.1.jar
   ```

### For EXE Installer

1. **Download** `CryptoApp-1.0.1-Setup.exe`
2. **Run** the installer
3. Follow the installation wizard
4. Launch from Start Menu or Desktop shortcut
5. **No Java installation required** — bundled runtime

---

## Troubleshooting

### "JAVA_HOME not set"

```cmd
# Check current value
echo %JAVA_HOME%

# Set it (replace with your JDK path)
setx JAVA_HOME "C:\Program Files\Java\jdk-17"

# Restart terminal and verify
java -version
```

### "jpackage not found"

`jpackage` is included in JDK 14+. Make sure you're using JDK 17 or later.

```cmd
"%JAVA_HOME%\bin\jpackage" --version
```

### "WiX Toolset not found"

Install WiX Toolset and set the `WIX` environment variable:

```cmd
setx WIX "C:\Program Files (x86)\WiX Toolset v3.11"
```

### App doesn't start from JAR

1. Check Java version: `java -version` (must be 17+)
2. Check for errors in console
3. Try with more memory: `java -Xmx512m -jar CryptoApp-1.0.1.jar`

---

## File Structure After Build

```
target/
├── CryptoApp-1.0.1.jar                    # Fat JAR with all dependencies
├── CryptoApp-1.0.1-Portable/              # Portable distribution
│   ├── CryptoApp-1.0.1.jar
│   ├── run.bat
│   ├── run-512m.bat
│   └── README.md
└── installer/
    └── CryptoApp-1.0.1.exe                # Windows installer (if built)
```

---

## Automating Releases (Optional)

### GitHub Actions Workflow

Create `.github/workflows/release.yml`:

```yaml
name: Build Release

on:
  push:
    tags:
      - 'v*'

jobs:
  build:
    runs-on: windows-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-java@v4
        with:
          java-version: '17'
          distribution: 'temurin'
      - name: Build JAR
        run: mvn clean package -Pdist-jar -DskipTests
      - name: Create Release
        uses: softprops/action-gh-release@v1
        with:
          files: target/CryptoApp-*.jar
        env:
          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
```

This automatically builds and attaches the JAR to releases when you push a version tag.
