# 🚀 Quick Release Guide — Crypto App v1.0.0

## How to Create a Release

### Option 1: Automatic (GitHub Actions) ✨

1. Update version in `pom.xml` if needed
2. Update `CHANGELOG.md`
3. Commit changes
4. Create a Git tag:
   ```bash
   git tag -a v1.0.0 -m "Release v1.0.0"
   git push origin v1.0.0
   ```
5. GitHub Actions will automatically build and attach the JAR to the release

### Option 2: Manual (Windows)

#### Build Portable ZIP Distribution

```bash
# Run the helper script
build-portable.bat

# Output: target/CryptoApp-1.0.0-Portable/
# Then zip it:
cd target
Compress-Archive -Path CryptoApp-1.0.0-Portable -DestinationPath CryptoApp-1.0.0-Portable.zip
```

#### Build Windows EXE Installer

**Requirements:**
- JDK 17+ with `JAVA_HOME` set
- WiX Toolset 3.11+ installed

```bash
# Run the helper script
build-installer.bat

# Output: target/installer/CryptoApp-1.0.0.exe
```

## Upload to GitHub Release

1. Go to: **GitHub → Your Repo → Releases → Draft a new release**
2. Tag: `v1.0.0`
3. Title: `Crypto App v1.0.0`
4. Description: Copy from `CHANGELOG.md`
5. Attach files:
   - `CryptoApp-1.0.0-Portable.zip`
   - `CryptoApp-1.0.0.exe` (if built)
6. Click **Publish release**

## What Users See

After publishing, users can download the app from:
```
https://github.com/KIRAZINA/crypto-app/releases/latest
```

They can choose:
- **Portable ZIP** — requires Java 17+ installed
- **EXE Installer** — includes everything, no Java needed

## Final Checklist

Before publishing:
- [x] All tests pass: `mvn clean test`
- [x] JAR builds successfully: `mvn package -Pdist-jar`
- [x] README.md updated with download links
- [x] CHANGELOG.md updated
- [x] LICENSE file included
- [x] Release notes prepared

---

**Note:** Repository URL updated to `KIRAZINA/crypto-app`.
