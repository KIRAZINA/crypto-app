# 🚀 How to Release — Quick Guide

## 1. Commit & Push

```bash
git add .
git commit -m "Prepare v1.0.0 release"
git push origin main
```

## 2. Build Portable ZIP

```bash
build-portable.bat
```

Output: `target/CryptoApp-1.0.0-Portable/`

## 3. Create ZIP Archive

```bash
cd target
Compress-Archive -Path CryptoApp-1.0.0-Portable -DestinationPath CryptoApp-1.0.0-Portable.zip
```

## 4. Create GitHub Release

1. Go to: **https://github.com/KIRAZINA/crypto-app/releases/new**
2. Tag: `v1.0.0`
3. Title: `Crypto App v1.0.0`
4. Description:
```
Initial release of Crypto App — desktop encryption tool.

- AES-256, RSA-2048, Blowfish text encryption
- File encryption with progress reporting
- User authentication with secure key storage
- Modern dark theme UI
```
5. Attach: `CryptoApp-1.0.0-Portable.zip`
6. Click **Publish release**

## 5. Users See

**https://github.com/KIRAZINA/crypto-app/releases/latest**

They download the ZIP, extract, and run. Done.
