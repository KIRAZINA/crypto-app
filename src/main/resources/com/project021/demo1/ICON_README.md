# Application Icon

## How to Create an Icon

The application expects an icon file at:
```
src/main/resources/com/project021/demo1/icon.ico
```

### Option 1: Create from SVG

1. Create an SVG icon using the design below
2. Convert to ICO using an online tool (e.g., https://cloudconvert.com/svg-to-ico)
3. Save as `icon.ico` in the location above

### Option 2: Create from PNG

1. Design a 256x256 PNG icon
2. Convert to ICO using:
   - Online: https://convertio.co/png-ico/
   - Or ImageMagick: `magick convert icon.png -define icon:auto-resize=256,128,64,48,32,16 icon.ico`
3. Save as `icon.ico`

### Option 3: Skip Icon (Installer Still Works)

If no icon is provided, the installer will still build but will use the default Java icon.

### Suggested Icon Design

A shield/lock symbol with gradient colors matching the app theme:
- Primary color: `#00C6FF` (cyan)
- Secondary color: `#0072FF` (blue)
- Background: `#1A1F2C` (dark)

Simple geometric lock/shield icon recommended for clarity at small sizes.
