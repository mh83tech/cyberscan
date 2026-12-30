#!/bin/sh
# Build an unsigned app: packaging/build_app.sh OUTPUT_DIR [NAME]
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
out=$1
name=${2:-CyberScan}
version=$(sed -n 's/^__version__ = "\(.*\)"/\1/p' "$root/cloakwatch/__init__.py")
app="$out/$name.app"
res="$app/Contents/Resources"
mkdir -p "$out"
rm -rf "$app"
mkdir -p "$app/Contents/MacOS" "$res/cloakwatch" "$res/app"
cp "$root"/cloakwatch/*.py "$res/cloakwatch/"
cp "$root"/app/index.html "$root"/app/style.css "$root"/app/app.js "$root"/app/panel.html "$root"/app/panel.css "$root"/app/panel.js "$res/app/"
cp -R "$root/app/art" "$res/app/"
cp "$root/LICENSE" "$res/"
sh "$root/packaging/build_scanner.sh" "$out/scan" >/dev/null
mv "$out/scan" "$app/Contents/MacOS/scan"
mv "$out/YARA-LICENSE" "$res/"
for arch in arm64 x86_64; do
  swiftc -O -target "$arch-apple-macos11.0" -o "$out/window-$arch" "$root/app/main.swift" "$root/app/stats.swift"
done
lipo -create "$out/window-arm64" "$out/window-x86_64" -output "$app/Contents/MacOS/window"
rm "$out/window-arm64" "$out/window-x86_64"
if [ -f "$root/app/icon.png" ]; then
  set="$out/icon.iconset"
  mkdir -p "$set"
  for size in 16 32 128 256 512; do
    sips -z $size $size "$root/app/icon.png" --out "$set/icon_${size}x$size.png" >/dev/null
    sips -z $((size * 2)) $((size * 2)) "$root/app/icon.png" --out "$set/icon_${size}x$size@2x.png" >/dev/null
  done
  iconutil -c icns "$set" -o "$res/icon.icns"
  rm -r "$set"
fi
cat > "$app/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleName</key><string>$name</string>
<key>CFBundleDisplayName</key><string>$name</string>
<key>CFBundleIdentifier</key><string>dev.cloakwatch.app</string>
<key>CFBundleExecutable</key><string>window</string>
<key>CFBundleIconFile</key><string>icon</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleShortVersionString</key><string>$version</string>
<key>CFBundleVersion</key><string>$version</string>
<key>LSMinimumSystemVersion</key><string>11.0</string>
<key>NSHighResolutionCapable</key><true/>
<key>CFBundleURLTypes</key><array><dict><key>CFBundleURLName</key><string>dev.cloakwatch.app</string><key>CFBundleURLSchemes</key><array><string>cloakwatch</string></array></dict></array>
</dict></plist>
EOF
plutil -lint "$app/Contents/Info.plist"
echo "$app"
