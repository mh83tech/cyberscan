#!/bin/sh
# Build an unsigned app: packaging/build_app.sh OUTPUT_DIR [NAME]
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
out=$1
name=${2:-Cloakwatch}
version=$(sed -n 's/^__version__ = "\(.*\)"/\1/p' "$root/cloakwatch/__init__.py")
app="$out/$name.app"
mkdir -p "$out"
rm -rf "$app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources/cloakwatch"
cp "$root"/cloakwatch/*.py "$app/Contents/Resources/cloakwatch/"
cp "$root/run" "$root/LICENSE" "$root/packaging/prepare.sh" "$app/Contents/Resources/"
clang -Os -Wall -Werror -arch arm64 -arch x86_64 -mmacosx-version-min=11.0 -framework CoreFoundation \
  -o "$app/Contents/MacOS/launcher" "$root/packaging/launcher.c"
cat > "$app/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleName</key><string>$name</string>
<key>CFBundleDisplayName</key><string>$name</string>
<key>CFBundleIdentifier</key><string>dev.cloakwatch.app</string>
<key>CFBundleExecutable</key><string>launcher</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleShortVersionString</key><string>$version</string>
<key>CFBundleVersion</key><string>$version</string>
<key>LSMinimumSystemVersion</key><string>11.0</string>
</dict></plist>
EOF
plutil -lint "$app/Contents/Info.plist"
echo "$app"
