#!/bin/bash
# Build "VCR Guard.app" for this Mac. Needs the Xcode command line tools and uv.
set -euo pipefail
cd "$(dirname "$0")"
out="dist/VCR Guard.app"
[ -d build/venv ] || uv venv -q --python 3.12 build/venv
uv pip install -q --python build/venv/bin/python \
  pyinstaller==6.* httpx packaging pyyaml pillow

echo "Building the engine"
build/venv/bin/pyinstaller --noconfirm --log-level ERROR --name vcr-scan --console \
  --distpath build/engine --workpath build/work --specpath build \
  --paths "$PWD/engine" --paths "$PWD/../backend" \
  --exclude-module sqlalchemy --exclude-module numpy --exclude-module PIL \
  --exclude-module tkinter engine/run.py

echo "Building the app"
rm -rf "$out"
mkdir -p "$out/Contents/MacOS" "$out/Contents/Resources"
swiftc -O -parse-as-library -swift-version 5 -target "$(uname -m)-apple-macos14.0" \
  app/Model.swift app/Views.swift -o "$out/Contents/MacOS/VCR Guard"
cp app/Info.plist "$out/Contents/Info.plist"
cp -R build/engine/vcr-scan "$out/Contents/Resources/engine"
build/venv/bin/python app/icon.py build/icon.iconset
iconutil -c icns build/icon.iconset -o "$out/Contents/Resources/AppIcon.icns"
codesign --force --deep --sign - "$out"
echo "Done: $PWD/$out"
