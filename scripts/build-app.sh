#!/bin/bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
APP_NAME="VPNGate Mac"
APP_BUNDLE="$ROOT_DIR/build/${APP_NAME}.app"
CONTENTS_DIR="$APP_BUNDLE/Contents"
MACOS_DIR="$CONTENTS_DIR/MacOS"
RES_DIR="$CONTENTS_DIR/Resources"
SE_SRC_DIR="$ROOT_DIR/vendor/SoftEtherVPN_Stable"

echo "==> [1/4] Checking SoftEther arm64 SSL-VPN engine binaries..."
if [ ! -d "$SE_SRC_DIR" ]; then
    echo "Cloning upstream SoftEtherVPN_Stable and applying macOS utun patch..."
    mkdir -p "$ROOT_DIR/vendor"
    git clone https://github.com/SoftEtherVPN/SoftEtherVPN_Stable.git "$SE_SRC_DIR"
    git -C "$SE_SRC_DIR" checkout ed17437af9719ac66acab30faa29e375d613c35f
    git -C "$SE_SRC_DIR" apply "$ROOT_DIR/patches/softether-macos-utun.patch"
    (cd "$SE_SRC_DIR" && ./configure)
    OPENSSL_PREFIX="$(brew --prefix openssl)"
    READLINE_PREFIX="$(brew --prefix readline)"
    /usr/bin/python3 - "$SE_SRC_DIR/Makefile" "$OPENSSL_PREFIX" "$READLINE_PREFIX" <<'PY_MAK'
import sys
mak_path, ossl, rl = sys.argv[1], sys.argv[2], sys.argv[3]
txt = open(mak_path).read()
txt = txt.replace(
    "OPTIONS_COMPILE_RELEASE=-DNDEBUG -DVPN_SPEED",
    f"OPTIONS_COMPILE_RELEASE=-std=gnu11 -DNDEBUG -DVPN_SPEED -I{ossl}/include -I{rl}/include -Wno-deprecated-declarations -Wno-incompatible-function-pointer-types -Wno-int-conversion -Wno-pointer-sign"
)
txt = txt.replace(
    "-lssl -lcrypto -liconv -lreadline",
    f"{ossl}/lib/libssl.a {ossl}/lib/libcrypto.a -liconv {rl}/lib/libreadline.a"
)
open(mak_path, "w").write(txt)
PY_MAK
fi
if [ ! -x "$SE_SRC_DIR/bin/vpnclient/vpnclient" ] || [ ! -x "$SE_SRC_DIR/bin/vpncmd/vpncmd" ]; then
    echo "SoftEther binaries not found, building SoftEtherVPN_Stable..."
    make -C "$SE_SRC_DIR" -j8
fi

echo "==> [2/4] Creating macOS App Bundle structure..."
rm -rf "$APP_BUNDLE"
mkdir -p "$MACOS_DIR" "$RES_DIR/softether"

cat > "$CONTENTS_DIR/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>zh_CN</string>
    <key>CFBundleDisplayName</key>
    <string>VPNGate Mac</string>
    <key>CFBundleExecutable</key>
    <string>VPNGateMac</string>
    <key>CFBundleIconFile</key>
    <string>AppIcon</string>
    <key>CFBundleIdentifier</key>
    <string>org.vpngate.macos.sslvpn</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>VPNGate Mac</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>1.0.0</string>
    <key>CFBundleVersion</key>
    <string>1</string>
    <key>LSMinimumSystemVersion</key>
    <string>13.0</string>
    <key>NSHighResolutionCapable</key>
    <true/>
    <key>NSAppTransportSecurity</key>
    <dict>
        <key>NSAllowsArbitraryLoads</key>
        <true/>
    </dict>
</dict>
</plist>
PLIST

echo "==> [3/4] Generating AppIcon & compiling SwiftUI native app..."
MODULE_CACHE="/tmp/vpngate_swift_module_cache"
mkdir -p "$MODULE_CACHE"
/usr/bin/swift -module-cache-path "$MODULE_CACHE" - "$RES_DIR/AppIcon.icns" <<'SWIFT_ICON'
import AppKit
import Foundation

let icnsPath = CommandLine.arguments[1]
let chunks: [(String, Int)] = [
    ("ic07", 128),
    ("ic08", 256),
    ("ic09", 512),
    ("ic10", 1024)
]

var body = Data()
for (ostype, px) in chunks {
    let rep = NSBitmapImageRep(
        bitmapDataPlanes: nil,
        pixelsWide: px,
        pixelsHigh: px,
        bitsPerSample: 8,
        samplesPerPixel: 4,
        hasAlpha: true,
        isPlanar: false,
        colorSpaceName: .deviceRGB,
        bytesPerRow: 0,
        bitsPerPixel: 0
    )!
    NSGraphicsContext.saveGraphicsState()
    NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
    let rect = NSRect(x: 0, y: 0, width: px, height: px)
    let inset = CGFloat(px) * 0.06
    let card = rect.insetBy(dx: inset, dy: inset)
    let radius = CGFloat(px) * 0.22
    let path = NSBezierPath(roundedRect: card, xRadius: radius, yRadius: radius)
    let grad = NSGradient(colors: [
        NSColor(calibratedRed: 0.07, green: 0.36, blue: 0.92, alpha: 1.0),
        NSColor(calibratedRed: 0.05, green: 0.68, blue: 0.85, alpha: 1.0)
    ])!
    grad.draw(in: path, angle: -45)

    if let sym = NSImage(systemSymbolName: "shield.lefthalf.filled", accessibilityDescription: nil) {
        let cfg = NSImage.SymbolConfiguration(pointSize: CGFloat(px) * 0.48, weight: .bold)
        if let configured = sym.withSymbolConfiguration(cfg) {
            let symSize = configured.size
            let drawRect = NSRect(
                x: (CGFloat(px) - symSize.width) / 2.0,
                y: (CGFloat(px) - symSize.height) / 2.0,
                width: symSize.width,
                height: symSize.height
            )
            let tinted = NSImage(size: symSize)
            tinted.lockFocus()
            configured.draw(in: NSRect(origin: .zero, size: symSize))
            NSColor.white.set()
            NSRect(origin: .zero, size: symSize).fill(using: .sourceAtop)
            tinted.unlockFocus()
            tinted.draw(in: drawRect)
        }
    }
    NSGraphicsContext.restoreGraphicsState()

    if let png = rep.representation(using: .png, properties: [:]) {
        body.append(contentsOf: ostype.utf8)
        var chunkLen = UInt32(8 + png.count).bigEndian
        withUnsafeBytes(of: &chunkLen) { body.append(contentsOf: $0) }
        body.append(png)
    }
}

var icns = Data()
icns.append(contentsOf: "icns".utf8)
var totalLen = UInt32(8 + body.count).bigEndian
withUnsafeBytes(of: &totalLen) { icns.append(contentsOf: $0) }
icns.append(body)
try icns.write(to: URL(fileURLWithPath: icnsPath), options: .atomic)
SWIFT_ICON

/usr/bin/swiftc \
    -O \
    -swift-version 5 \
    -module-cache-path "$MODULE_CACHE" \
    -target arm64-apple-macosx13.0 \
    -framework SwiftUI \
    -framework AppKit \
    -framework LocalAuthentication \
    "$ROOT_DIR/Sources/VPNGateMac/Models.swift" \
    "$ROOT_DIR/Sources/VPNGateMac/ServerFetcher.swift" \
    "$ROOT_DIR/Sources/VPNGateMac/VPNManager.swift" \
    "$ROOT_DIR/Sources/VPNGateMac/ContentView.swift" \
    "$ROOT_DIR/Sources/VPNGateMac/VPNGateApp.swift" \
    -o "$MACOS_DIR/VPNGateMac"

echo "==> [4/4] Bundling SoftEther SSL-VPN engine & signing .app..."
cp "$ROOT_DIR/scripts/vpngate-daemon.py" "$RES_DIR/vpngate-daemon.py"
chmod 755 "$RES_DIR/vpngate-daemon.py"

cp "$SE_SRC_DIR/bin/vpnclient/vpnclient" "$RES_DIR/softether/vpnclient"
cp "$SE_SRC_DIR/bin/vpncmd/vpncmd" "$RES_DIR/softether/vpncmd"
cp "$SE_SRC_DIR/bin/vpnclient/hamcore.se2" "$RES_DIR/softether/hamcore.se2"
chmod 755 "$RES_DIR/softether/vpnclient" "$RES_DIR/softether/vpncmd"
chmod 644 "$RES_DIR/softether/hamcore.se2"

if [ -f "/opt/homebrew/opt/openssl/lib/ossl-modules/legacy.dylib" ]; then
    mkdir -p "$RES_DIR/softether/ossl-modules"
    cp "/opt/homebrew/opt/openssl/lib/ossl-modules/legacy.dylib" "$RES_DIR/softether/ossl-modules/legacy.dylib"
    chmod 755 "$RES_DIR/softether/ossl-modules/legacy.dylib"
    /usr/bin/codesign --force --sign - "$RES_DIR/softether/ossl-modules/legacy.dylib"
fi

/usr/bin/codesign --force --sign - "$RES_DIR/softether/vpnclient"
/usr/bin/codesign --force --sign - "$RES_DIR/softether/vpncmd"
/usr/bin/codesign --force --deep --sign - "$APP_BUNDLE"

echo "==> Done! Built native Apple Silicon app at: $APP_BUNDLE"
