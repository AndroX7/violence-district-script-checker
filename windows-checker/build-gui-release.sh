#!/usr/bin/env bash
# Bangun zip VDIDChecker yang siap dites di Windows: satu exe portable (GUI + CLI), self-contained win-x64,
# config bawaan di dalam exe, ditambah checklist tes dan info build.
# Pemakaian: ./build-gui-release.sh [path-ke-dotnet]
set -euo pipefail
cd "$(dirname "$0")"
DOTNET="${1:-dotnet}"
VERSION="$(sed -n 's:.*<Version>\(.*\)</Version>.*:\1:p' src/RobloxChecker.Gui/RobloxChecker.Gui.csproj)"
STAMP="$(date +%Y%m%d-%H%M)"
NAME="VDIDChecker-${VERSION}-win-x64-${STAMP}"
OUT="dist/${NAME}"

# Obfuscation RobloxChecker.Core sementara MATI secara default (selama masa tes di Windows).
# Nyalakan untuk rilis final dengan OBFUSCATE=1.
OBFUSCATE="${OBFUSCATE:-0}"

# Build lama dihapus supaya tester tidak salah ambil zip.
rm -rf dist/VDIDChecker-*
mkdir -p "$OUT"

# Core di-rebuild bersih supaya tidak memakai sisa DLL yang sudah disamarkan dari build sebelumnya (dengan atau tanpa obfuscation).
rm -rf src/RobloxChecker.Core/bin src/RobloxChecker.Core/obj

# Test dijalankan terhadap build BERSIH (sebelum obfuscation), supaya member internal yang dipakai test tetap utuh.
"$DOTNET" test tests/RobloxChecker.Tests -c Release
"$DOTNET" test tests/RobloxChecker.Gui.Tests -c Release

PUBLISH_ARGS=(-p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableCompressionInSingleFile=true -p:DebugType=none)
if [ "$OBFUSCATE" = "1" ]; then
  # Obfuscator (Obfuscar) dipasang lewat tool manifest .config/dotnet-tools.json. Core.dll disamarkan saat
  # publish, sebelum dibungkus jadi single-file (lihat target ObfuscateCore di RobloxChecker.Gui.csproj).
  "$DOTNET" tool restore
  PUBLISH_ARGS+=(-p:Obfuscate=true "-p:ObfDotnet=$DOTNET")
fi

"$DOTNET" publish src/RobloxChecker.Gui -c Release -r win-x64 --self-contained true \
  "${PUBLISH_ARGS[@]}" -o "$OUT/bin"

mv "$OUT/bin/VDIDChecker.exe" "$OUT/"
rm -rf "$OUT/bin"
cp docs/GUI.md "$OUT/README-GUI.md"
cp docs/TEST-ON-WINDOWS.md "$OUT/TEST-ON-WINDOWS.md"

COMMIT="$(git rev-parse --short HEAD 2>/dev/null || echo unknown)"
DIRTY="$(git status --porcelain 2>/dev/null | grep -q . && echo " (+ perubahan belum di-commit)" || true)"
cat > "$OUT/BUILD_INFO.txt" <<EOF
VDID Checker ${VERSION}
Build : ${STAMP}
Commit: ${COMMIT}${DIRTY}
Target: Windows 10/11 x64, self-contained single file (tidak perlu install .NET)
Mulai : double-click VDIDChecker.exe → setujui UAC. Checklist: TEST-ON-WINDOWS.md
EOF

(cd "$OUT" && shasum -a 256 VDIDChecker.exe > SHA256SUMS.txt)
(cd dist && zip -qr "${NAME}.zip" "${NAME}")
shasum -a 256 "dist/${NAME}.zip" > "dist/${NAME}.zip.sha256"
echo "Exe:   $OUT/VDIDChecker.exe ($(du -h "$OUT/VDIDChecker.exe" | cut -f1))"
echo "Zip:   dist/${NAME}.zip ($(du -h "dist/${NAME}.zip" | cut -f1))"
cat "dist/${NAME}.zip.sha256"
