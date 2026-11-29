#!/usr/bin/env bash
# Bangun paket rilis kandidat: exe self-contained win-x64 + config + docs + skrip validasi + SHA256SUMS.
# Pemakaian: ./build-release.sh [path-ke-dotnet]
set -euo pipefail
cd "$(dirname "$0")"
DOTNET="${1:-dotnet}"
VERSION="$(sed -n 's:.*<Version>\(.*\)</Version>.*:\1:p' src/RobloxChecker/RobloxChecker.csproj)"
NAME="RobloxChecker-${VERSION}-win-x64"
OUT="dist/${NAME}"
rm -rf "$OUT" "dist/${NAME}.zip"
mkdir -p "$OUT/docs" "$OUT/validation"

"$DOTNET" test tests/RobloxChecker.Tests -c Release
"$DOTNET" publish src/RobloxChecker -c Release -r win-x64 --self-contained true \
  -p:PublishSingleFile=true -p:DebugType=none -p:IncludeNativeLibrariesForSelfExtract=true -o "$OUT/bin"

mv "$OUT/bin/RobloxChecker.exe" "$OUT/"
cp config/checker.config.json config/indicators.json "$OUT/"
rm -rf "$OUT/bin"
cp docs/*.md docs/*.txt docs/*.json "$OUT/docs/"
cp validation/*.ps1 validation/*.xml "$OUT/validation/"
cp RELEASE_NOTES.md README.md "$OUT/"

# Skrip PowerShell: CRLF + UTF-8 BOM supaya Windows PowerShell 5.1 membaca karakter non-ASCII dengan benar.
for f in "$OUT"/validation/*.ps1; do
  python3 - "$f" <<'PY'
import sys
p = sys.argv[1]
t = open(p, encoding="utf-8").read().replace("\r\n", "\n").replace("\n", "\r\n")
open(p, "w", encoding="utf-8-sig", newline="").write(t)
PY
done

(cd "$OUT" && find . -type f ! -name SHA256SUMS.txt | sort | xargs shasum -a 256 > SHA256SUMS.txt)
(cd dist && zip -qr "${NAME}.zip" "${NAME}")
shasum -a 256 "dist/${NAME}.zip" > "dist/${NAME}.zip.sha256"
echo "Paket: dist/${NAME}.zip"
cat "dist/${NAME}.zip.sha256"
