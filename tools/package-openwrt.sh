#!/bin/sh
# Build the OpenWrt packages (.apk) of this tree with the OpenWrt SDK container.
# usage: tools/package-openwrt.sh [package architecture...]   (run from the top of the tree;
# docker or podman in PATH, or CONTAINER=<command>)
#
# The SDK is the one for aarch64_cortex-a53. The binary is the same for every architecture
# name given here, only the name in the package differs: apk refuses a package whose
# architecture is not in /etc/apk/arch, and OpenWiFi calls the same CPU
# aarch64_cortex-a53_neon-vfpv4.
set -eu
image=${SDK_IMAGE:-docker.io/openwrt/sdk:aarch64_cortex-a53-25.12.5}
[ $# -gt 0 ] || set -- aarch64_cortex-a53 aarch64_cortex-a53_neon-vfpv4
run=${CONTAINER:-$(command -v docker || command -v podman)}
commit=$(git rev-parse --short HEAD 2>/dev/null || cut -c1-7 .commit 2>/dev/null || echo unknown)
tag=$(git describe --tags --exact-match --match 'reverse-coa-poc-*' 2>/dev/null || true)
date=${tag#reverse-coa-poc-}
[ -n "$tag" ] || date=$(date -u +%Y%m%d)
version="1.12.0_git${date}"
release=${PKG_RELEASE:-1}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

name="radsecproxy-coa-${version}"
mkdir -p "$work/in/package" "$work/src/$name" "$work/out" dist
if git rev-parse --git-dir >/dev/null 2>&1; then
    git ls-files -z | xargs -0 tar -cf - | tar -xf - -C "$work/src/$name"
else
    tar --exclude=./dist -cf - . | tar -xf - -C "$work/src/$name"
fi
tar -C "$work/src" -czf "$work/in/$name.tar.gz" "$name"
cp -r packaging/openwrt/files "$work/in/package/"
sed -e "s|@PKG_VERSION@|${version}|" -e "s|@PKG_RELEASE@|${release}|" -e "s|@COMMIT@|${commit}|" \
    packaging/openwrt/Makefile > "$work/in/package/Makefile"
cat > "$work/in/build.sh" <<'EOF'
set -eu
cd /builder
[ -d scripts ] || ./setup.sh
./scripts/feeds update base
./scripts/feeds install libopenssl libnettle
mkdir -p dl package/radsecproxy-coa
cp /in/*.tar.gz dl/
cp -r /in/package/. package/radsecproxy-coa/
# without these the SDK builds every kernel module first
cat >> .config <<'EOC'
# CONFIG_ALL is not set
# CONFIG_ALL_KMODS is not set
# CONFIG_ALL_NONSHARED is not set
CONFIG_PACKAGE_radsecproxy-coa=m
EOC
make defconfig
for arch in "$@"; do
    make package/radsecproxy-coa/clean COA_PKGARCH="$arch"
    make package/radsecproxy-coa/compile COA_PKGARCH="$arch" -j"$(nproc)" V=s
    apk=$(find bin -name 'radsecproxy-coa-*.apk')
    cp "$apk" "/out/$(basename "$apk" .apk).${arch}.apk"
    rm "$apk"
done
EOF
chmod -R a+rX "$work"
chmod 777 "$work/out"
"$run" run --rm --platform linux/amd64 -v "$work/in:/in:ro" -v "$work/out:/out" "$image" bash /in/build.sh "$@"
for f in "$work"/out/*.apk; do
    cp "$f" dist/
    (cd dist && sha256sum "$(basename "$f")" > "$(basename "$f").sha256")
    echo "dist/$(basename "$f")"
done
