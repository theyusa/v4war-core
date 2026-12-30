#!/bin/bash
set -euo pipefail

TAGS="with_lite_protocols,with_gvisor,with_quic,with_wireguard,with_awg,with_utls,with_xhttp,with_trusttunnel,with_openconnect,with_openvpn,with_tailscale,with_ikev2,with_lx_chain,with_lx_command,with_lx_idle_suspend,badlinkname,tfogo_checklinkname0"
if [[ "${WITH_ADBLOCK_ROUTING:-0}" == 1 ]]; then
  TAGS="$TAGS,with_adblock_routing"
fi
TARGET="android/arm64,android/arm,android/amd64"
DEST=${DEST:-$PWD/dist}

mkdir -p "$DEST"

pushd core
VERSION_SINGBOX=$(go list -m -f '{{if .Replace}}{{if .Replace.Version}}{{.Replace.Version}}{{else}}local{{end}}{{else}}{{.Version}}{{end}}' github.com/sagernet/sing-box)
if [ "$VERSION_SINGBOX" = "local" ]; then
  SINGBOX_DIR=$(go list -m -f '{{.Replace.Dir}}' github.com/sagernet/sing-box)
  VERSION_SINGBOX=$(git -C "$SINGBOX_DIR" describe --tags --always --dirty)
  VERSION_SINGBOX=${VERSION_SINGBOX#v}
fi
echo "Building sing-box: $VERSION_SINGBOX"

export CGO_LDFLAGS="${CGO_LDFLAGS:-} -Wl,-z,max-page-size=16384"
gomobile bind -v -o "$DEST/V4WarCore.aar" -target "$TARGET" -androidapi 24 -javapkg=io.v4war -libname=v4war -trimpath \
  -ldflags "-s -w -checklinkname=0 -X github.com/sagernet/sing-box/constant.Version=${VERSION_SINGBOX} -X runtime.godebugDefault=multipathtcp=0,tlsdemote256ecc=0 -extldflags=-Wl,-z,max-page-size=16384" \
  -tags "$TAGS" ./mobile
popd
