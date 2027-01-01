#!/bin/bash
set -euo pipefail

TAGS="with_lite_protocols,with_gvisor,with_quic,with_wireguard,with_awg,with_utls,with_xhttp,with_trusttunnel,with_openconnect,with_openvpn,with_tailscale,with_ikev2,with_lx_chain,with_lx_command,with_lx_idle_suspend,badlinkname,tfogo_checklinkname0,with_adblock_routing,with_purego"
OUT=${1:-$PWD/dist/sing-box.json}

mkdir -p "$(dirname "$OUT")"

pushd core
CGO_ENABLED=0 go run -trimpath -ldflags=-checklinkname=0 -tags "$TAGS" ./cmd/schemagen -o "$OUT"
popd

echo "wrote $OUT"
