#!/usr/bin/env bash
# Quét lỗ hổng đã biết trong image siem-go (F-09, T-10): lấy hai binary ra khỏi image rồi chạy govulncheck
# trên chính chúng.
#
#   scripts/image-vuln.sh siem-go:local go tool -modfile=tools/go.mod govulncheck
#
# Vì sao không chỉ dựa vào `make vuln`: lệnh đó quét mã nguồn bằng Go trên máy, còn thứ đem chạy được build
# bằng Go nằm trong Dockerfile. Image là scratch nên ngoài hai binary này không có phần mềm nào để quét; nếu
# có thêm tệp chạy được, script đỏ để người thêm nó phải nghĩ cách quét.
#
# Mã thoát khác 0 khi có lỗ hổng mà binary dùng tới, hay khi image có tệp chạy được lạ.
set -euo pipefail

image=${1:?dùng: scripts/image-vuln.sh <image> <lệnh govulncheck…>}
shift
work=$(mktemp -d) container=
trap '[ -z "$container" ] || docker rm "$container" >/dev/null; rm -rf "$work"' EXIT
container=$(docker create "$image")
# Tệp rỗng (/.dockerenv, /etc/hosts…) là chỗ Docker chừa để gắn lúc chạy, không phải của image.
docker export "$container" | tar -x -C "$work"

found=$(cd "$work" && find . -type f -size +0 -perm /111 | LC_ALL=C sort | paste -sd' ')
if [ "$found" != "./siem-go ./siemctl" ]; then
  echo "image-vuln: tệp chạy được trong image là '$found', muốn đúng './siem-go ./siemctl'" >&2
  exit 1
fi
for bin in siem-go siemctl; do
  echo "--- $bin ($(go version "$work/$bin" | awk '{ print $2 }'))"
  "$@" -mode=binary "$work/$bin"
done
