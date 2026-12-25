#!/usr/bin/env bash
# Kiểm phiên bản Go đi cùng nhau và còn được hỗ trợ (quy-tac-code.md mục 1).
#  1. Dòng `go` và `toolchain` của go.mod và tools/go.mod giống nhau, và image build trong Dockerfile là
#     đúng bản đó: lệch thì binary phát hành được build bằng bản Go chưa bài nào chạy qua.
#  2. Go đang chạy (`go env GOVERSION`) đúng bằng toolchain đã khai; trong CI đặt
#     GOTOOLCHAIN=local nên lệch nghĩa là CI dùng sai bản.
#  3. Toolchain thuộc hai bản chính mới nhất mà go.dev còn hỗ trợ.
set -euo pipefail

root="$(git rev-parse --show-toplevel)"
cd "$root"

directive() { awk -v k="$1" '$1 == k { print $2; exit }' "$2"; }

fail=0
report() { echo "HỎNG  $*"; fail=1; }

main_go=$(directive go go.mod);        tools_go=$(directive go tools/go.mod)
main_tc=$(directive toolchain go.mod); tools_tc=$(directive toolchain tools/go.mod)

[ -n "$main_tc" ] || report "go.mod thiếu dòng toolchain"
[ "$main_go" = "$tools_go" ] || report "dòng go lệch: go.mod=$main_go, tools/go.mod=$tools_go"
[ "$main_tc" = "$tools_tc" ] || report "dòng toolchain lệch: go.mod=$main_tc, tools/go.mod=$tools_tc"

image_tc=go$(sed -nE 's/^FROM golang:([0-9.]+)-alpine@sha256:[0-9a-f]{64} AS build$/\1/p' Dockerfile)
[ "$image_tc" = "$main_tc" ] || report "Dockerfile build bằng '$image_tc', toolchain khai là $main_tc (dòng FROM phải ghim digest)"

running=$(go env GOVERSION)
[ "$running" = "$main_tc" ] || report "Go đang chạy là $running, toolchain khai là $main_tc"

# Danh sách bản ổn định còn hỗ trợ: go.dev chỉ liệt kê hai bản chính mới nhất.
if ! supported=$(curl -fsS --max-time 20 'https://go.dev/dl/?mode=json' \
    | python3 -c 'import json,sys; print(" ".join(r["version"] for r in json.load(sys.stdin) if r["stable"]))'); then
  report "không đọc được danh sách bản Go từ go.dev"
else
  minor() { echo "$1" | sed -E 's/^go([0-9]+\.[0-9]+).*/\1/'; }
  ok=0
  for v in $supported; do [ "$(minor "$v")" = "$(minor "$main_tc")" ] && ok=1; done
  [ "$ok" -eq 1 ] || report "$main_tc không thuộc các bản còn hỗ trợ: $supported"
fi

[ "$fail" -eq 0 ] && echo "ok    toolchain $main_tc (go $main_go), go.dev hỗ trợ: $supported"
exit "$fail"
