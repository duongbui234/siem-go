#!/usr/bin/env bash
# Chứng minh luật forbidigo tự viết vẫn bắt được: chạy golangci-lint trên một tệp cố ý vi phạm và
# đòi nó kêu đúng câu. `make lint-go` gọi sau lượt lint chính.
#
# Vì sao cần: một mẫu forbidigo gõ sai, hay một luật exclusions viết rộng quá, thì lint vẫn xanh
# và không ai biết luật đã chết.
#
# Đối số là lệnh chạy golangci-lint, ví dụ: scripts/lint-proof.sh go tool -modfile=tools/go.mod golangci-lint
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

status=0
out=$("$@" run ./scripts/testdata/nakedclient 2>&1) || status=$?
if [ "$status" -eq 0 ] || ! grep -q 'tạo client Kafka qua kafkax' <<<"$out"; then
  echo "lint-proof: luật cấm kgo.NewClient không bắt được scripts/testdata/nakedclient (mã $status):" >&2
  echo "$out" >&2
  exit 1
fi
echo "ok    lint-proof: kgo.NewClient ngoài kafkax và testkit bị chặn"
