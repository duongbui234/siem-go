#!/usr/bin/env bash
# Chứng minh các luật ranh giới tự viết vẫn bắt được: chạy golangci-lint trên những gói cố ý vi phạm
# và đòi nó kêu đúng câu. `make lint-go` gọi sau lượt lint chính.
#
# Vì sao cần: một mẫu forbidigo gõ sai, một đường dẫn depguard không khớp tệp nào, hay một luật
# exclusions viết rộng quá, thì lint vẫn xanh và không ai biết luật đã chết.
#
# Đối số là lệnh chạy golangci-lint, ví dụ: scripts/lint-proof.sh go tool -modfile=tools/go.mod golangci-lint
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

# must_fail chạy lint trên gói $1 và đòi đầu ra có câu $2 của luật phải bắt. Phần còn lại là lệnh lint.
must_fail() {
  local dir=$1 message=$2 status=0 out
  shift 2
  out=$("$@" run "./$dir" 2>&1) || status=$?
  if [ "$status" -eq 0 ] || ! grep -qF "$message" <<<"$out"; then
    echo "lint-proof: luật '$message' không bắt được $dir (mã $status):" >&2
    echo "$out" >&2
    return 1
  fi
  echo "ok    lint-proof: $dir bị chặn"
}

must_fail scripts/testdata/nakedclient 'tạo client Kafka qua kafkax' "$@"
must_fail scripts/testdata/rawrecord 'client Kafka chỉ qua internal/platform/kafkax' "$@"
must_fail scripts/testdata/rawminio 'S3 chỉ qua internal/platform/s3x' "$@"
must_fail scripts/testdata/rawhtml 'ép sang kiểu này là tắt việc thoát ký tự' "$@"
