#!/usr/bin/env bash
# Chạy mọi luật Sigma đã dịch trên bộ mẫu thật của SigmaHQ và đòi content/sigma/verified.yaml đúng (LLD 13 mục 3.4).
# Bộ mẫu được tải theo commit đã ghim trong content/sigma/pin.yaml, kiểm SHA-256, và chỉ đọc trong bộ nhớ: không giải ra
# đĩa, không chép vào repo (giấy phép của mẫu chưa ghi rõ, phép thử 5).
#
# GitHub dựng tệp zip của một commit lúc tải. Ngày GitHub đổi cách nén thì SHA-256 lệch và bài đỏ: kiểm lại nội dung rồi
# ghim mã băm mới.
#
# Dùng: scripts/sigma-verify.sh [-update]   (-update viết lại verified.yaml)
set -euo pipefail

root="$(git rev-parse --show-toplevel)"
pin="$root/content/sigma/pin.yaml"
update=""
case "${1:-}" in
  "") ;;
  -update) update=1 ;;
  *) echo "dùng: scripts/sigma-verify.sh [-update]" >&2; exit 2 ;;
esac

# field đọc một khoá tầng ngoài cùng của pin.yaml; khoá thiếu hay rỗng là lỗi.
field() {
  local value
  value="$(awk -v key="$1:" '$1 == key { print $2; exit }' "$pin")"
  if [ -z "$value" ]; then
    echo "sigma-verify: $pin thiếu khoá $1" >&2
    exit 1
  fi
  printf '%s' "$value"
}

repository="$(field repository)"
commit="$(field samples_commit)"
want="$(field samples_sha256)"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

curl -fsSL --retry 3 --max-time 600 -o "$tmp/samples.zip" "$repository/archive/$commit.zip"
got="$(sha256sum "$tmp/samples.zip" | awk '{ print $1 }')"
if [ "$got" != "$want" ]; then
  echo "sigma-verify: SHA-256 của bộ mẫu là $got, pin.yaml ghim $want" >&2
  exit 1
fi

cd "$root"
SIGMA_SAMPLES="$tmp/samples.zip" SIGMA_VERIFY_UPDATE="$update" \
  go test -count=1 -tags sigmaverify -run '^TestSigma_VerifySamples$' -v ./internal/rulesample/
