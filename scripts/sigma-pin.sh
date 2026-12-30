#!/usr/bin/env bash
# Dựng lại content/sigma/rules.zip từ bản SigmaHQ đã ghim trong content/sigma/pin.yaml (LLD 13 mục 3.4). Zip chỉ giữ
# rules/, rules-emerging-threats/, rules-threat-hunting/ và LICENSE, bỏ thư mục gốc của GitHub; tên xếp theo byte, giờ và
# quyền của mọi mục cố định, nên chạy lại ra đúng từng byte.
#
# Tệp tải về là dữ liệu của người khác: tải và giải vào một thư mục tạm riêng, không chạy gì trong đó, chỉ lấy tệp thường
# (liên kết mềm trong zip bị bỏ, vì theo nó là chép một tệp của máy này vào repo).
#
# Lên bản mới: sửa release, commit, archive_sha256 trong pin.yaml, chạy `make sigma-pin`, dán zip_sha256 mà script in ra,
# rồi `make content-report` và `make sigma-verify-update`.
#
# Dùng: scripts/sigma-pin.sh
set -euo pipefail

root="$(git rev-parse --show-toplevel)"
dir="$root/content/sigma"
pin="$dir/pin.yaml"

# field đọc một khoá tầng ngoài cùng của pin.yaml; khoá thiếu hay rỗng là lỗi.
field() {
  local value
  value="$(awk -v key="$1:" '$1 == key { print $2; exit }' "$pin")"
  if [ -z "$value" ]; then
    echo "sigma-pin: $pin thiếu khoá $1" >&2
    exit 1
  fi
  printf '%s' "$value"
}

repository="$(field repository)"
release="$(field release)"
archive_sha="$(field archive_sha256)"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

curl -fsSL --retry 3 --max-time 600 -o "$tmp/archive.zip" "$repository/archive/refs/tags/$release.zip"
got="$(sha256sum "$tmp/archive.zip" | awk '{ print $1 }')"
if [ "$got" != "$archive_sha" ]; then
  echo "sigma-pin: SHA-256 của bản tải về là $got, pin.yaml ghim $archive_sha" >&2
  exit 1
fi

# GitHub đặt mọi thứ dưới một thư mục "<repo>-<thẻ>".
top="sigma-$release"
mkdir "$tmp/unpacked"
unzip -q "$tmp/archive.zip" "$top/rules/*" "$top/rules-emerging-threats/*" "$top/rules-threat-hunting/*" "$top/LICENSE" \
  -d "$tmp/unpacked"

cd "$tmp/unpacked/$top"
find LICENSE rules rules-emerging-threats rules-threat-hunting -type f \( -name '*.yml' -o -name LICENSE \) |
  LC_ALL=C sort >"$tmp/files"
while IFS= read -r file; do
  chmod 0644 "$file"
  TZ=UTC touch -t 198001010000.00 "$file"
done <"$tmp/files"
# -X bỏ trường phụ (uid, giờ chính xác), -D bỏ mục thư mục: hai thứ đổi theo máy.
TZ=UTC zip -q -X -D -9 "$tmp/rules.zip" -@ <"$tmp/files"

cp "$tmp/rules.zip" "$dir/rules.zip"
echo "sigma-pin: $(wc -l <"$tmp/files") tệp, $(stat -c %s "$dir/rules.zip") byte"
echo "sigma-pin: zip_sha256: $(sha256sum "$dir/rules.zip" | awk '{ print $1 }')"
