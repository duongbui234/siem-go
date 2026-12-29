#!/usr/bin/env bash
# Lên bản mới cho bản cài hằng ngày, hay đưa nó lên lần đầu (LLD 05 mục 3.8):
#
#   scripts/single-upgrade.sh /etc/siem-go        # hoặc make single-upgrade
#
#   1. Cây mã phải sạch và đúng bằng origin/main: thứ chạy mỗi ngày phải là thứ CI đã thấy.
#   2. Dựng image mang mã commit: siem-go:<phiên bản>. Tên theo phiên bản nên image cũ còn nguyên. Image PostgreSQL thì
#      mang tên theo nội dung của deploy/postgres: không đổi gì ở đó thì PostgreSQL không phải khởi động lại.
#   3. Chép tệp triển khai vào releases/<phiên bản>. Bản đang chạy không đọc gì từ cây mã.
#   4. siemctl migrate up bằng image mới. Hỏng ở đây thì dừng: current vẫn trỏ bản cũ, siem-go cũ vẫn chạy,
#      và khởi động lại máy vẫn lên bản cũ.
#   5. Đổi current sang bản mới, rồi up.sh.
#
# Quay về bản cũ, khi lược đồ chưa đổi: ln -sfn releases/<phiên bản cũ> current, rồi current/single/up.sh.
# Giữ ba bản triển khai gần nhất; image cũ thì không xoá.
set -euo pipefail

root="$(git rev-parse --show-toplevel)"
cd "$root"
dir=${1:?dùng: scripts/single-upgrade.sh <thư mục cài>; sinh nó bằng make single-setup}
dir=$(cd "$dir" && pwd -P)
[ -r "$dir/siem.yaml" ] || { echo "upgrade: $dir chưa phải thư mục cài; chạy make single-setup trước" >&2; exit 1; }

if [ -n "$(git status --porcelain)" ]; then
  echo "upgrade: cây mã còn thay đổi chưa commit; bản cài hằng ngày chỉ nhận mã đã commit" >&2
  exit 1
fi
git fetch --quiet origin main
if [ "$(git rev-parse HEAD)" != "$(git rev-parse origin/main)" ]; then
  echo "upgrade: HEAD không phải origin/main; push hoặc pull rồi chạy lại" >&2
  exit 1
fi

version=$(git describe --tags --always)
image=siem-go:$version loggen=siem-go-loggen:$version
docker build --quiet --build-arg VERSION="$version" -t "$image" . >/dev/null
docker build --quiet --target loggen -t "$loggen" . >/dev/null
postgres=siem-go-postgres:$(cat deploy/postgres/* | sha256sum | cut -c1-12)
docker image inspect "$postgres" >/dev/null 2>&1 || docker build --quiet -t "$postgres" deploy/postgres >/dev/null
echo "upgrade: đã dựng $image"

release=$dir/releases/$version
if [ "$(readlink "$dir/current" 2>/dev/null || true)" != "releases/$version" ]; then
  rm -rf "$release" # của một lần trước hỏng ở migrate; bản đang chạy thì không bao giờ vào nhánh này
  mkdir -p "$release"
  cp -R deploy/single deploy/clickhouse deploy/kafka "$release/"
  cp scripts/certs.sh "$release/single/" # renew-ca.sh và missing-secrets.sh của bản triển khai dùng nó
  printf 'SINGLE_IMAGE=%s\nSINGLE_LOGGEN_IMAGE=%s\nSINGLE_POSTGRES_IMAGE=%s\n' "$image" "$loggen" "$postgres" >"$release/image.env.tmp"
  mv "$release/image.env.tmp" "$release/single/image.env"
fi
compose() { "$release/single/compose.sh" "$dir" "$@"; }
"$release/single/missing-secrets.sh" "$dir"

# Lần đầu thì chưa có kho nào để áp lược đồ. Từ lần sau, kho đang chạy được để yên tới khi migrate xong:
# up ở đây sẽ tạo lại chúng theo bản mới, trong khi chưa biết bản mới có dùng được không.
if [ -z "$(compose ps --quiet postgres)" ] || [ -z "$(compose ps --quiet clickhouse)" ] || [ -z "$(compose ps --quiet kafka)" ]; then
  compose up -d --wait --wait-timeout 300 kafka clickhouse postgres
fi
if ! compose run --rm -T --no-deps siemctl migrate up -config /etc/siem-go/siem.yaml; then
  echo "upgrade: migrate hỏng, dừng ở đây; bản đang chạy không đổi" >&2
  exit 1
fi

ln -sfn "releases/$version" "$dir/current.tmp"
mv -T "$dir/current.tmp" "$dir/current" # đổi tên là nguyên tử: không lúc nào current vắng mặt
"$dir/current/single/up.sh" "$dir"

# Ba bản gần nhất, và không bao giờ bản đang dùng.
find "$dir/releases" -mindepth 1 -maxdepth 1 -type d ! -name "$version" -printf '%T@ %p\n' | sort -rn | tail -n +3 | cut -d' ' -f2- \
  | while read -r old; do rm -rf "$old"; done
echo "upgrade: $dir đang chạy $version"
