#!/usr/bin/env bash
# Chạy `docker compose` cho đúng một bản cài kiểu một máy. Mọi lệnh khác (up.sh, unit systemd, người vận
# hành) đi qua đây:
#
#   deploy/single/compose.sh <thư mục cài> ps
#   deploy/single/compose.sh <thư mục cài> run --rm siemctl source list
#   deploy/single/compose.sh <thư mục cài> down          # dữ liệu còn; thêm --volumes là xoá hết
#
# Vì sao cần: Compose cho biến của shell thắng tệp --env-file. Shell còn giữ `eval "$(make -s lab-env)"` mà
# gọi thẳng thì bản cài thật nhận mật khẩu công khai của lab, không một lời báo. Tệp này xoá mọi biến
# SIEM_*, SINGLE_*, COMPOSE_* của shell trước, nên kết quả chỉ phụ thuộc thư mục cài.
set -euo pipefail

if [ $# -lt 2 ] || [ -z "$1" ]; then
  echo "dùng: deploy/single/compose.sh <thư mục cài> <lệnh của docker compose…>" >&2
  exit 2
fi
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
dir=$(cd "$1" && pwd -P)
shift
for f in siem.yaml secrets.env compose.env certs/ingest.key; do
  if [ ! -r "$dir/$f" ]; then
    echo "compose: không đọc được $dir/$f; chạy deploy/single/setup.sh $dir trước (cùng tài khoản)" >&2
    exit 1
  fi
done

# Khoá API của người gõ `siemctl query` là biến SIEM_* duy nhất của shell được đi tiếp, và chỉ vào container siemctl,
# dưới dạng tệp. Khoá không nằm trên dòng lệnh nào, và chỉ làm được đúng những gì nó được cấp.
api_key=${SIEM_API_KEY:-}
while read -r name; do unset "$name"; done < <(compgen -e | grep -E '^(SIEM|SINGLE|COMPOSE)_' || true)
export SINGLE_API_KEY=$api_key
export SINGLE_DIR=$dir
# Kiểm toán ghi ai gõ lệnh. Trong container chỉ có người dùng "nonroot" của image, nên đưa tên từ máy chủ vào;
# qua sudo thì là người đã gõ sudo, không phải root.
export SINGLE_OPERATOR=${SUDO_USER:-$(id -un)}
# Khoá nhiều dòng nên không nằm trong secrets.env, mà đọc từ chính tệp của nó: chỉ có một bản khoá trên đĩa.
SINGLE_INGEST_KEY=$(cat "$dir/certs/ingest.key")
export SINGLE_INGEST_KEY
# Có pgbackrest.conf là đã bật sao lưu PostgreSQL (LLD 05 mục 3.14); có khoá trong secrets.env là đã bật bản lưu sự kiện
# (mục 3.10). Chưa bật thì biến vẫn phải có mặt, để trống: Compose dừng khi thiếu biến, còn trống thì nó không tạo tệp bí mật
# nào.
if ! grep -q '^SIEM_ARCHIVE_SECRET_KEY=' "$dir/secrets.env"; then export SIEM_ARCHIVE_SECRET_KEY=; fi
# Bản cài cũ chưa có khoá bản cài, tài khoản siem_api, siem_search hay hai tài khoản bảng tra; missing-secrets.sh thêm
# chúng lúc lên bản mới.
for name in SIEM_INSTALL_KEY SIEM_PASSWORD_SIEM_API SIEM_API_POSTGRES_DSN SIEM_PASSWORD_SIEM_SEARCH SIEM_API_CLICKHOUSE_PASSWORD \
  SIEM_PASSWORD_SIEM_LOOKUP_SOURCE SIEM_PASSWORD_SIEM_LOOKUP_WRITER SIEM_JOBS_LOOKUP_CLICKHOUSE_PASSWORD SIEM_JOBS_LOOKUP_SOURCE_PASSWORD; do
  if ! grep -q "^$name=" "$dir/secrets.env"; then export "$name="; fi
done
# Chuông canh ở ngoài (LLD 06 mục 3.9): chỉ có khi người vận hành đã khai.
if ! grep -q '^SIEM_NOTIFY_HEARTBEAT_URL=' "$dir/secrets.env"; then export SIEM_NOTIFY_HEARTBEAT_URL=; fi
# up.sh tạo token của sự kiện thử khi bản cài đã có nguồn đầu tiên.
if ! grep -qs '^SINGLE_SMOKE_TOKEN=' "$dir/tokens.env"; then export SINGLE_SMOKE_TOKEN=; fi
SINGLE_PGBACKREST_CONF='' SINGLE_ARCHIVE_MODE=off SINGLE_BACKUP_REV=off
if [ -r "$dir/pgbackrest.conf" ]; then
  SINGLE_PGBACKREST_CONF=$(cat "$dir/pgbackrest.conf")
  SINGLE_ARCHIVE_MODE=on
  SINGLE_BACKUP_REV=$(sha256sum <"$dir/pgbackrest.conf" | cut -c1-12)
fi
export SINGLE_PGBACKREST_CONF SINGLE_ARCHIVE_MODE SINGLE_BACKUP_REV

env=(--env-file "$dir/compose.env")
# image.env đi cùng một bản triển khai (scripts/single-upgrade.sh), nên nó thắng tên image trong compose.env.
if [ -r "$here/image.env" ]; then env+=(--env-file "$here/image.env"); fi
env+=(--env-file "$dir/secrets.env")
if [ -r "$dir/tokens.env" ]; then env+=(--env-file "$dir/tokens.env"); fi
# Bản hằng ngày của đường cài này vẫn có log giả (loggen ở profile demo từ LLD 13): bật cả hai, vì cờ --profile thay
# hẳn COMPOSE_PROFILES của compose.env. Bản cài do siemctl quản chỉ bật hang-ngay, nên tiếp quản là loggen dừng.
if grep -qs '^COMPOSE_PROFILES=hang-ngay$' "$dir/compose.env"; then env+=(--profile hang-ngay --profile demo); fi
exec docker compose -f "$here/compose.yaml" "${env[@]}" "$@"
