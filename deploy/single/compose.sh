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

while read -r name; do unset "$name"; done < <(compgen -e | grep -E '^(SIEM|SINGLE|COMPOSE)_' || true)
export SINGLE_DIR=$dir
# Khoá nhiều dòng nên không nằm trong secrets.env, mà đọc từ chính tệp của nó: chỉ có một bản khoá trên đĩa.
SINGLE_INGEST_KEY=$(cat "$dir/certs/ingest.key")
export SINGLE_INGEST_KEY

env=(--env-file "$dir/compose.env")
# image.env đi cùng một bản triển khai (scripts/single-upgrade.sh), nên nó thắng tên image trong compose.env.
if [ -r "$here/image.env" ]; then env+=(--env-file "$here/image.env"); fi
env+=(--env-file "$dir/secrets.env")
if [ -r "$dir/tokens.env" ]; then env+=(--env-file "$dir/tokens.env"); fi
exec docker compose -f "$here/compose.yaml" "${env[@]}" "$@"
