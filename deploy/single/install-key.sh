#!/usr/bin/env bash
# Thêm khoá của bản cài vào secrets.env của một bản cài sinh trước ngày 26/12/2026 (LLD 06 mục 3.7). up.sh và
# scripts/single-upgrade.sh gọi nó trước `siemctl migrate up`; đã có khoá thì không làm gì.
#
#   deploy/single/install-key.sh <thư mục cài>
#
# Không bao giờ thay một khoá đang có: mọi bí mật trong PostgreSQL được khoá bằng nó, và thay là không mở lại được
# cái nào. PostgreSQL cũng giữ một dấu của khoá, nên khoá sinh nhầm lần hai bị `migrate up` từ chối.
set -euo pipefail

dir=${1:?dùng: deploy/single/install-key.sh <thư mục cài>}
if grep -q '^SIEM_INSTALL_KEY=.' "$dir/secrets.env"; then exit 0; fi
key=$(openssl rand -hex 32)
[ "${#key}" -eq 64 ] || { echo "install-key: không sinh được khoá" >&2; exit 1; }
umask 077
# Ghi ra tệp mới rồi đổi tên: bị ngắt giữa chừng thì secrets.env cũ còn nguyên.
{
  cat "$dir/secrets.env"
  echo "# Khoá của bản cài: nó khoá mọi bí mật nằm trong PostgreSQL. KHÔNG đổi, và phải có trên phiếu khôi phục."
  echo "SIEM_INSTALL_KEY=$key"
} >"$dir/secrets.env.new"
mv "$dir/secrets.env.new" "$dir/secrets.env"
echo "install-key: đã sinh khoá của bản cài. Phiếu khôi phục cũ chưa có nó: in lại bằng $dir/siemctl backup kit"
