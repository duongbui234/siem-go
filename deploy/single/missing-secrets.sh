#!/usr/bin/env bash
# Đưa một bản cài cũ tới chỗ bản mới cần, trước khi container nào của bản mới được tạo. Với secrets.env: thêm mọi bí mật
# còn thiếu, tức khoá của bản cài (bản sinh trước ngày 26/12/2026, LLD 06 mục 3.7), tài khoản PostgreSQL riêng của api
# (bản sinh trước ngày 27/12/2026, LLD 07 mục 3.9) và tài khoản ClickHouse siem_search của câu tìm (bản sinh trước ngày
# 28/12/2026, LLD 08 mục 3.2). Với certs/: chuyển chứng chỉ vào certs/public, thư mục mà compose.yaml gắn (bản sinh
# trước ngày 29/12/2026, LLD 10 mục 3.3); CA thì giữ nguyên, đổi CA là việc của renew-ca.sh.
# up.sh và scripts/single-upgrade.sh gọi nó trước `siemctl migrate up`; đủ rồi thì không làm gì.
#
#   deploy/single/missing-secrets.sh <thư mục cài>
#
# Không bao giờ thay một giá trị đang có: khoá bản cài khoá mọi bí mật trong PostgreSQL, thay là không mở lại được
# cái nào (PostgreSQL giữ một dấu của khoá, nên khoá sinh nhầm lần hai bị `migrate up` từ chối).
set -euo pipefail

dir=${1:?dùng: deploy/single/missing-secrets.sh <thư mục cài>}
file=$dir/secrets.env

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
# Bản triển khai hằng ngày mang certs.sh theo (scripts/single-upgrade.sh); trong cây mã thì nó ở scripts/.
certs_lib=$here/certs.sh
[ -r "$certs_lib" ] || certs_lib=$here/../../scripts/certs.sh
# shellcheck source=scripts/certs.sh
. "$certs_lib"
# Chạy lại được: đã ở certs/public rồi thì chỉ nối lại liên kết bị mất.
if [ -e "$dir/certs/ca.crt" ] || [ -e "$dir/certs/public/ca.crt" ]; then certs_publish "$dir/certs" ca.crt ingest.crt; fi
# have <tên>: secrets.env đã có dòng đặt giá trị không rỗng cho tên này.
have() { grep -q "^$1=." "$file"; }
# hex <số byte>: in một chuỗi ngẫu nhiên dạng hex; openssl hỏng thì dừng cả script, không ghi giá trị rỗng.
hex() {
  local v
  v=$(openssl rand -hex "$1")
  [ "${#v}" -eq $((2 * $1)) ] || { echo "missing-secrets: openssl không sinh được số ngẫu nhiên" >&2; exit 1; }
  printf '%s' "$v"
}

add=()
said=()
if ! have SIEM_INSTALL_KEY; then
  key=$(hex 32)
  add+=("# Khoá của bản cài: nó khoá mọi bí mật nằm trong PostgreSQL. KHÔNG đổi, và phải có trên phiếu khôi phục." "SIEM_INSTALL_KEY=$key")
  said+=("đã sinh khoá của bản cài. Phiếu khôi phục cũ chưa có nó: in lại bằng $dir/siemctl backup kit")
fi

if ! have SIEM_PASSWORD_SIEM_API || ! have SIEM_API_POSTGRES_DSN; then
  if have SIEM_API_POSTGRES_DSN; then
    echo "missing-secrets: $file có SIEM_API_POSTGRES_DSN mà thiếu SIEM_PASSWORD_SIEM_API; thêm đúng mật khẩu trong DSN đó rồi chạy lại" >&2
    exit 1
  fi
  if have SIEM_PASSWORD_SIEM_API; then
    password=$(sed -n 's/^SIEM_PASSWORD_SIEM_API=//p' "$file")
  else
    password=$(hex 24)
    add+=("SIEM_PASSWORD_SIEM_API=$password")
  fi
  # DSN của api là DSN đang dùng, đổi sang đăng nhập bằng siem_api: cùng máy, cổng và tham số.
  dsn=$(sed -n "s|^SIEM_POSTGRES_DSN=postgres://siem_app:[^@]*@\(.*\)$|postgres://siem_api:$password@\1|p" "$file")
  [ -n "$dsn" ] || { echo "missing-secrets: không đọc được SIEM_POSTGRES_DSN dạng postgres://siem_app:…@… trong $file; tự thêm SIEM_API_POSTGRES_DSN cho role siem_api" >&2; exit 1; }
  add+=("SIEM_API_POSTGRES_DSN=$dsn")
  said+=("đã thêm tài khoản PostgreSQL riêng của api (role siem_api)")
fi

# Một mật khẩu, hai tên: migrate đặt nó cho tài khoản siem_search, api đăng nhập bằng nó. Dòng nào đã có thì giữ, dòng
# còn thiếu lấy đúng giá trị của dòng kia.
if ! have SIEM_PASSWORD_SIEM_SEARCH || ! have SIEM_API_CLICKHOUSE_PASSWORD; then
  password=$(sed -n 's/^SIEM_PASSWORD_SIEM_SEARCH=//p' "$file")
  [ -n "$password" ] || password=$(sed -n 's/^SIEM_API_CLICKHOUSE_PASSWORD=//p' "$file")
  [ -n "$password" ] || password=$(hex 24)
  have SIEM_PASSWORD_SIEM_SEARCH || add+=("SIEM_PASSWORD_SIEM_SEARCH=$password")
  have SIEM_API_CLICKHOUSE_PASSWORD || add+=("SIEM_API_CLICKHOUSE_PASSWORD=$password")
  said+=("đã thêm tài khoản ClickHouse siem_search cho câu tìm của api")
fi

# Hai tài khoản ClickHouse của bảng tra (ADR-0052), mỗi mật khẩu hai tên: migrate đặt nó, jobs dùng nó. Dòng nào đã có
# thì giữ, dòng còn thiếu lấy đúng giá trị của dòng kia.
# pair <tên của migrate> <tên của jobs>
pair() {
  local password
  if have "$1" && have "$2"; then return 0; fi
  password=$(sed -n "s/^$1=//p" "$file")
  [ -n "$password" ] || password=$(sed -n "s/^$2=//p" "$file")
  [ -n "$password" ] || password=$(hex 24)
  have "$1" || add+=("$1=$password")
  have "$2" || add+=("$2=$password")
  lookup_added=1
}
lookup_added=0
pair SIEM_PASSWORD_SIEM_LOOKUP_SOURCE SIEM_JOBS_LOOKUP_SOURCE_PASSWORD
pair SIEM_PASSWORD_SIEM_LOOKUP_WRITER SIEM_JOBS_LOOKUP_CLICKHOUSE_PASSWORD
[ "$lookup_added" -eq 0 ] || said+=("đã thêm hai tài khoản ClickHouse cho bảng tra")

# Token tĩnh của REST đã bỏ. Dòng cũ không còn đi vào container nào; chỉ nhắc, vì tệp này không sửa dòng nào đang có.
if have SIEM_API_TOKEN; then
  echo "missing-secrets: SIEM_API_TOKEN trong $file không còn tác dụng; tạo khoá bằng $dir/siemctl apikey create rồi xoá dòng đó"
fi

[ "${#add[@]}" -gt 0 ] || exit 0
umask 077
# Ghi ra tệp mới rồi đổi tên: bị ngắt giữa chừng thì secrets.env cũ còn nguyên.
{
  cat "$file"
  # Tệp sửa tay có thể không kết thúc bằng dấu xuống dòng: thiếu nó thì dòng mới dính vào dòng cuối.
  [ -z "$(tail -c1 "$file")" ] || echo
  printf '%s\n' "${add[@]}"
} >"$file.new"
mv "$file.new" "$file"
for line in "${said[@]}"; do echo "missing-secrets: $line"; done
