#!/usr/bin/env bash
# Khai chỗ lưu ngoài máy cho một bản cài kiểu một máy: bản lưu sự kiện, bản sao lưu PostgreSQL, và khoá để đọc lại chúng (LLD 05
# mục 3.10, 3.14, 3.15). Chạy một lần, sau up.sh hay sau siemctl install:
#
#   deploy/single/storage.sh <thư mục cài>
#
# Cần sẵn ở nhà cho thuê, ba khoá khác nhau:
#   - một bucket cho sự kiện, bật khoá chống xoá kiểu governance, hạn mặc định 365 ngày, và quy tắc tự xoá tệp sau 365 ngày (ở
#     Backblaze: ẩn sau 365 ngày, xoá 1 ngày sau khi ẩn), vì siem-go không xoá gì ở đó; khoá ghi, đọc, liệt kê vào nó, có quyền đọc
#     cấu hình khoá chống xoá, KHÔNG có quyền xoá tệp hay bỏ qua governance;
#   - một bucket cho PostgreSQL, giữ phiên bản cũ 30 ngày; khoá ghi, đọc, liệt kê vào nó, xoá được theo tên, KHÔNG xoá được đúng
#     phiên bản (ở Backblaze: có writeFiles, không có deleteFiles);
#   - một khoá chỉ đọc vào cả hai bucket. Khoá này lên phiếu khôi phục.
#
# Ghi ra, chỉ khi đã hỏi đủ và chưa tệp nào có sẵn:
#   siem.yaml         thêm mục archive.*, và hai khoá mà bản cài sinh trước ngày 25/12/2026 chưa có; không có bí mật
#   secrets.env       thêm SIEM_ARCHIVE_SECRET_KEY; bản cài của siemctl thì ghi secrets/SIEM_ARCHIVE_SECRET_KEY (LLD 13)
#   pgbackrest.conf   0600: bucket, khoá và khoá mã hoá của bản sao lưu
#   recovery.env      0600: khoá chỉ đọc và khoá đọc sự kiện. Không container nào nhận tệp này
#
# Khoá mã hoá do máy này sinh ra và chưa nằm ở đâu khác. Mất máy trước khi cất phiếu thì mọi thứ đã lưu là rác, nên câu cuối cùng
# script in ra là lệnh in phiếu.
#
# --khoa-x25519: sinh khoá đọc sự kiện loại X25519 thay cho loại hậu lượng tử.
set -euo pipefail

classic=()
if [ "${1:-}" = --khoa-x25519 ]; then classic=(-classic); shift; fi
if [ $# -ne 1 ] || [ -z "$1" ]; then echo "dùng: deploy/single/storage.sh [--khoa-x25519] <thư mục cài>" >&2; exit 2; fi
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
dir=$(cd "$1" && pwd -P)
umask 077

[ -x "$dir/bin/siemctl" ] || { echo "storage: chưa có $dir/bin/siemctl; chạy up.sh một lần trước" >&2; exit 1; }
# Khai đè lên một chỗ lưu đang dùng là đổi khoá mã hoá giữa chừng: phần cũ không ai mở được nữa bằng phiếu mới.
for f in pgbackrest.conf recovery.env; do
  [ ! -e "$dir/$f" ] || { echo "storage: $dir/$f đã có; bản cài này đã khai chỗ lưu. Muốn khai lại thì cất phiếu cũ rồi dời hai tệp đó đi chỗ khác" >&2; exit 1; }
done
if grep -q '^archive:' "$dir/siem.yaml"; then echo "storage: siem.yaml đã có mục archive" >&2; exit 1; fi

# ask <câu hỏi> <biến>: hỏi tới khi có câu trả lời; giá trị chỉ được chứa ký tự mà YAML, INI và URL đều hiểu như nhau.
ask() {
  local answer=
  while true; do
    read -r -p "$1: " answer
    [[ $answer =~ ^[A-Za-z0-9._:/+=-]+$ ]] && break
    echo "  chỉ gồm chữ cái, chữ số và . _ : / + = -" >&2
  done
  printf -v "$2" '%s' "$answer"
}
# ask_secret như ask, không hiện chữ gõ ra.
ask_secret() {
  local answer=
  while true; do
    read -r -s -p "$1 (không hiện chữ): " answer
    echo >&2
    [[ $answer =~ ^[A-Za-z0-9._:/+=-]+$ ]] && break
    echo "  chỉ gồm chữ cái, chữ số và . _ : / + = -" >&2
  done
  printf -v "$2" '%s' "$answer"
}
ask "Địa chỉ S3, không có https:// (ví dụ s3.eu-central-003.backblazeb2.com)" endpoint
ask "Vùng (ví dụ eu-central-003)" region
ask "Bucket của sự kiện" events
ask "  mã khoá ghi vào bucket đó" events_key
ask_secret "  bí mật của khoá đó" events_secret
ask "Bucket của PostgreSQL" postgres
ask "  mã khoá ghi vào bucket đó" postgres_key
ask_secret "  bí mật của khoá đó" postgres_secret
ask "Mã của khoá CHỈ ĐỌC vào cả hai bucket" read_key
ask_secret "  bí mật của khoá đó" read_secret

keys=$("$dir/bin/siemctl" backup keygen ${classic[@]+"${classic[@]}"})
identity=$(sed -n 's/^SIEM_RECOVERY_IDENTITY=//p' <<<"$keys")
recipient=$(sed -n 's/^SIEM_ARCHIVE_RECIPIENT=//p' <<<"$keys")
cipher=$(openssl rand -hex 32)
[ -n "$identity" ] && [ -n "$recipient" ] && [ "${#cipher}" -eq 64 ] || { echo "storage: không sinh được khoá" >&2; exit 1; }

cat >"$dir/pgbackrest.conf.new" <<CONF
# Chỗ sao lưu PostgreSQL, do deploy/single/storage.sh sinh. Mất repo1-cipher-pass là mất mọi bản sao lưu.
[global]
repo1-s3-endpoint=$endpoint
repo1-s3-region=$region
repo1-s3-bucket=$postgres
repo1-s3-key=$postgres_key
repo1-s3-key-secret=$postgres_secret
repo1-cipher-pass=$cipher
CONF
cat >"$dir/recovery.env.new" <<ENV
# Khoá để đọc lại bản lưu và bản sao lưu, do deploy/single/storage.sh sinh. Ai đọc được tệp này đọc được mọi log đã lưu. Chỉ
# siemctl trên máy chủ dùng nó (backup kit, restore verify).
SIEM_RECOVERY_ACCESS_KEY=$read_key
SIEM_RECOVERY_SECRET_KEY=$read_secret
SIEM_RECOVERY_IDENTITY=$identity
ENV
# setup.sh không ghi đè siem.yaml đang có, nên bản cài cũ thiếu hai khoá: nơi jobs lấy tệp Parquet, và container để gọi pgBackRest. Thiếu
# cái đầu thì jobs từ chối khởi động ngay khi có mục archive.
# setting <biến> <mặc định>: đọc một dòng của compose.env.
setting() { local v; v=$(sed -n "s/^$1=//p" "$dir/compose.env"); echo "${v:-$2}"; }
url=
grep -q '^  http_url:' "$dir/siem.yaml" || url=http://127.0.0.1:$(setting SINGLE_CLICKHOUSE_HTTP_PORT 8125)
{
  awk -v url="$url" '{ print } /^clickhouse:/ && url != "" { print "  http_url: " url }' "$dir/siem.yaml"
  grep -q '^recovery:' "$dir/siem.yaml" || printf 'recovery:\n  postgres_container: %s-postgres-1\n' "$(setting SINGLE_PROJECT siem-go-single)"
  cat <<YAML
# Bản lưu sự kiện ngoài máy (LLD 05 mục 3.10), do deploy/single/storage.sh thêm. secret_key nằm ở secrets.env.
archive:
  endpoint: $endpoint
  region: $region
  bucket: $events
  access_key: $events_key
  # Khoá công khai: máy này mã hoá được, không đọc lại được.
  recipient: $recipient
  # Trần của cả bucket, byte. Chạm trần thì ngừng gửi và báo sự cố; bỏ dấu # để dùng. Phần PostgreSQL là recovery.max_bytes, chỉ để báo.
  # max_bytes: 9000000000
  # Khoảng cách giữa hai lượt gửi, mặc định 30m; nhà cho thuê đếm lượt gọi thì đặt thưa hơn, kèm SINGLE_WAL_SECONDS ở compose.env.
  # every: 2h
YAML
} >"$dir/siem.yaml.new"
# Bản cài của siemctl cất mỗi bí mật một tệp; bản cài bằng script cất chung trong secrets.env.
if [ -d "$dir/secrets" ]; then
  secret=secrets/SIEM_ARCHIVE_SECRET_KEY
  printf '%s' "$events_secret" >"$dir/$secret.new"
else
  secret=secrets.env
  { cat "$dir/secrets.env"; echo "SIEM_ARCHIVE_SECRET_KEY=$events_secret"; } >"$dir/secrets.env.new"
fi
chmod 0644 "$dir/siem.yaml.new"
# recovery.env đổi tên trước tiên: bị ngắt ở giữa thì khoá đọc đã có chỗ, và lần chạy sau dừng lại thay vì sinh khoá khác.
for f in recovery.env pgbackrest.conf "$secret" siem.yaml; do mv "$dir/$f.new" "$dir/$f"; done

if [ -d "$dir/secrets" ]; then
  up="$dir/siemctl compose up -d --wait && $dir/siemctl compose up -d --force-recreate --no-deps siem-go"
else
  up="$here/up.sh $dir"
  if [ -e "$dir/siem-go.service" ]; then up="make single-upgrade SINGLE_DIR=$dir"; fi
fi
cat <<NEXT

Đã khai chỗ lưu. Việc tiếp theo, theo đúng thứ tự:

  1. $up
  2. $dir/siemctl archive status      bucket sự kiện có giữ được bản gốc không
  3. $dir/siemctl backup run
  4. $dir/siemctl backup kit          in phiếu, CẤT RA NGOÀI MÁY NÀY
  5. $dir/siemctl backup kit check    gõ lại khoá từ phiếu
  6. $dir/siemctl restore verify      dựng lại thử; chờ có tệp đầu tiên trong bản lưu, khoảng 30 phút
NEXT
if [ -e "$dir/siem-go-backup.timer" ]; then
  cat <<NEXT
  7. sudo systemctl link $dir/siem-go-backup.service $dir/siem-go-restore-verify.service
  8. sudo systemctl enable --now $dir/siem-go-backup.timer $dir/siem-go-restore-verify.timer
NEXT
fi
