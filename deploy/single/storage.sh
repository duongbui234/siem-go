#!/usr/bin/env bash
# Khai chỗ lưu ngoài máy cho một bản cài kiểu một máy: bản lưu sự kiện, bản sao lưu PostgreSQL, và khoá để đọc lại chúng (LLD 05
# mục 3.10, 3.14, 3.15). Chạy một lần, sau up.sh:
#
#   deploy/single/storage.sh <thư mục cài>
#
# Cần sẵn ở nhà cho thuê, ba khoá khác nhau:
#   - một bucket cho sự kiện, bật khoá chống xoá kiểu governance, hạn mặc định 365 ngày; khoá ghi, đọc, liệt kê vào nó, có quyền đọc
#     cấu hình khoá chống xoá, KHÔNG có quyền xoá tệp hay bỏ qua governance;
#   - một bucket cho PostgreSQL, giữ phiên bản cũ 30 ngày; khoá ghi, đọc, liệt kê, xoá vào nó;
#   - một khoá chỉ đọc vào cả hai bucket. Khoá này lên phiếu khôi phục.
#
# Ghi ra, chỉ khi đã hỏi đủ và chưa tệp nào có sẵn:
#   siem.yaml         thêm mục archive.*; không có bí mật
#   secrets.env       thêm SIEM_ARCHIVE_SECRET_KEY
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
{
  cat "$dir/siem.yaml"
  cat <<YAML
# Bản lưu sự kiện ngoài máy (LLD 05 mục 3.10), do deploy/single/storage.sh thêm. secret_key nằm ở secrets.env.
archive:
  endpoint: $endpoint
  region: $region
  bucket: $events
  access_key: $events_key
  # Khoá công khai: máy này mã hoá được, không đọc lại được.
  recipient: $recipient
YAML
} >"$dir/siem.yaml.new"
{ cat "$dir/secrets.env"; echo "SIEM_ARCHIVE_SECRET_KEY=$events_secret"; } >"$dir/secrets.env.new"
chmod 0644 "$dir/siem.yaml.new"
# recovery.env đổi tên trước tiên: bị ngắt ở giữa thì khoá đọc đã có chỗ, và lần chạy sau dừng lại thay vì sinh khoá khác.
for f in recovery.env pgbackrest.conf secrets.env siem.yaml; do mv "$dir/$f.new" "$dir/$f"; done

cat <<NEXT

Đã khai chỗ lưu. Việc tiếp theo, theo đúng thứ tự:

  1. $here/up.sh $dir          (bản cài hằng ngày: make single-upgrade)
  2. $here/siemctl.sh $dir archive status      bucket sự kiện có giữ được bản gốc không
  3. $here/siemctl.sh $dir backup run
  4. $here/siemctl.sh $dir backup kit          in phiếu, CẤT RA NGOÀI MÁY NÀY
  5. $here/siemctl.sh $dir backup kit check
NEXT
