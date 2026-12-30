#!/usr/bin/env bash
# Tạm dừng chuông canh ở ngoài (LLD 06 mục 3.9), để máy tắt hay ngủ theo ý người dùng không thành một báo động. Hai unit
# siem-go-heartbeat-pause.service và siem-go-heartbeat-sleep.service gọi nó; gõ tay cũng được.
#
#   deploy/single/heartbeat-pause.sh <thư mục cài>
#
# Không có lệnh bật lại: nhịp kế tiếp của siem-go tự bật chuông (Healthchecks.io làm vậy trừ khi mục canh đặt manual_resume).
# Cũng vì thế lúc tắt máy nó phải chạy SAU khi siem-go đã dừng: nhịp đi sau lệnh này sẽ bật chuông lại. Lúc ngủ thì siem-go
# không dừng: lệnh chạy ngay trước khi máy ngủ, và một nhịp xen vào khoảng đó bật chuông lại (TD-41). KHÔNG gọi nó từ việc
# tắt siem-go: `docker compose down` phải làm chuông kêu.
#
# Khoá API và địa chỉ nhịp đọc từ secrets.env (hay thư mục secrets/), rồi đi vào curl qua stdin: dòng lệnh thì ai trên máy cũng đọc được.
# Chưa khai chuông thì không làm gì. Mã thoát khác 0 khi đã khai chuông mà không tạm dừng được: chuông sẽ kêu.
set -euo pipefail

dir=${1:?dùng: deploy/single/heartbeat-pause.sh <thư mục cài>}

# value <tên>: giá trị của một bí mật, trống khi chưa khai. Bản cài của siemctl cất mỗi bí mật một tệp secrets/<tên>; bản
# cài bằng script cất một dòng TÊN=giá trị trong secrets.env. Không nạp tệp bằng shell. Với secrets.env thì bỏ một cặp nháy
# bao ngoài như Docker Compose làm khi đọc cùng tệp, để thứ siem-go chạy được thì script này cũng đọc đúng.
value() {
  if [ -d "$dir/secrets" ]; then
    if [ -r "$dir/secrets/$1" ]; then tr -d '\r\n' <"$dir/secrets/$1"; fi
    return
  fi
  sed -n "s/^$1=//p" "$dir/secrets.env" | tail -n 1 | sed -E "s/^\"(.*)\"\$/\1/; s/^'(.*)'\$/\1/"
}

[ -d "$dir/secrets" ] || [ -r "$dir/secrets.env" ] || { echo "heartbeat-pause: không đọc được $dir/secrets.env" >&2; exit 1; }
url=$(value SIEM_NOTIFY_HEARTBEAT_URL)
[ -n "$url" ] || exit 0
key=$(value SINGLE_HEARTBEAT_API_KEY)
[ -n "$key" ] || { echo "heartbeat-pause: đã khai chuông mà chưa có SINGLE_HEARTBEAT_API_KEY trong secrets.env" >&2; exit 1; }

# Mã của mục canh nằm ngay trong địa chỉ nhịp. Chỉ dạng https://hc-ping.com/<mã> mới có mã đó; dịch vụ khác thì không biết gọi gì.
check=${url#https://hc-ping.com/}
[[ $check =~ ^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$ ]] \
  || { echo "heartbeat-pause: chỉ tạm dừng được chuông của Healthchecks.io, địa chỉ dạng https://hc-ping.com/<mã>" >&2; exit 1; }

# Hạn ngắn: máy đang tắt, và không ai chờ được.
printf 'url = "https://healthchecks.io/api/v3/checks/%s/pause"\nheader = "X-Api-Key: %s"\n' "$check" "$key" \
  | curl --config - --silent --show-error --fail --max-time 8 --retry 1 --request POST --data '' --output /dev/null
echo "heartbeat-pause: đã tạm dừng chuông canh; nhịp kế tiếp của siem-go bật nó lại"
