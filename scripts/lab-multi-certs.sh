#!/usr/bin/env bash
# Sinh CA và chứng chỉ riêng của lab nhiều bản (LLD 15 mục 3.4) vào deploy/lab/certs-multi (gitignore), hay thư mục ở $1.
#
# Vì sao không dùng CA của lab: nó chỉ ký được cho localhost, ingest.lab, seaweedfs, 127.0.0.1, và scripts/certs.sh giữ
# nguyên CA đã có. CA ở đây chỉ ký được cho multi.lab và các địa chỉ dưới đây. Chạy lại thì giữ tệp còn đủ, chỉ sinh thứ
# thiếu; muốn làm lại hết thì xoá thư mục.
set -euo pipefail

root="$(git rev-parse --show-toplevel)"
# shellcheck source=scripts/certs.sh
. "$root/scripts/certs.sh"
dir="${1:-$root/deploy/lab/certs-multi}"
umask 077 # khoá riêng chỉ chủ sở hữu đọc được
mkdir -p "$dir"

net=172.31.86
certs_ca "$dir" "siem-go lab nhieu ban" multi.lab $net.100 $net.11 $net.12 $net.21 $net.22 $net.23 $net.61 $net.62

# Máy cân bằng tải: tên chung, địa chỉ ảo, và địa chỉ thật của từng máy để bài thử gọi riêng từng cái.
certs_issue "$dir" "$dir/lb" "/O=siem-go lab/CN=siem.multi.lab" serverAuth "$(certs_san siem.multi.lab $net.100 $net.11 $net.12)"
# ingest mang cả tên chung và địa chỉ ảo: syslog TLS đi thẳng tới nó, nên người gửi kiểm chứng chỉ này.
for i in 1 2 3; do
  certs_issue "$dir" "$dir/ingest-$i" "/O=siem-go lab/CN=ingest-$i.multi.lab" serverAuth \
    "$(certs_san "ingest-$i.multi.lab" siem.multi.lab "$net.2$i" $net.100)"
done
# api cũng vậy: nó trả 421 cho mọi Host không có trong chứng chỉ của nó (T-49).
for i in 1 2; do
  certs_issue "$dir" "$dir/api-$i" "/O=siem-go lab/CN=api-$i.multi.lab" serverAuth \
    "$(certs_san "api-$i.multi.lab" siem.multi.lab "$net.6$i" $net.100)"
done

# HAProxy muốn chứng chỉ và khoá chung một tệp.
cat "$dir/lb.crt" "$dir/lb.key" >"$dir/lb.pem"
# Chứng chỉ gắn thẳng vào container nên tài khoản khác phải đọc được; khoá giữ 0600 và đi bằng secrets của Compose.
chmod 0644 "$dir"/*.crt
chmod 0600 "$dir"/*.key "$dir/lb.pem"
