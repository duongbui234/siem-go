#!/usr/bin/env bash
# Sinh CA lab và chứng chỉ mẫu cho mTLS: chứng chỉ server cho cửa nhận, cho kho đối tượng (SeaweedFS) và cho nhà cung
# cấp danh tính (Dex),
# chứng chỉ client cho hai nguồn mẫu web-01, db-01 (một chứng chỉ mỗi nguồn). Cuối cùng in các lệnh khai
# hai nguồn đó vào PostgreSQL của lab, vì cửa nhận tra chứng chỉ ở bảng nguồn; --no-hint thì không in, cho
# `make lab-up`, vốn chỉ cần chứng chỉ của kho đối tượng.
#
# Khoá CA lab nằm trong tệp cục bộ, bị gitignore: chấp nhận cho lab, là nợ TD-07
# (trả ở giai đoạn 5 bằng việc cấp và đổi chứng chỉ). Chạy lại thì giữ CA cũ, chỉ sinh chứng chỉ còn
# thiếu, để chứng chỉ đã phát vẫn hợp lệ.
set -euo pipefail

root="$(git rev-parse --show-toplevel)"
# shellcheck source=scripts/certs.sh
. "$root/scripts/certs.sh"
dir="$root/deploy/lab/certs"
umask 077 # khoá riêng chỉ chủ sở hữu đọc được
mkdir -p "$dir/sources"

# CA lab cũng bị giới hạn tên như CA của một bản cài, để thử đúng đường mà bản cài đi. CA lab sinh từ trước thì
# giữ nguyên; xoá deploy/lab/certs rồi chạy lại nếu muốn CA mới.
certs_ca "$dir" "siem-go lab" localhost ingest.lab seaweedfs 127.0.0.1
certs_issue "$dir" "$dir/ingest" "/O=siem-go lab/CN=ingest.lab" serverAuth "DNS:localhost,DNS:ingest.lab,IP:127.0.0.1"
certs_issue "$dir" "$dir/s3" "/O=siem-go lab/CN=s3.lab" serverAuth "DNS:localhost,DNS:seaweedfs,IP:127.0.0.1"
certs_issue "$dir" "$dir/dex" "/O=siem-go lab/CN=dex.lab" serverAuth "DNS:localhost,IP:127.0.0.1"
# Container Dex chạy bằng tài khoản riêng nên phải đọc được khoá của nó. Thư mục certs vẫn 0700, và đây là khoá của một
# Dex mà mật khẩu đã công khai.
chmod 0644 "$dir/dex.crt" "$dir/dex.key"
# Nguồn KHÔNG đọc từ subject (ADR-0023): bảng nguồn tra theo vân tay. Subject chỉ giúp người đọc
# nhận ra chứng chỉ.
certs_issue "$dir" "$dir/sources/web-01" "/O=siem-go lab/CN=web-01" clientAuth
certs_issue "$dir" "$dir/sources/db-01" "/O=siem-go lab/CN=db-01" clientAuth

[ "${1:-}" = "--no-hint" ] && exit 0

cat <<OUT

Khai hai nguồn mẫu vào lab (một lần, sau make lab-up):

  eval "\$(make -s lab-env)"
  go run ./cmd/siemctl source create web-01 -parser sshd -tz Asia/Ho_Chi_Minh
  go run ./cmd/siemctl source cert add web-01 -file $dir/sources/web-01.crt
  go run ./cmd/siemctl source create db-01 -parser sshd
  go run ./cmd/siemctl source cert add db-01 -file $dir/sources/db-01.crt
OUT
