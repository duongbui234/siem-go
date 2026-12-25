#!/usr/bin/env bash
# Sinh CA lab và chứng chỉ mẫu cho mTLS: chứng chỉ server cho cửa nhận và cho kho đối tượng (SeaweedFS),
# chứng chỉ client cho hai nguồn mẫu web-01, db-01 (một chứng chỉ mỗi nguồn). Cuối cùng in các lệnh khai
# hai nguồn đó vào PostgreSQL của lab, vì cửa nhận tra chứng chỉ ở bảng nguồn; --no-hint thì không in, cho
# `make lab-up`, vốn chỉ cần chứng chỉ của kho đối tượng.
#
# Khoá CA lab nằm trong tệp cục bộ, bị gitignore: chấp nhận cho lab, là nợ TD-07
# (trả ở 7.7 bằng dịch vụ ký riêng). Chạy lại thì giữ CA cũ, chỉ sinh chứng chỉ còn thiếu,
# để chứng chỉ đã phát vẫn hợp lệ.
set -euo pipefail

root="$(git rev-parse --show-toplevel)"
dir="$root/deploy/lab/certs"
mkdir -p "$dir/sources"
umask 077 # khoá riêng chỉ chủ sở hữu đọc được

ca_key="$dir/ca.key" ca_crt="$dir/ca.crt"
if [ ! -f "$ca_key" ]; then
  openssl ecparam -name prime256v1 -genkey -noout -out "$ca_key"
  openssl req -x509 -new -key "$ca_key" -sha256 -days 825 \
    -subj "/O=siem-go lab/CN=siem-go lab ingest CA" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -out "$ca_crt"
  echo "đã tạo CA lab: $ca_crt"
fi

# issue <tên tệp> <subject> <extendedKeyUsage> [subjectAltName]
issue() {
  local base="$1" subj="$2" eku="$3" san="${4:-}"
  [ -f "$base.crt" ] && return 0
  openssl ecparam -name prime256v1 -genkey -noout -out "$base.key"
  openssl req -new -key "$base.key" -subj "$subj" -out "$base.csr"
  local ext
  ext=$(mktemp)
  {
    echo "basicConstraints=critical,CA:FALSE"
    echo "keyUsage=critical,digitalSignature"
    echo "extendedKeyUsage=$eku"
    [ -n "$san" ] && echo "subjectAltName=$san"
  } >"$ext"
  openssl x509 -req -in "$base.csr" -CA "$ca_crt" -CAkey "$ca_key" -CAcreateserial \
    -sha256 -days 397 -extfile "$ext" -out "$base.crt" 2>/dev/null
  rm -f "$base.csr" "$ext"
  echo "đã cấp: $base.crt"
}

issue "$dir/ingest" "/O=siem-go lab/CN=ingest.lab" serverAuth "DNS:localhost,DNS:ingest.lab,IP:127.0.0.1"
issue "$dir/s3" "/O=siem-go lab/CN=s3.lab" serverAuth "DNS:localhost,DNS:seaweedfs,IP:127.0.0.1"
# Nguồn KHÔNG đọc từ subject (ADR-0023): bảng nguồn tra theo vân tay. Subject chỉ giúp người đọc
# nhận ra chứng chỉ.
issue "$dir/sources/web-01" "/O=siem-go lab/CN=web-01" clientAuth
issue "$dir/sources/db-01" "/O=siem-go lab/CN=db-01" clientAuth

[ "${1:-}" = "--no-hint" ] && exit 0

cat <<EOF

Khai hai nguồn mẫu vào lab (một lần, sau make lab-up):

  eval "\$(make -s lab-env)"
  go run ./cmd/siemctl source create web-01 -parser sshd -tz Asia/Ho_Chi_Minh
  go run ./cmd/siemctl source cert add web-01 -file $dir/sources/web-01.crt
  go run ./cmd/siemctl source create db-01 -parser sshd
  go run ./cmd/siemctl source cert add db-01 -file $dir/sources/db-01.crt
EOF
