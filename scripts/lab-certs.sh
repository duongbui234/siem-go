#!/usr/bin/env bash
# Sinh CA lab và chứng chỉ mẫu cho mTLS: một chứng chỉ server cho cửa nhận và chứng chỉ client
# cho hai nguồn mẫu web-01, db-01 (một chứng chỉ mỗi nguồn). In vân tay SHA-256 và viết tệp nguồn
# vào deploy/lab/certs/registry.yaml, để chạy ingest-gateway trên lab không phải dán tay.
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
# Nguồn KHÔNG đọc từ subject (ADR-0023): tệp nguồn tra theo vân tay. Subject chỉ giúp người đọc
# nhận ra chứng chỉ.
issue "$dir/sources/web-01" "/O=siem-go lab/CN=web-01" clientAuth
issue "$dir/sources/db-01" "/O=siem-go lab/CN=db-01" clientAuth

fingerprint() { openssl x509 -in "$1" -noout -fingerprint -sha256 | cut -d= -f2 | tr -d ':' | tr 'A-F' 'a-f'; }
web_fp=$(fingerprint "$dir/sources/web-01.crt")
db_fp=$(fingerprint "$dir/sources/db-01.crt")
echo "cert_fingerprint_sha256 của web-01: $web_fp"
echo "cert_fingerprint_sha256 của db-01: $db_fp"

# Viết lại mỗi lần chạy: vân tay luôn khớp chứng chỉ đang có.
cat >"$dir/registry.yaml" <<YAML
# Tệp nguồn của lab (TD-01), sinh bởi make lab-certs; không sửa tay.
storage_classes:
  - {storage_class: 0, name: thuong, retention_days: 30}
  - {storage_class: 1, name: on-ao, retention_days: 7}
sources:
  - source_id: web-01
    kind: linux-syslog
    allowed_channels: [syslog_tls]
    parser: sshd
    timezone: Asia/Ho_Chi_Minh
    storage_class: 0
    cert_fingerprint_sha256: "$web_fp"
  - source_id: db-01
    kind: linux-syslog
    allowed_channels: [syslog_tls]
    parser: sshd
    timezone: UTC
    storage_class: 1
    cert_fingerprint_sha256: "$db_fp"
YAML
echo "đã viết: $dir/registry.yaml"
