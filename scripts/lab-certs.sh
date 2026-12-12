#!/usr/bin/env bash
# Sinh CA lab và chứng chỉ mẫu cho mTLS (việc 0.8): một chứng chỉ server cho Ingest
# Gateway và một chứng chỉ client cho nguồn mẫu acme/web01 của registry YAML Phase 1
# (06-4 mục 5.1). In vân tay SHA-256 để dán vào cert_fingerprint_sha256.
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
    -subj "/O=mini-siem lab/CN=mini-siem lab ingest CA" \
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

issue "$dir/ingest" "/O=mini-siem lab/CN=ingest.lab" serverAuth "DNS:localhost,DNS:ingest.lab,IP:127.0.0.1"
# Tenant và nguồn KHÔNG đọc từ subject (ADR-0003): Registry tra theo vân tay.
# Subject chỉ giúp người đọc nhận ra chứng chỉ.
issue "$dir/sources/acme-web01" "/O=mini-siem lab/CN=acme web01" clientAuth

fp=$(openssl x509 -in "$dir/sources/acme-web01.crt" -noout -fingerprint -sha256 | cut -d= -f2 | tr -d ':' | tr 'A-F' 'a-f')
echo "cert_fingerprint_sha256 của acme/web01: $fp"
