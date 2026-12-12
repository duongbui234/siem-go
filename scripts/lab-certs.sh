#!/usr/bin/env bash
# Sinh CA lab và chứng chỉ mẫu cho mTLS (việc 0.8): một chứng chỉ server cho Ingest
# Gateway và chứng chỉ client cho nguồn mẫu acme/web01, globex/web01 (một chứng chỉ mỗi
# tenant, spec Phase 1). In vân tay SHA-256 và viết Registry YAML Phase 1 (06-4 mục 5.1)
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
issue "$dir/sources/globex-web01" "/O=mini-siem lab/CN=globex web01" clientAuth

fingerprint() { openssl x509 -in "$1" -noout -fingerprint -sha256 | cut -d= -f2 | tr -d ':' | tr 'A-F' 'a-f'; }
acme_fp=$(fingerprint "$dir/sources/acme-web01.crt")
globex_fp=$(fingerprint "$dir/sources/globex-web01.crt")
echo "cert_fingerprint_sha256 của acme/web01: $acme_fp"
echo "cert_fingerprint_sha256 của globex/web01: $globex_fp"

# Viết lại mỗi lần chạy: vân tay luôn khớp chứng chỉ đang có.
cat >"$dir/registry.yaml" <<YAML
# Registry YAML Phase 1 của lab (06-4 mục 5.1, TD-01), sinh bởi make lab-certs; không sửa tay.
storage_classes:
  - {storage_class: 0, name: standard-30d, hot_days: 7, retention_days: 30}
tenants:
  - tenant_id: acme
    storage_class: 0
    eps_limit: 5000
    sources:
      - source_id: web01
        kind: linux-syslog
        allowed_channels: [syslog_tls]
        parser: sshd
        timezone: Asia/Ho_Chi_Minh
        cert_fingerprint_sha256: "$acme_fp"
  - tenant_id: globex
    storage_class: 0
    eps_limit: 5000
    sources:
      - source_id: web01
        kind: linux-syslog
        allowed_channels: [syslog_tls]
        parser: sshd
        timezone: UTC
        cert_fingerprint_sha256: "$globex_fp"
YAML
echo "đã viết: $dir/registry.yaml"
