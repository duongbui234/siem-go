#!/usr/bin/env bash
# Hai hàm sinh CA và chứng chỉ bằng openssl, dùng chung cho lab (scripts/lab-certs.sh) và kiểu một máy
# (deploy/single/setup.sh). Tệp này để `source`, không chạy thẳng. Người gọi đặt `umask 077` trước, vì khoá
# riêng chỉ chủ sở hữu được đọc.
#
# Cả hai làm lại được: còn dùng được thì giữ nguyên, thiếu gì sinh nấy. Mỗi tệp ghi ra tên tạm rồi đổi tên,
# nên bị ngắt giữa chừng không để lại khoá hay chứng chỉ cụt. Muốn gia hạn một chứng chỉ thì xoá tệp .crt
# rồi chạy lại: khoá cũ được dùng tiếp.

# certs_key <tệp khoá>: tạo khoá P-256 nếu chưa có.
certs_key() {
  [ -f "$1" ] && return 0
  openssl ecparam -name prime256v1 -genkey -noout -out "$1.tmp"
  mv "$1.tmp" "$1"
}

# certs_ca <thư mục> <tổ chức>: tạo ca.key và ca.crt trong thư mục nếu chưa có ca.crt. Có ca.crt mà không có
# ca.key thì để yên: cất khoá CA đi chỗ khác là việc nên làm, còn khoá mới thì không khớp với ca.crt đang có.
certs_ca() {
  local dir=$1 org=$2
  [ -f "$dir/ca.crt" ] && return 0
  certs_key "$dir/ca.key"
  openssl req -x509 -new -key "$dir/ca.key" -sha256 -days 825 \
    -subj "/O=$org/CN=$org ingest CA" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -out "$dir/ca.crt.tmp"
  mv "$dir/ca.crt.tmp" "$dir/ca.crt"
  echo "đã tạo CA: $dir/ca.crt"
}

# certs_issue <thư mục CA> <đích, không đuôi> <subject> <extendedKeyUsage> [subjectAltName]: cấp một chứng
# chỉ 397 ngày do CA ký, nếu chưa đủ cả khoá lẫn chứng chỉ. Mất khoá thì chứng chỉ cũ vô dụng nên cũng cấp
# lại. Trả 1 kèm lý do khi thiếu khoá CA hay openssl không ký được.
certs_issue() {
  local ca=$1 base=$2 subj=$3 eku=$4 san=${5:-} err
  [ -f "$base.key" ] && [ -f "$base.crt" ] && return 0
  if [ ! -f "$ca/ca.key" ]; then
    echo "certs: phải cấp $base.crt mà không có $ca/ca.key; đặt lại khoá CA vào đó rồi chạy lại" >&2
    return 1
  fi
  rm -f "$base.crt" # trước khi có khoá mới: bị ngắt ở giữa thì lượt sau vẫn thấy là chưa cấp
  certs_key "$base.key"
  openssl req -new -key "$base.key" -subj "$subj" -out "$base.csr"
  {
    echo "basicConstraints=critical,CA:FALSE"
    echo "keyUsage=critical,digitalSignature"
    echo "extendedKeyUsage=$eku"
    if [ -n "$san" ]; then echo "subjectAltName=$san"; fi
  } >"$base.ext"
  # openssl nói cả lúc thành công, nên chỉ in lời của nó khi hỏng.
  err=$(openssl x509 -req -in "$base.csr" -CA "$ca/ca.crt" -CAkey "$ca/ca.key" -CAcreateserial \
    -sha256 -days 397 -extfile "$base.ext" -out "$base.crt.tmp" 2>&1) || { echo "certs: $err" >&2; return 1; }
  mv "$base.crt.tmp" "$base.crt"
  rm -f "$base.csr" "$base.ext"
  echo "đã cấp: $base.crt"
}
