#!/usr/bin/env bash
# Kho đối tượng của lab (SeaweedFS, LLD 05 mục 3.10).
#
#   scripts/lab-s3.sh setup   tạo hai bucket mà bản cài cần; chạy lại thì đặt lại đúng cấu hình, không đụng dữ
#                             liệu. `make lab-up` gọi.
#   scripts/lab-s3.sh check   kiểm TLS, hai bucket, và mỗi khoá chỉ chạm được bucket của nó. `lab-check.sh` gọi.
#
# siem-go-archive  bản lưu sự kiện: khoá chống xoá governance 365 ngày (ADR-0044)
# siem-go-pg       bản sao lưu PostgreSQL: phiên bản cũ giữ 30 ngày (LLD 05 mục 3.14)
#
# Gọi thẳng S3 bằng curl tự ký, nên không cần cài công cụ nào. Khoá đọc từ deploy/lab/seaweedfs/s3.json, chính
# tệp mà SeaweedFS đọc, để không có bản chép thứ hai.
#
# S3_URL, S3_CA, S3_IDENTITIES trỏ `setup` sang một SeaweedFS khác (scripts/single-check.sh).
set -uo pipefail

root="$(git rev-parse --show-toplevel)"
url=${S3_URL:-https://localhost:8334}
ca=${S3_CA:-$root/deploy/lab/certs/ca.crt}
identities=${S3_IDENTITIES:-$root/deploy/lab/seaweedfs/s3.json}
ns='xmlns="http://s3.amazonaws.com/doc/2006-03-01/"'

# key <tên> in "accessKey:secretKey" của một khoá trong s3.json. Tên và khoá nằm trên cùng một dòng của tệp đó.
key() {
  sed -nE 's/.*"name": "'"$1"'".*"accessKey": "([^"]+)", "secretKey": "([^"]+)".*/\1:\2/p' "$identities"
}

# s3 <tên khoá> <phương thức> <đường dẫn> [cờ curl…] in thân phản hồi, rồi mã HTTP ở dòng cuối.
s3() {
  curl -sS --max-time 20 --cacert "$ca" --aws-sigv4 aws:amz:lab:s3 --user "$(key "$1")" -X "$2" -w '\n%{http_code}\n' "$url/$3" "${@:4}" 2>&1
}

# put <đường dẫn> [cờ curl…] gửi một yêu cầu PUT bằng khoá chủ và dừng script khi kho từ chối. Bucket đã có là được.
put() {
  local out
  out=$(s3 owner PUT "$@")
  case "$(tail -n1 <<<"$out")" in
    200) ;;
    409) grep -q BucketAlreadyOwnedByYou <<<"$out" || { echo "lab-s3: $1: $out" >&2; exit 1; } ;;
    *) echo "lab-s3: $1: $out" >&2; exit 1 ;;
  esac
}

setup() {
  put siem-go-archive -H 'x-amz-bucket-object-lock-enabled: true'
  put 'siem-go-archive?object-lock=' --data "<ObjectLockConfiguration $ns><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>GOVERNANCE</Mode><Days>365</Days></DefaultRetention></Rule></ObjectLockConfiguration>"
  put siem-go-pg
  put 'siem-go-pg?versioning=' --data "<VersioningConfiguration $ns><Status>Enabled</Status></VersioningConfiguration>"
  put 'siem-go-pg?lifecycle=' --data "<LifecycleConfiguration $ns><Rule><ID>old-versions</ID><Filter><Prefix></Prefix></Filter><Status>Enabled</Status><NoncurrentVersionExpiration><NoncurrentDays>30</NoncurrentDays></NoncurrentVersionExpiration></Rule></LifecycleConfiguration>"
  echo "lab-s3: bucket siem-go-archive và siem-go-pg ở $url đã sẵn sàng"
}

fail=0
# expect <mô tả> <mã HTTP> <chuỗi phải có trong thân, trống là không đòi> <tên khoá> <đường dẫn> gọi GET và so.
expect() {
  local out code
  out=$(s3 "$4" GET "$5")
  code=$(tail -n1 <<<"$out")
  if [ "$code" = "$2" ] && grep -qF -- "$3" <<<"$out"; then
    printf 'ok    %s\n' "$1"
  else
    printf 'HỎNG  %s: muốn HTTP %s có "%s", thấy: %s\n' "$1" "$2" "$3" "$out"
    fail=1
  fi
}

check() {
  expect "s3 qua TLS, khoá jobs thấy bản lưu giữ phiên bản" 200 '<Status>Enabled</Status>' jobs 'siem-go-archive?versioning='
  expect "bản lưu khoá governance 365 ngày" 200 '<Mode>GOVERNANCE</Mode><Days>365</Days>' jobs 'siem-go-archive?object-lock='
  expect "khoá pgbackrest thấy bucket sao lưu giữ phiên bản" 200 '<Status>Enabled</Status>' pgbackrest 'siem-go-pg?versioning='
  expect "bucket sao lưu giữ phiên bản cũ 30 ngày" 200 '<NoncurrentDays>30</NoncurrentDays>' owner 'siem-go-pg?lifecycle='
  expect "khoá jobs không vào được bucket sao lưu" 403 AccessDenied jobs siem-go-pg
  expect "khoá pgbackrest không vào được bản lưu" 403 AccessDenied pgbackrest siem-go-archive
  if curl -sS --max-time 5 -o /dev/null -w '%{http_code}' "http://localhost:8334/healthz" 2>/dev/null | grep -q '^2'; then
    printf 'HỎNG  s3 chỉ nói TLS: cổng 8334 trả lời cả HTTP trần\n'
    fail=1
  else
    printf 'ok    s3 chỉ nói TLS\n'
  fi
  exit "$fail"
}

case "${1:-}" in
  setup) setup ;;
  check) check ;;
  *) echo "dùng: scripts/lab-s3.sh setup|check" >&2; exit 2 ;;
esac
