#!/usr/bin/env bash
# Thay CA của một bản cài kiểu một máy bằng một lệnh, không mất dòng log nào (LLD 10 mục 3.3):
#
#   deploy/single/renew-ca.sh <thư mục cài>                                            # CA mới, giữ các tên đang có
#   deploy/single/renew-ca.sh <thư mục cài> --name may-siem --ip 192.168.1.10          # thêm tên, mở web qua TLS
#   /etc/siem-go/current/single/renew-ca.sh /etc/siem-go                               # bản cài hằng ngày
#
# Dùng khi: bản cài sinh CA trước ngày 29/12/2026 (CA đó ký được mọi tên miền), khi cần thêm một tên hay địa chỉ
# ngoài giới hạn của CA, hay khi CA sắp hết hạn hay nghi bị lộ. CA mới chỉ ký được cho các tên trong certs/names
# cộng các --name, --ip của lần này (T-64). Bỏ bớt một tên thì sửa certs/names trước khi chạy.
#
# Thứ tự giữ cho bên gửi (Vector, loggen) không lúc nào gặp chứng chỉ mà nó không tin:
#
#   1. CA mới và lá mới vào certs/renew/; chưa gì đổi.
#   2. ca.crt = CA mới + CA cũ; khởi động lại bên gửi. siem-go vẫn đưa lá cũ, họ tin cả hai.
#   3. Thay ingest.crt, ingest.key (và bật TLS cho web nếu có --name, --ip); tạo lại siem-go. Trong lúc nó tắt, bên gửi
#      gửi lại cho tới khi được 200: con trỏ đọc journald chỉ tiến sau 200.
#   4. ca.crt = chỉ CA mới; khởi động lại bên gửi. Khoá CA cũ bị ghi đè.
#
# Bản cài phải đang chạy (siem-go và PostgreSQL). Hỏng giữa chừng thì sửa rồi chạy lại đúng lệnh đó: mọi bước làm lại
# được, và ca.crt còn giữ cả hai CA cho tới khi bước 3 xong. Có chứng chỉ client còn dùng được (nguồn syslog TLS) thì
# CA cũ được giữ trong certs/public/client-ca.crt để chúng còn vào được.
set -euo pipefail

usage() { echo "dùng: deploy/single/renew-ca.sh <thư mục cài> [--name <tên máy>]… [--ip <địa chỉ>]…" >&2; exit 2; }
# die <lý do>: in lý do rồi dừng. Trạng thái dở trên đĩa vẫn dùng được, chạy lại là làm tiếp.
die() { echo "renew-ca: $1" >&2; exit 1; }

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
# Bản triển khai hằng ngày mang certs.sh theo (scripts/single-upgrade.sh); trong cây mã thì nó ở scripts/.
certs_lib=$here/certs.sh
[ -r "$certs_lib" ] || certs_lib=$here/../../scripts/certs.sh
# shellcheck source=scripts/certs.sh
. "$certs_lib"

target='' asked=()
while [ $# -gt 0 ]; do
  case $1 in
    --name | --ip)
      [ $# -ge 2 ] || usage
      certs_flag "$1" "$2" || exit 2
      asked+=("$2")
      shift 2 ;;
    -*) usage ;;
    *)
      if [ -n "$target" ] || [ -z "$1" ]; then usage; fi
      target=$1
      shift ;;
  esac
done
[ -n "$target" ] || usage
dir=$(cd "$target" && pwd -P)
certs=$dir/certs
for f in siem.yaml compose.env certs/ingest.key; do
  [ -r "$dir/$f" ] || die "$dir chưa phải thư mục cài: không đọc được $f"
done
# Như up.sh: bản cài hằng ngày chạy từ bản triển khai của nó, không từ cây mã.
if [ -e "$dir/current" ] && [ "$here" != "$(cd "$dir/current/single" && pwd -P)" ]; then
  die "$dir có bản triển khai riêng; chạy $dir/current/single/renew-ca.sh"
fi
umask 077
compose() { "$here/compose.sh" "$dir" "$@"; }

services=$(compose ps --status running --services)
for s in postgres siem-go; do
  grep -qx "$s" <<<"$services" || die "$s không chạy; bật bản cài ($here/up.sh $dir) rồi thay CA"
done
mapfile -t senders < <(grep -xE 'vector|loggen' <<<"$services" || true)

# publish <đích> <tệp PEM…>: ghép các tệp và đổi tên vào đích một lần, để bên đang đọc không bao giờ thấy tệp ghi dở.
publish() {
  local out=$1
  shift
  cat "$@" >"$out.tmp"
  chmod 0644 "$out.tmp"
  mv "$out.tmp" "$out"
}

# restart_senders: khởi động lại Vector và loggen để chúng đọc lại ca.crt, rồi chắc chúng chạy lại được. Chúng đọc CA
# một lần lúc khởi động.
restart_senders() {
  local s state
  [ "${#senders[@]}" -gt 0 ] || return 0
  compose restart "${senders[@]}"
  sleep 5 # cấu hình hỏng thì chúng thoát ngay; Compose vẫn coi là đã khởi động
  for s in "${senders[@]}"; do
    state=$(docker inspect "$(compose ps --all --quiet "$s")" --format '{{.State.Status}}')
    [ "$state" = running ] || die "$s không chạy lại được (trạng thái $state); xem $here/compose.sh $dir logs $s, sửa rồi chạy lại lệnh này"
  done
}

certs_publish "$certs" ca.crt ingest.crt
client_ca=$(sed -n 's/^  client_ca: //p' "$dir/siem.yaml")

# --- 1. CA và lá mới, ở certs/renew ------------------------------------------------
renew=$certs/renew
if [ -d "$renew" ]; then
  for name in ${asked[@]+"${asked[@]}"}; do
    grep -qxF -- "$name" "$renew/names" \
      || die "lượt thay CA trước còn dở và không có tên '$name'; chạy lại không kèm tên mới để làm cho xong, rồi chạy lần nữa"
  done
  echo "renew-ca: làm tiếp lượt thay CA còn dở"
  mapfile -t names <"$renew/names"
else
  mapfile -t names < <(certs_names "$certs/names" ${asked[@]+"${asked[@]}"})
  rm -rf "$renew.tmp"
  mkdir "$renew.tmp"
  cp "$certs/public/ca.crt" "$renew.tmp/old-ca.crt"
  # CA client đang được tin, chụp lại trước khi ca.crt đổi: bước 3 cần nó.
  case $client_ca in
    */client-ca.crt) cp "$certs/public/client-ca.crt" "$renew.tmp/old-client-ca.crt" ;;
    *) cp "$certs/public/ca.crt" "$renew.tmp/old-client-ca.crt" ;;
  esac
  if [ "${#asked[@]}" -gt 0 ]; then : >"$renew.tmp/web"; fi
  printf '%s\n' "${names[@]}" >"$renew.tmp/names"
  certs_ca "$renew.tmp" siem-go "${names[@]}" >/dev/null
  certs_issue "$renew.tmp" "$renew.tmp/ingest" "/O=siem-go/CN=ingest" serverAuth "$(certs_san "${names[@]}")" >/dev/null
  mv "$renew.tmp" "$renew" # có certs/renew là đủ CA, lá và các bản chụp
fi

# --- 2. Bên gửi tin cả hai CA ------------------------------------------------------
publish "$certs/public/ca.crt" "$renew/ca.crt" "$renew/old-ca.crt"
restart_senders

# --- 3. siem-go đưa lá mới --------------------------------------------------------
cp "$renew/ingest.key" "$certs/ingest.key.tmp"
chmod 0600 "$certs/ingest.key.tmp"
mv "$certs/ingest.key.tmp" "$certs/ingest.key"
publish "$certs/public/ingest.crt" "$renew/ingest.crt"
certs_publish "$certs" ingest.crt

# web=1: bản cài này mở web ra mạng, từ trước hay từ lần này.
web=
if sed -n '/^api:/,/^[a-z]/p' "$dir/siem.yaml" | grep -q '^  tls_cert:'; then
  web=1
elif [ -e "$renew/web" ]; then
  port=$(sed -n '/^api:/,/^[a-z]/s/^  listen_addr: .*:\([0-9][0-9]*\)"\{0,1\}$/\1/p' "$dir/siem.yaml")
  [ -n "$port" ] || die "không đọc được api.listen_addr trong $dir/siem.yaml; tự đặt các dòng sau vào mục api: rồi chạy lại:
$(certs_web_block 8086)"
  certs_web_block "$port" >"$renew/web-block"
  awk -v block="$renew/web-block" '
    /^[a-z]/ { api = ($0 == "api:") }
    api && /^  listen_addr:/ { while ((getline line < block) > 0) print line; next }
    { print }' "$dir/siem.yaml" >"$dir/siem.yaml.tmp"
  chmod 0644 "$dir/siem.yaml.tmp"
  mv "$dir/siem.yaml.tmp" "$dir/siem.yaml"
  web=1
fi

# Chứng chỉ client đã cấp bởi CA cũ (syslog TLS) không còn ai ký lại hộ: giữ CA cũ để nhận chúng, chỉ cho việc đó.
registered=$(compose --progress quiet run --rm -T --no-deps siemctl source cert list)
old_clients=
if awk 'NR > 1 && $NF == "-" { found = 1 } END { exit !found }' <<<"$registered"; then old_clients=1; fi
case $client_ca in
  /etc/siem-go/certs/ca.crt)
    if [ -n "$old_clients" ]; then
      publish "$certs/public/client-ca.crt" "$renew/ca.crt" "$renew/old-client-ca.crt"
      sed 's|^  client_ca: /etc/siem-go/certs/ca.crt$|  client_ca: /etc/siem-go/certs/client-ca.crt|' "$dir/siem.yaml" >"$dir/siem.yaml.tmp"
      chmod 0644 "$dir/siem.yaml.tmp"
      mv "$dir/siem.yaml.tmp" "$dir/siem.yaml"
    fi ;;
  /etc/siem-go/certs/client-ca.crt)
    publish "$certs/public/client-ca.crt" "$renew/ca.crt" "$renew/old-client-ca.crt" ;;
esac

compose up -d --force-recreate --no-deps siem-go
# Chờ cổng nhận đưa đúng lá mới: curl chỉ tin CA mới, và mã HTTP nào cũng được.
ingest=$(sed -nE 's/^  http_addr: ([0-9.]+:[0-9]+)$/\1/p' "$dir/siem.yaml" | head -n1)
[ -n "$ingest" ] || die "không thấy dòng '  http_addr: <IP>:<cổng>' của ingest trong $dir/siem.yaml"
served=
for _ in $(seq 60); do
  if curl -s -o /dev/null --max-time 2 --cacert "$renew/ca.crt" "https://$ingest/ingest"; then served=1; break; fi
  sleep 1
done
[ -n "$served" ] || die "siem-go chưa đưa chứng chỉ mới sau 60 giây. Bên gửi đang tin cả hai CA nên không mất gì; xem $here/compose.sh $dir logs siem-go, sửa rồi chạy lại lệnh này"

# --- 4. Bỏ CA cũ ----------------------------------------------------------------
publish "$certs/public/ca.crt" "$renew/ca.crt"
certs_publish "$certs" ca.crt
cp "$renew/ca.key" "$certs/ca.key.tmp"
chmod 0600 "$certs/ca.key.tmp"
mv "$certs/ca.key.tmp" "$certs/ca.key"
publish "$certs/names" "$renew/names"
restart_senders
rm -rf "$renew"

cat <<NEXT
renew-ca: xong. CA mới ($(openssl x509 -in "$certs/public/ca.crt" -noout -subject -nameopt sep_comma_plus_space | sed 's/^subject=//')) chỉ ký được cho:
$(sed 's/^/  /' "$certs/names")
Cài $certs/public/ca.crt lên mọi máy, điện thoại mở web hay gửi log tới đây, rồi gỡ CA cũ khỏi đó (docs/van-hanh/cai-ca.md).
NEXT
if [ -n "$web" ]; then
  echo "web: https://<một tên ở trên>:$(sed -n '/^api:/,/^[a-z]/s/^  listen_addr: .*:\([0-9][0-9]*\)"\{0,1\}$/\1/p' "$dir/siem.yaml")"
fi
if [ -n "$old_clients" ]; then
  cat <<NEXT
CẢNH BÁO: còn chứng chỉ client do CA cũ cấp. siem-go vẫn nhận chúng nhờ $certs/public/client-ca.crt. Máy gửi syslog TLS
phải tin CA mới. Cấp chứng chỉ client mới bằng CA mới, thêm chúng (siemctl source cert add), thu hồi cái cũ, rồi đặt lại
ingest.client_ca thành /etc/siem-go/certs/ca.crt trong $dir/siem.yaml và chạy lại up.sh.
NEXT
fi
