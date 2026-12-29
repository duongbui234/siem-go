#!/usr/bin/env bash
# Đưa một bản cài kiểu một máy lên, hay lên bản mới, theo thứ tự: ba kho khoẻ → siemctl migrate up → siem-go
# → chờ nó sẵn sàng. Chạy lại lúc nào cũng được. Bản cài hằng ngày (setup.sh --hang-ngay) thì tạo thêm ba
# nguồn cùng token của chúng, một lần, và bật Vector cùng loggen sau cùng.
#
#   deploy/single/setup.sh ~/siem-go-single && deploy/single/up.sh ~/siem-go-single
#
# Hai image phải có sẵn (make image image-postgres). migrate hỏng thì dừng ở đó: siem-go đang chạy (nếu có) không bị đụng tới.
# Mã thoát khác 0 khi bước nào hỏng; siem-go không lên thì in 40 dòng log cuối của nó.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
dir=${1:?dùng: deploy/single/up.sh <thư mục cài>; sinh nó bằng deploy/single/setup.sh}
compose() { "$here/compose.sh" "$dir" "$@"; }
dir=$(cd "$dir" && pwd -P) # lệnh in ra ở cuối phải chạy được từ thư mục khác
daily=
if grep -q '^COMPOSE_PROFILES=.*hang-ngay' "$dir/compose.env"; then daily=1; fi
# Bản hằng ngày chạy từ thư mục current của nó, không từ cây mã: chạy nhầm từ đây thì bản đang dùng mỗi ngày
# trỏ vào một cây còn đang sửa.
if [ -e "$dir/current" ] && [ "$here" != "$(cd "$dir/current/single" && pwd -P)" ]; then
  echo "up: $dir có bản triển khai riêng; dùng make single-upgrade SINGLE_DIR=$dir" >&2
  exit 1
fi

# Docker 26, bản docker.io của Debian 13, không đưa được bí mật vào image của siem-go: nó tìm getent bên trong
# image, mà image không có chương trình nào khác. Lỗi đó hiện ra sau khi ba kho đã lên, và không ai đoán được
# nó nói gì. 28.0 là bản thấp nhất đã thử (CI).
engine=$(docker version --format '{{.Server.Version}}')
case ${engine%%.*} in
  [0-9]|1[0-9]|2[0-7]) echo "up: Docker Engine $engine cũ quá, cần 28 trở lên" >&2; exit 1 ;;
esac

# siemctl cho những lệnh phải chạy trên máy chủ (siemctl.sh), lấy từ đúng image sắp chạy.
box=$(docker create "$(compose config --images siemctl)")
mkdir -p "$dir/bin"
docker cp -q "$box:/siemctl" "$dir/bin/siemctl.new"
docker rm "$box" >/dev/null
mv "$dir/bin/siemctl.new" "$dir/bin/siemctl"
# Lệnh ngắn để gõ mỗi ngày. Sinh lại mỗi lần lên, nên không sửa tay vào nó.
tree=$here
[ -z "$daily" ] || tree=$dir/current/single # bản hằng ngày: đi theo bản triển khai đang dùng
cat >"$dir/siemctl.new" <<SH
#!/bin/sh
# siemctl của bản cài ở $dir, do up.sh sinh. Ví dụ:
#   SIEM_API_KEY=sgk_… $dir/siemctl query -from -1h '* | stats count by source_id'   (khoá: siemctl apikey create)
exec "$tree/siemctl.sh" "$dir" "\$@"
SH
chmod 0755 "$dir/siemctl.new"
mv "$dir/siemctl.new" "$dir/siemctl"

"$here/missing-secrets.sh" "$dir"
compose up -d --wait --wait-timeout 300 kafka clickhouse postgres
compose run --rm -T siemctl migrate up -config /etc/siem-go/siem.yaml

# Bảng log mà ClickHouse viết về chính nó từ cấu hình trước: đổi cấu hình không xoá bảng đã có, nên chúng nằm đó chiếm
# đĩa (đã đo 1,9 GB sau bốn ngày). siem.xml chỉ giữ crash_log, part_log và query_log, đều có hạn, nên mọi bảng log khác,
# hay ba bảng đó mà thiếu hạn, là bảng cũ. TestClickHouse_SystemLogsExpire canh cho danh sách này khớp siem.xml. Đây là
# số đo nội bộ của ClickHouse, không phải log gửi vào siem-go. Hỏng thì đi tiếp: chỉ tốn chỗ.
# </dev/null vì sh đọc chính đoạn lệnh này từ stdin, clickhouse-client mà đọc theo thì nuốt mất phần còn lại.
compose exec -T clickhouse sh -s <<'SH' || echo "up: CHƯA xoá được bảng log cũ của ClickHouse; lần chạy up.sh sau thử lại" >&2
ch() { clickhouse-client --user "$CLICKHOUSE_USER" --password "$(cat /run/secrets/password)" "$@" </dev/null; }
ch -q "SELECT name FROM system.tables WHERE database = 'system' AND match(name, '_log(_[0-9]+)?\$') AND engine LIKE '%MergeTree' AND (name NOT IN ('crash_log', 'part_log', 'query_log') OR position(engine_full, ' TTL ') = 0)" |
  while read -r t; do ch -q "DROP TABLE system.$t SYNC" && echo "up: đã xoá bảng log cũ của ClickHouse: $t"; done
SH

# Khai múi giờ của bản cài mới, một lần (ADR-0048): -if-unset không đè giá trị đã có. Bản cài sinh trước không có dòng này
# trong compose.env, nên vẫn là UTC cho tới khi người vận hành tự khai. Hỏng thì đi tiếp: đó chỉ là cách in giờ.
zone=$(sed -n 's/^SINGLE_TIME_ZONE=//p' "$dir/compose.env")
if [ -n "$zone" ]; then
  compose run --rm -T siemctl install timezone "$zone" -if-unset ||
    echo "up: CHƯA khai được múi giờ $zone, giờ đang in theo UTC; khai tay: $dir/siemctl install timezone <tên>" >&2
fi

# daily_source <nguồn> <parser> <biến> [cờ của source create…]: tạo nguồn nếu chưa có, và một token cho nó nếu tokens.env chưa giữ cái
# nào. Token chỉ hiện ra đúng một lần lúc tạo, nên ghi ngay vào tệp 0600. Chỉ cần PostgreSQL.
daily_source() {
  local name=$1 parser=$2 var=$3 token
  shift 3
  grep -qs "^$var=." "$dir/tokens.env" && return 0
  if ! compose --progress quiet run --rm -T siemctl source list | awk 'NR > 1 { print $1 }' | grep -qx "$name"; then
    compose --progress quiet run --rm -T siemctl source create "$name" -parser "$parser" "$@"
  fi
  token=$(compose --progress quiet run --rm -T siemctl token create "$name" 2>/dev/null)
  [ -n "$token" ] || { echo "up: siemctl không in ra token của $name" >&2; return 1; }
  (umask 077 && printf '%s=%s\n' "$var" "$token" >>"$dir/tokens.env")
  echo "up: đã tạo nguồn $name"
}
if [ -n "$daily" ]; then
  daily_source laptop syslog5424 SINGLE_LAPTOP_TOKEN
  # sshd của laptop im cả tuần là thường: không canh.
  daily_source laptop-ssh sshd SINGLE_LAPTOP_SSH_TOKEN -silent-after ''
  daily_source gia-lap sshd SINGLE_LOGGEN_TOKEN
fi
# count_sources: in số nguồn đang có.
count_sources() { compose --progress quiet run --rm -T siemctl source list | tail -n +2 | wc -l; }
sources=$(count_sources)
# Nguồn smoke và token của nó, cho sự kiện thử mỗi 10 giây (LLD 06 mục 3.3). Chưa có nguồn nào thì chưa tạo: bảng nguồn rỗng là dấu hiệu
# nối nhầm database (T-33), và nguồn này sẽ che nó. Muốn tắt sự kiện thử thì để dòng SINGLE_SMOKE_TOKEN= trống trong tokens.env.
if [ "$sources" -gt 0 ] && ! grep -qs '^SINGLE_SMOKE_TOKEN=' "$dir/tokens.env"; then
  # Không bật được thì nói ra rồi đi tiếp: thiếu phép đo thì bản cài vẫn nhận log, còn dừng ở đây là siem-go đứng ở bản cũ, hay chưa chạy.
  said=$(mktemp)
  if token=$(compose --progress quiet run --rm -T siemctl smoke setup 2>"$said") && [ -n "$token" ]; then
    (umask 077 && printf 'SINGLE_SMOKE_TOKEN=%s\n' "$token" >>"$dir/tokens.env")
    echo "up: đã bật sự kiện thử mỗi 10 giây; xem bằng: $dir/siemctl smoke status"
  else
    echo "up: CHƯA bật được sự kiện thử, nên chưa ai đo cửa nhận; lần chạy up.sh sau sẽ thử lại. siemctl smoke setup nói:" >&2
    cat "$said" >&2
  fi
  rm -f "$said"
fi
# --force-recreate: đổi siem.yaml hay secrets.env thì Compose không thấy gì khác, nên để yên container cũ
# với cấu hình cũ.
compose up -d --force-recreate --no-deps siem-go

# Hỏi từ máy chủ, vì image không có shell nên không tự kiểm được.
admin=$(sed -nE 's/^  addr: ([0-9.]+:[0-9]+)$/\1/p' "$dir/siem.yaml" | head -n1)
if [ -z "$admin" ]; then
  echo "up: không thấy dòng '  addr: <IP>:<cổng>' của admin trong $dir/siem.yaml, nên không biết hỏi siem-go ở đâu" >&2
  exit 1
fi
# wait_for <đường dẫn> <số giây>: chờ cổng quản trị trả 200.
wait_for() {
  for _ in $(seq "$2"); do
    if curl -fsS --max-time 2 "http://$admin$1" >/dev/null 2>&1; then return 0; fi
    sleep 1
  done
  echo "up: http://$admin$1 chưa trả 200 sau $2 giây; log cuối của siem-go:" >&2
  compose logs --tail 40 siem-go >&2
  return 1
}
wait_for /healthz 60

# Bản cài mới chưa có nguồn nào, và siem-go cố ý không sẵn sàng khi bảng nguồn rỗng (T-33): rỗng cũng là
# dấu hiệu nối nhầm database. Đứng chờ ở đây thì chờ mãi, nên nói việc phải làm tiếp.
if [ "$sources" -eq 0 ]; then
  cat <<NEXT
up: siem-go đang chạy, nhưng chưa có nguồn log nào nên http://$admin/readyz còn 503. Tạo nguồn đầu tiên:

  $here/compose.sh $dir run --rm siemctl source create <tên> -parser sshd -tz Asia/Ho_Chi_Minh
  $here/compose.sh $dir run --rm siemctl token create <tên>
NEXT
  exit 0
fi
# 120 giây là dư: chờ lâu nhất là chờ một thành viên cũ của nhóm Kafka hết hạn, 45 giây.
wait_for /readyz 120
echo "up: siem-go sẵn sàng"
[ -n "$daily" ] || exit 0

# Token vừa tạo có hiệu lực trong 10 giây (T-31). Trước lúc đó cửa trả 401, mà Vector coi 401 là lỗi không tự
# hết và BỎ lô đó. Hỏi bằng thân rỗng: 400 nghĩa là đã nhận ra token, và không có gì được ghi.
ingest=$(sed -nE 's/^  http_addr: ([0-9.]+:[0-9]+)$/\1/p' "$dir/siem.yaml" | head -n1)
while IFS='=' read -r _ token; do
  [ -n "$token" ] || continue
  code=
  for _ in $(seq 30); do
    code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 --cacert "$dir/certs/ca.crt" \
      -H @<(printf 'Authorization: Bearer %s' "$token") -X POST "https://$ingest/ingest") || true
    [ "$code" = 400 ] && break
    sleep 1
  done
  [ "$code" = 400 ] || { echo "up: cửa nhận chưa nhận ra token sau 30 giây (trả $code); chưa bật Vector" >&2; exit 1; }
done <"$dir/tokens.env"
compose up -d
# Compose coi một container là đã lên ngay khi nó chạy được một lúc. Cấu hình sai thì Vector thoát sau chưa tới
# một giây rồi tự bật lại mãi, và máy này lặng lẽ không gửi gì.
sleep 5
for s in vector loggen; do
  state=$(docker inspect "$(compose ps --all --quiet "$s")" --format '{{.State.Status}}, bật lại {{.RestartCount}} lần')
  if [ "$state" != "running, bật lại 0 lần" ]; then
    echo "up: $s không chạy được ($state); log cuối của nó:" >&2
    compose logs --tail 10 "$s" >&2
    exit 1
  fi
done
echo "up: Vector và loggen đang gửi vào siem-go"
