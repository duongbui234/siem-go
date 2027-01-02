#!/usr/bin/env bash
# Lab nhiều bản (LLD 15 mục 3.8): 13 tiến trình siem-go và một HAProxy trong dự án Compose siem-go-multi, cạnh ba kho của
# lab đang chạy. Thường gọi qua `make lab-multi-up` và `make lab-multi-down`.
#
#   up                    sinh chứng chỉ, kiểm cấu hình, tạo database, áp lược đồ, khai hai nguồn, dựng, chờ sẵn sàng
#   down                  xoá container, mạng, volume, topic, nhóm đọc và database của lab này; không đụng thứ tên khác
#   check                 kiểm cấu hình HAProxy bằng đúng image sẽ chạy, rồi kiểm tệp Compose; không dựng gì
#   ready                 chờ tối đa 90 giây tới khi đủ 13 tiến trình và HAProxy dùng được mọi máy
#   start <service>       bật một service; node-N và lb-N thì dựng lại cùng tiến trình chạy nhờ không gian mạng của nó
#   replace <service>     thay bản: SIGTERM, chờ tắt êm, xoá, dựng bản mới
#   cut-kafka <1|2|3>     máy đó không tới được Kafka nữa, như đứt cáp; PostgreSQL vẫn thông
#   restore-kafka <1|2|3> nối lại
#   ctl <lệnh siemctl>    chạy siemctl của đúng image đang thử trên bản cài này, bằng tài khoản quản trị của lab
#   compose <lệnh>        docker compose với đủ biến, ví dụ: compose logs -f ingest-1
#
# Biến môi trường: MULTI_IMAGE là image siem-go sẽ chạy; `up` mặc định lấy siem-go:local (`make image`) và gắn thêm tên
# siem-go:multi cho nó, các lệnh khác mặc định lấy siem-go:multi. Nhờ vậy dựng lại siem-go:local giữa chừng, ở cây mã này
# hay cây khác, không lẳng lặng đổi bản của một nửa lab; muốn thay bằng bản khác thì nói ra: MULTI_IMAGE=… replace ingest-1.
# MULTI_CERTS là thư mục chứng chỉ (mặc định deploy/lab/certs-multi); MULTI_LB_RETRIES là số lần HAProxy thử lại (mặc
# định 2).
#
# Chỉ đổi thứ mang tên của lab này: container siem-go-multi-*, database siem_multi, topic và nhóm đọc multi.*.
set -euo pipefail

root="$(git rev-parse --show-toplevel)"
cd "$root"
project=siem-go-multi
net=172.31.86
db=siem_multi
prefix=multi.
pinned=siem-go:multi
source_image="${MULTI_IMAGE:-siem-go:local}"
export MULTI_IMAGE="${MULTI_IMAGE:-$pinned}"
export MULTI_CERTS="${MULTI_CERTS:-$root/deploy/lab/certs-multi}"
# Cổng quản trị của 13 tiến trình.
targets=(ingest-1=21 ingest-2=22 ingest-3=23 normalizer-1=31 normalizer-2=32 event-sink-1=41 event-sink-2=42
  matcher-1=51 matcher-2=52 api-1=61 api-2=62 jobs-1=71 jobs-2=72)
balancers=(lb-1=11) # ticket 05 thêm lb-2=12

# die <lời>: in lý do ra stderr rồi thoát 1.
die() { echo "lab-multi: $*" >&2; exit 1; }

# dc <tham số…>: docker compose với các khoá TLS nạp từ thư mục chứng chỉ. Khoá đi qua môi trường của tiến trình này chứ
# không qua tham số, nên không hiện ở `ps`. Thiếu tệp thì để rỗng: `down` phải chạy được cả khi chứng chỉ đã bị xoá.
dc() {
  local name key
  for name in ingest-1 ingest-2 ingest-3 api-1 api-2; do
    key=MULTI_${name//-/_}_KEY
    export "${key^^}=$(cat "$MULTI_CERTS/$name.key" 2>/dev/null)"
  done
  export MULTI_LB_PEM="$(cat "$MULTI_CERTS/lb.pem" 2>/dev/null)"
  # -p: COMPOSE_PROJECT_NAME còn sót trong shell thắng dòng name: của tệp, và `down` sẽ xoá nhầm dự án khác.
  docker compose -p $project --progress quiet -f deploy/lab/compose.multi.yaml "$@"
}

# pg <tham số psql…>: chạy psql trên PostgreSQL của lab bằng tài khoản quản trị.
pg() { docker exec -i siem-go-lab-postgres-1 psql -X -v ON_ERROR_STOP=1 -U siem_lab -d siem -Atq "$@"; }
# ch <tham số…>: chạy clickhouse-client trên ClickHouse của lab bằng tài khoản quản trị.
ch() { docker exec -i siem-go-lab-clickhouse-1 clickhouse-client --user siem_lab --password lab-only-clickhouse "$@"; }
# kafka <công cụ> <tham số…>: chạy một công cụ dòng lệnh của Kafka trong broker 1 của lab.
kafka() { docker exec siem-go-lab-kafka-1-1 "/opt/kafka/bin/$1" --bootstrap-server localhost:9092 "${@:2}"; }

# ctl <lệnh siemctl…>: siemctl từ đúng image đang thử, trong mạng của lab, mật khẩu quản trị là giá trị công khai của lab.
ctl() {
  docker run --rm -i --memory 512m --network siem-go-lab_default --entrypoint /siemctl \
    -v "$root/deploy/lab/multi/siem.yaml:/etc/siem-go/siem.yaml:ro" \
    -e SIEM_CLICKHOUSE_ADMIN_USER=siem_lab -e SIEM_CLICKHOUSE_ADMIN_PASSWORD=lab-only-clickhouse \
    -e SIEM_POSTGRES_ADMIN_DSN="postgres://siem_lab:lab-only-postgres@postgres:5432/$db?sslmode=disable" \
    -e SIEM_PASSWORD_SIEM_WRITER=lab-only-clickhouse -e SIEM_PASSWORD_SIEM_READER=lab-only-clickhouse \
    -e SIEM_PASSWORD_SIEM_SEARCH=lab-only-clickhouse -e SIEM_PASSWORD_SIEM_LOOKUP_SOURCE=lab-only-clickhouse \
    -e SIEM_PASSWORD_SIEM_LOOKUP_WRITER=lab-only-clickhouse \
    -e SIEM_PASSWORD_SIEM_APP=lab-only-postgres -e SIEM_PASSWORD_SIEM_API=lab-only-postgres \
    "$MULTI_IMAGE" "$@"
}

# running <container>: đúng khi container đó đang chạy.
running() { [ "$(docker inspect -f '{{.State.Running}}' "$1" 2>/dev/null)" = true ]; }

# need_lab: dừng với lời chỉ dẫn khi ba kho của lab chưa chạy.
need_lab() {
  local c
  for c in kafka-1 kafka-2 kafka-3 clickhouse postgres; do
    running "siem-go-lab-$c-1" || die "siem-go-lab-$c-1 không chạy; gõ \`make lab-up\` trước"
  done
}

# check: cấu hình sai thì hỏng ở đây, trước khi có container nào. haproxy -c chạy bằng đúng image trong tệp Compose, không
# mạng, và đọc chứng chỉ thật nên bắt được cả chứng chỉ thiếu hay lệch khoá.
check() {
  local image
  dc config --quiet
  image=$(dc config --images | grep '^haproxy')
  docker run --rm --memory 128m --network none --user 0 --entrypoint haproxy -e LB_ADDR=127.0.0.1 -e LB_RETRIES=2 \
    -v "${MULTI_HAPROXY_CFG:-$root/deploy/lab/lb/haproxy.cfg}:/haproxy.cfg:ro" \
    -v "$MULTI_CERTS/ca.crt:/etc/haproxy/certs/ca.crt:ro" -v "$MULTI_CERTS/lb.pem:/run/secrets/lb.pem:ro" \
    "$image" -c -f /haproxy.cfg
}

# missing: in tên những thứ chưa dùng được, cách nhau dấu cách; không in gì là lab đã sẵn sàng. Hỏi cả HAProxy lẫn từng
# tiến trình: tiến trình sẵn sàng mà HAProxy chưa qua đủ hai lần kiểm thì yêu cầu vẫn chưa tới nó.
missing() {
  local t status up
  for t in "${targets[@]}"; do
    curl -fs -m 1 -o /dev/null "http://$net.${t#*=}:9464/readyz" || printf '%s ' "${t%=*}"
  done
  for t in "${balancers[@]}"; do
    status=$(curl -fs -m 1 "http://$net.${t#*=}:8404/metrics" || true)
    for up in ingest_any=3 api=2; do
      [ "$(grep -cE "^haproxy_server_status\{proxy=\"${up%=*}\",.*state=\"UP\"\} 1$" <<<"$status")" = "${up#*=}" ] \
        || printf '%s:%s ' "${t%=*}" "${up%=*}"
    done
  done
}

# ready: chờ tới khi missing không in gì, tối đa 90 giây; quá hạn thì nói tên thứ còn thiếu.
ready() {
  local left end=$((SECONDS + 90))
  while left=$(missing) && [ -n "$left" ]; do
    [ $SECONDS -lt $end ] || die "chưa sẵn sàng: $left"
    sleep 0.5
  done
  echo "13 tiến trình Go và ${#balancers[@]} HAProxy sẵn sàng"
}

# declare_sources: khai hai nguồn mẫu còn thiếu, trước khi dựng, vì ingest và normalizer không bao giờ sẵn sàng khi bảng
# nguồn rỗng. Token của bastion chỉ hiện một lần nên được ghi vào tệp 0600; nguồn mới hay mất tệp thì cấp token khác.
declare_sources() {
  local have
  have=$(pg -d $db -c 'SELECT source_id FROM siem.sources')
  if ! grep -qx bastion <<<"$have"; then
    ctl source create bastion -parser sshd
    rm -f "$MULTI_CERTS/bastion.token" # của một database đã bị xoá
  fi
  if ! grep -qx udp-1 <<<"$have"; then
    ctl source create udp-1 -parser sshd
    # Người gửi chạy trên chính máy này hiện ra bằng địa chỉ cầu nối.
    ctl source address add udp-1 -channel udp -cidr $net.1/32
  fi
  if [ ! -s "$MULTI_CERTS/bastion.token" ]; then
    (umask 077 && ctl token create bastion >"$MULTI_CERTS/bastion.token")
  fi
}

# up: xem LLD 15 mục 3.8. Chạy lại được: thứ đã có thì giữ, container lệch cấu hình thì Compose dựng lại.
up() {
  local free
  need_lab
  docker image inspect "$source_image" >/dev/null 2>&1 || die "chưa có image $source_image; gõ \`make image\`"
  free=$(awk '/^MemAvailable:/ { print int($2 / 1048576) }' /proc/meminfo)
  # Lab đang chạy rồi thì phần RAM của nó đã nằm trong số đo.
  running $project-ingest-1-1 || [ "$free" -ge 6 ] || die "máy còn $free GB RAM, cần 6"
  scripts/lab-multi-certs.sh "$MULTI_CERTS"
  check
  docker tag "$source_image" $pinned
  MULTI_IMAGE=$pinned
  docker build -q -t siem-go-lab-keepalived:local deploy/lab/lb >/dev/null
  if [ -z "$(pg -c "SELECT 1 FROM pg_database WHERE datname = '$db'")" ]; then pg -c "CREATE DATABASE $db"; fi
  ctl migrate up -config /etc/siem-go/siem.yaml
  declare_sources
  dc up -d --quiet-pull
  ready
  echo "image $source_image, mã $(docker image inspect -f '{{index .Config.Labels "org.opencontainers.image.version"}}' $pinned)"
  echo "gửi log: https://$net.11:8444/ingest, CA $MULTI_CERTS/ca.crt, token $MULTI_CERTS/bastion.token"
}

# down: làm tới cùng dù thứ nào đã mất sẵn, rồi tự kiểm là không còn gì. Quyền của tài khoản ClickHouse phải gỡ riêng: nó
# thuộc cả máy chủ, không mất theo database.
down() {
  local groups left
  dc down --volumes --timeout 35
  need_lab
  mapfile -t groups < <(kafka kafka-consumer-groups.sh --list | grep "^${prefix//./\\.}" || true)
  for left in "${groups[@]}"; do kafka kafka-consumer-groups.sh --delete --group "$left" >/dev/null; done
  kafka kafka-topics.sh --delete --if-exists --topic "${prefix//./\\.}.*"
  ch -q "SELECT 'REVOKE ' || access_type || ' ON ' || database || '.' || if(isNull(table) OR table = '', '*', table)
    || ' FROM ' || user_name || ';' FROM system.grants WHERE database = '$db' AND user_name IS NOT NULL FORMAT TSVRaw" \
    | ch --multiquery
  ch -q "DROP DATABASE IF EXISTS $db SYNC"
  pg -c "DROP DATABASE IF EXISTS $db WITH (FORCE)"
  rm -f "$MULTI_CERTS/bastion.token"
  docker image rm $pinned >/dev/null 2>&1 || true # chỉ gỡ tên; image gốc còn nguyên
  left=$(leftovers)
  [ -z "$left" ] || die "còn sót: $left"
  echo "đã xoá lab nhiều bản"
}

# leftovers: in mọi thứ của lab này còn nằm lại, mỗi dòng một thứ.
leftovers() {
  docker ps -aq --filter "label=com.docker.compose.project=$project"
  docker network ls -q --filter "label=com.docker.compose.project=$project"
  docker volume ls -q --filter "label=com.docker.compose.project=$project"
  kafka kafka-topics.sh --list | grep "^${prefix//./\\.}" || true
  kafka kafka-consumer-groups.sh --list | grep "^${prefix//./\\.}" || true
  ch -q "SELECT name FROM system.databases WHERE name = '$db'"
  ch -q "SELECT DISTINCT user_name FROM system.grants WHERE database = '$db'"
  pg -c "SELECT datname FROM pg_database WHERE datname = '$db'"
}

# start <service>: node-N và lb-N giữ không gian mạng, nên dựng lại chúng phải kèm tiến trình chạy nhờ: tiến trình cũ vẫn
# "running" trong một không gian mạng đã mất card, không ai gọi tới được.
start() {
  case $1 in
    node-[123]) dc up -d --no-deps --force-recreate "$1" "ingest-${1#node-}" ;;
    lb-[12]) dc up -d --no-deps --force-recreate "$1" "haproxy-${1#lb-}" ;;
    *) dc up -d --no-deps "$1" ;;
  esac
}

# replace <service>: thay đúng một bản, như lúc nâng cấp. --no-deps giữ nguyên mọi service khác, kể cả khi MULTI_IMAGE khác.
replace() {
  case $1 in node-* | lb-*) die "$1 giữ không gian mạng của tiến trình khác; dùng: start $1" ;; esac
  dc up -d --no-deps --force-recreate "$1"
}

# brokers: in địa chỉ ba broker Kafka trong mạng của lab, mỗi dòng một địa chỉ.
brokers() {
  docker network inspect siem-go-lab_default -f '{{range .Containers}}{{.Name}} {{.IPv4Address}}{{"\n"}}{{end}}' \
    | sed -nE 's|^siem-go-lab-kafka-[0-9]+-1 ([0-9.]+)/.*|\1|p'
}

# kafka_link <cut|restore> <1|2|3>: cắt hay nối đường từ một máy ingest tới Kafka. Cắt là đặt một dòng ARP trỏ vào địa chỉ
# card không tồn tại: gói đi vào chỗ không người, kết nối đứng chứ không bị từ chối, như đứt cáp. Chỉ ảnh hưởng máy đó,
# không đụng container nào của lab, không dùng iptables (nó có thể kéo nhân nạp module). Nối lại hai lần cũng được.
kafka_link() {
  local ip list
  [[ ${2:-} =~ ^[123]$ ]] || die "cần số máy: 1, 2 hay 3"
  list=$(brokers)
  [ "$(wc -l <<<"$list")" = 3 ] || die "thấy các broker '$list', muốn ba"
  for ip in $list; do
    if [ "$1" = cut ]; then
      docker exec "$project-node-$2-1" arp -i lab0 -s "$ip" 02:00:00:00:00:99
    else
      docker exec "$project-node-$2-1" arp -i lab0 -d "$ip" 2>/dev/null || true # chưa cắt thì không có dòng nào
    fi
  done
}

cmd=${1:-}
[ $# -eq 0 ] || shift
case $cmd in
  up | down | check | ready) [ $# -eq 0 ] || die "$cmd không nhận tham số"; "$cmd" ;;
  start | replace) [ $# -eq 1 ] || die "$cmd cần đúng một service"; "$cmd" "$1" ;;
  cut-kafka | restore-kafka) kafka_link "${cmd%-kafka}" "$@" ;;
  ctl) ctl "$@" ;;
  compose) dc "$@" ;;
  *) sed -n '2,/^set /{/^set /d;s/^# \{0,1\}//;p}' "$0" >&2; exit 2 ;;
esac
