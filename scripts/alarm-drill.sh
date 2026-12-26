#!/usr/bin/env bash
# Bài diễn tập báo động (bài thoát 7 của giai đoạn 2): làm hỏng từng thứ trên lab cho tới khi mỗi dòng của
# docs/van-hanh/bao-dong.md có một tin đã gửi. Kịch bản ở internal/e2e/drill_test.go.
#
#   scripts/alarm-drill.sh          # hay make alarm-drill: tin tới máy nhận giả trong bài, không gửi gì ra ngoài
#   SIEM_DRILL_MAIL='smtp://người-dùng%40miền@máy:587/người-nhận' SIEM_DRILL_MAIL_SECRET=<tệp mật khẩu> \
#     scripts/alarm-drill.sh        # thư thật, khoảng 40 thư
#
# Cần lab đang chạy (make lab-up); mất 20 tới 35 phút. Ngoài lab, nó dựng hai container tạm: một ClickHouse có ổ 13 GB
# trong RAM (thử disk-low mà không lấp ổ thật) và một PostgreSQL có lệnh lưu WAL luôn hỏng (thử wal-late). Cả hai bị xoá
# ở mọi đường thoát. Ngắt giữa chừng (Ctrl+C, kill) thì ba tiến trình bài cũng bị giết, nên không thư nào đi tiếp; database và
# topic của chúng còn lại trên lab như mọi bài test bị giết. Log của từng nhóm nằm ở thư mục in ra lúc đầu, hay ở DRILL_LOG.
#
# Mã thoát khác 0 khi một kịch bản hỏng, khi một khoá trong bảng báo động không có tin, hay khi không chạy được.
set -euo pipefail

root="$(git rev-parse --show-toplevel)"
cd "$root"
ch=siem-go-drill-clickhouse pg=siem-go-drill-postgres
ch_native=19012 ch_http=8135 pg_port=5444

# skip báo vì sao bài không chạy được rồi thoát 1: không chạy không bao giờ được tính là đạt.
skip() {
  echo "KHÔNG CHẠY: $1" >&2
  exit 1
}
docker info >/dev/null 2>&1 || skip "không nối được Docker"
exec 9>/tmp/siem-go-alarm-drill.lock
flock -n 9 || skip "một lượt diễn tập khác đang chạy trên máy này"
for name in "$ch" "$pg"; do
  if docker container inspect "$name" >/dev/null 2>&1; then
    skip "đã có container $name; xem nó là của ai rồi docker rm -f $name"
  fi
done
logs=${DRILL_LOG:-$(mktemp -d /tmp/siem-go-alarm-drill.XXXXXX)}
mkdir -p "$logs"
logs=$(cd "$logs" && pwd) # tuyệt đối, vì tiến trình bài chạy ở thư mục khác
echo "log: $logs"

# image in ra image của lab có tên chứa $1, để hai container tạm chạy đúng bản lab đang chạy.
image() { docker compose -f deploy/lab/compose.yaml config --images | grep -m1 -- "$1"; }
ch_image=$(image clickhouse-server)
pg_image=$(image '^postgres:')

# wait_until chạy lệnh tới khi nó xong không lỗi, tối đa 60 giây.
wait_until() {
  for _ in $(seq 60); do
    "$@" >/dev/null 2>&1 && return 0
    sleep 1
  done
  return 1
}

# Đặt bẫy trước khi dựng: chỉ tới được đây khi chưa container nào mang hai tên đó, nên cái bị xoá là của lượt này.
pids=()
# cleanup giết tiến trình bài còn chạy rồi xoá hai container tạm. Phải giết tiến trình trước: bài còn sống thì còn gửi thư.
cleanup() {
  [ "${#pids[@]}" -eq 0 ] || kill "${pids[@]}" 2>/dev/null || true
  docker rm -f "$ch" "$pg" >/dev/null 2>&1 || true
  rm -f "$logs/e2e.test" # chỉ log là thứ đáng giữ; tệp chạy nặng cả trăm MB
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
docker run -d --name "$ch" --memory 3g --ulimit nofile=262144:262144 \
  -p "127.0.0.1:$ch_http:8123" -p "127.0.0.1:$ch_native:9000" \
  -e CLICKHOUSE_USER=siem_lab -e CLICKHOUSE_PASSWORD=lab-only-clickhouse -e CLICKHOUSE_DEFAULT_ACCESS_MANAGEMENT=1 \
  --tmpfs /var/lib/clickhouse:size=13g \
  -v "$root/deploy/clickhouse/config.d/siem.xml:/etc/clickhouse-server/config.d/siem.xml:ro" "$ch_image" >/dev/null
docker run -d --name "$pg" --memory 1g -p "127.0.0.1:$pg_port:5432" \
  -e POSTGRES_USER=siem_lab -e POSTGRES_PASSWORD=lab-only-postgres -e POSTGRES_DB=siem \
  --tmpfs /var/lib/postgresql:size=2g "$pg_image" \
  postgres -c archive_mode=on -c archive_command=/bin/false >/dev/null
wait_until docker exec "$ch" wget -qO- http://127.0.0.1:8123/ping || skip "ClickHouse tạm không lên"
wait_until docker exec "$pg" pg_isready -h 127.0.0.1 -U siem_lab -d siem || skip "PostgreSQL tạm không lên"

# Dựng tệp chạy một lần rồi gọi thẳng nó, thay vì ba lần `go test`: kill một `go test` không chắc tới được tiến trình con.
go test -c -tags integration -o "$logs/e2e.test" ./internal/e2e/ || skip "không dựng được bài"

# drill thay chính subshell của nó bằng tiến trình bài (exec), nên $! là PID cần giết; log vào tệp của nhóm. Các biến môi
# trường thêm đứng sau tên nhóm. Chạy ở thư mục của gói như `go test` vẫn làm, vì bài đọc tệp của repo theo đường tương đối.
drill() {
  local group=$1
  shift
  cd internal/e2e
  exec env "$@" SIEM_DRILL="$group" "$logs/e2e.test" -test.run '^TestDrill_' -test.v -test.parallel 10 -test.timeout 45m \
    >"$logs/$group.log" 2>&1
}
drill lab &
lab=$!
drill disk SIEM_TEST_CLICKHOUSE_ADDR="localhost:$ch_native" SIEM_TEST_CLICKHOUSE_HTTP="http://localhost:$ch_http" &
disk=$!
drill wal SIEM_TEST_POSTGRES_DSN="postgres://siem_lab:lab-only-postgres@localhost:$pg_port/siem?sslmode=disable" &
wal=$!
pids=("$lab" "$disk" "$wal")

failed=0
for job in "lab:$lab" "disk:$disk" "wal:$wal"; do
  if ! wait "${job#*:}"; then
    echo "HỎNG nhóm ${job%:*}: xem $logs/${job%:*}.log"
    failed=1
  fi
done
pids=() # đã đợi xong cả ba: PID có thể đã thuộc về tiến trình khác

# Mỗi khoá ở cột đầu của bảng báo động phải có một dòng "ĐÃ GỬI". Khoá kết thúc bằng ':' hay '-' có tên đi sau.
missing=0 total=0
while read -r key; do
  total=$((total + 1))
  case $key in
    *: | *-) pattern="ĐÃ GỬI $key" ;;
    *) pattern="ĐÃ GỬI $key," ;;
  esac
  if ! grep -qF -- "$pattern" "$logs"/*.log; then
    echo "THIẾU $key"
    missing=$((missing + 1))
  fi
done < <(sed -nE 's/^\| `([a-z0-9:-]+)` \|.*/\1/p' docs/van-hanh/bao-dong.md | sort -u)

echo "$((total - missing))/$total khoá đã có tin; $(cat "$logs"/*.log | grep -c 'có tin sau') sự cố đã thành tin"
grep -h 'SỰ CỐ' "$logs"/*.log | sed 's/^.*SỰ CỐ /  /'
[ "$failed" = 0 ] && [ "$missing" = 0 ] && [ "$total" -gt 0 ]
