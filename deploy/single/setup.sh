#!/usr/bin/env bash
# Sinh cấu hình của một bản cài kiểu một máy vào thư mục cho trước (LLD 05 mục 3.8):
#
#   deploy/single/setup.sh ~/siem-go-single
#   deploy/single/setup.sh --hang-ngay /etc/siem-go    # thêm Vector, loggen, unit systemd (make single-setup)
#
#   siem.yaml     mã bản cài, địa chỉ, tải thiết kế; không có bí mật
#   secrets.env   mọi mật khẩu và token, ngẫu nhiên, 0600
#   certs/        CA riêng và chứng chỉ của cửa nhận; ca.key và ingest.key là 0600
#   compose.env   tên dự án Compose, cổng, dải mạng, và bản cài này có phải bản hằng ngày không
#   siem-go.service, siem-go-backup.*, siem-go-restore-verify.*, siem-go-heartbeat-*   chỉ với --hang-ngay: unit systemd của bản cài,
#                    của sao lưu mỗi ngày, của khôi phục thử mỗi tuần, và của việc tạm dừng chuông canh khi máy tắt hay ngủ
#
# Chạy lại thì KHÔNG ghi đè tệp nào đang có: mật khẩu mới cho một kho cũ là tự khoá mình ở ngoài. Thiếu tệp
# nào thì sinh đúng tệp đó; riêng ca.key được phép cất đi chỗ khác, chỉ cần lại khi cấp chứng chỉ. Mỗi tệp
# ghi ra tên tạm rồi đổi tên, nên bị ngắt giữa chừng không để lại tệp cụt. Không cần quyền root: ai chạy tệp
# này thì người đó chạy compose.sh và up.sh.
#
# Biến chỉ dùng khi dựng bản thứ hai cạnh bản thật (scripts/single-check.sh): SINGLE_PROJECT, SINGLE_IMAGE,
# SINGLE_NET (ba nhóm đầu của một dải /24), SINGLE_PORT_OFFSET (cộng vào mọi cổng).
set -euo pipefail

usage() { echo "dùng: deploy/single/setup.sh [--hang-ngay] <thư mục cài>" >&2; exit 2; }
daily=
if [ "${1:-}" = --hang-ngay ]; then daily=1; shift; fi
if [ $# -ne 1 ] || [ -z "$1" ]; then usage; fi

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)
# shellcheck source=scripts/certs.sh
. "$repo/scripts/certs.sh"

dir=$(realpath -m "$1") # chưa tạo gì trước khi biết chỗ này dùng được
case "$dir/" in
  "$repo"/*) echo "setup: $dir nằm trong cây mã; chọn thư mục ở ngoài để bí mật không bao giờ bị commit" >&2; exit 1 ;;
esac
umask 077
mkdir -p "$dir/certs" || {
  echo "setup: không tạo được $dir; tạo nó một lần bằng: sudo install -d -o $(id -un) -g $(id -gn) $dir" >&2
  exit 1
}

project=${SINGLE_PROJECT:-siem-go-single}
image=${SINGLE_IMAGE:-siem-go:local}
net=${SINGLE_NET:-10.91.84}
offset=${SINGLE_PORT_OFFSET:-0}
# Cổng gốc: docs/plan.md mục 7 (scripts/single-config-check.sh so hai chỗ).
postgres=$((5434 + offset)) clickhouse_http=$((8125 + offset)) clickhouse=$((19002 + offset))

# write_new <tên> <quyền>: ghi stdin vào tệp nếu chưa có; có rồi thì giữ nguyên và nói vậy.
write_new() {
  local path=$dir/$1 mode=$2
  if [ -e "$path" ]; then
    cat >/dev/null
    echo "giữ nguyên: $path"
    return 0
  fi
  cat >"$path.tmp"
  chmod "$mode" "$path.tmp"
  mv "$path.tmp" "$path"
  echo "đã tạo: $path"
}

# secret in một mật khẩu 192 bit chỉ gồm chữ số và a tới f: đặt vào URL, YAML hay dòng lệnh đều không phải
# thoát ký tự.
secret() { openssl rand -hex 24; }

certs_ca "$dir/certs" "siem-go"
certs_issue "$dir/certs" "$dir/certs/ingest" "/O=siem-go/CN=ingest" serverAuth "DNS:localhost,IP:127.0.0.1"
# Hai chứng chỉ là thứ công khai và được gắn thẳng vào container chạy uid 65532, nên ai cũng đọc được.
chmod 0644 "$dir/certs/ca.crt" "$dir/certs/ingest.crt"

id=$(cat /proc/sys/kernel/random/uuid)
write_new siem.yaml 0644 <<YAML
# Cấu hình bản cài kiểu một máy, do deploy/single/setup.sh sinh. siem-go và siemctl cùng đọc tệp này. Không
# có bí mật ở đây: chúng nằm ở secrets.env. Sửa xong thì chạy lại deploy/single/up.sh <thư mục này>.
install:
  # Đứng trong mọi bản ghi và mọi định danh. KHÔNG đổi sau lần cài đầu.
  id: $id
  profile: single
  # Tải thiết kế: sự kiện mỗi giây và cỡ trung bình một dòng log, byte. Kafka giữ được 72 giờ ở tải này.
  design_eps: 10
  design_log_bytes: 310
# Tên cố định của tiến trình: bật lại là đọc tiếp ngay, không chờ 45 giây (LLD 04 mục 3.10).
instance: single
state_dir: /var/lib/siem-go
admin:
  addr: 127.0.0.1:$((9465 + offset))
kafka:
  brokers: ["$net.10:9092"] # chỉ có trong mạng Compose
clickhouse:
  addr: ["127.0.0.1:$clickhouse"]
  http_url: http://127.0.0.1:$clickhouse_http # jobs lấy tệp Parquet cho bản lưu qua đây
ingest:
  http_addr: 127.0.0.1:$((8445 + offset))
  syslog_tls_addr: 127.0.0.1:$((6515 + offset))
  tls_cert: /etc/siem-go/certs/ingest.crt
  tls_key: /run/secrets/ingest.key
  client_ca: /etc/siem-go/certs/ca.crt
api:
  listen_addr: 127.0.0.1:$((8087 + offset))
recovery:
  postgres_container: $project-postgres-1 # siemctl backup gọi pgBackRest ở đây
YAML

# Mỗi mật khẩu một lệnh gán, trước khi ghi tệp: `set -e` không thấy lệnh hỏng nằm trong heredoc, cũng không
# thấy khi nó không phải cái cuối của một dòng nhiều phép gán. Một mật khẩu rỗng sẽ được ghi ra như thật.
ch_admin=$(secret)
pg_admin=$(secret)
writer=$(secret)
reader=$(secret)
app=$(secret)
api=$(secret)
search=$(secret)
install_key=$(openssl rand -hex 32)
write_new secrets.env 0600 <<ENV
# Bí mật của bản cài, do deploy/single/setup.sh sinh. Không chép đi đâu, không commit.
# compose.sh đưa từng giá trị vào đúng container cần nó, dưới dạng tệp trong /run/secrets.
SIEM_CLICKHOUSE_ADMIN_PASSWORD=$ch_admin
SINGLE_POSTGRES_PASSWORD=$pg_admin
SIEM_POSTGRES_ADMIN_DSN=postgres://siem_admin:$pg_admin@127.0.0.1:$postgres/siem?sslmode=disable
SIEM_PASSWORD_SIEM_WRITER=$writer
SIEM_PASSWORD_SIEM_READER=$reader
SIEM_PASSWORD_SIEM_APP=$app
SIEM_PASSWORD_SIEM_API=$api
SIEM_PASSWORD_SIEM_SEARCH=$search
# api đọc sự kiện cho câu tìm bằng tài khoản ClickHouse siem_search: chỉ đọc, có trần riêng (LLD 08 mục 3.2).
SIEM_API_CLICKHOUSE_PASSWORD=$search
SIEM_SINK_CLICKHOUSE_PASSWORD=$writer
SIEM_JOBS_CLICKHOUSE_PASSWORD=$reader
SIEM_POSTGRES_DSN=postgres://siem_app:$app@127.0.0.1:$postgres/siem?sslmode=disable
# Target api đăng nhập bằng role riêng, chỉ đọc cảnh báo và đổi trạng thái của chúng (ADR-0046).
SIEM_API_POSTGRES_DSN=postgres://siem_api:$api@127.0.0.1:$postgres/siem?sslmode=disable
# Khoá của bản cài: nó khoá mọi bí mật nằm trong PostgreSQL. KHÔNG đổi, và phải có trên phiếu khôi phục.
SIEM_INSTALL_KEY=$install_key
ENV

# Múi giờ của máy: siem-go in giờ cho người theo nó (ADR-0048). Chỉ vào compose.env của bản cài mới, vì tệp đó không
# bao giờ bị ghi đè. Không đọc ra được thì để trống, tức UTC.
zone=$(readlink -f /etc/localtime | sed -n 's|.*/zoneinfo/||p') || zone=
[[ $zone =~ ^[A-Za-z0-9_+/-]+$ ]] || zone=

write_new compose.env 0644 <<ENV
# Phần của deploy/single/compose.yaml riêng cho bản cài này, do deploy/single/setup.sh sinh.
SINGLE_PROJECT=$project
SINGLE_IMAGE=$image
# Dải mạng của Compose. Trùng mạng nhà hay VPN thì đổi ở đây VÀ ở kafka.brokers của siem.yaml.
SINGLE_NET=$net
SINGLE_INGEST_PORT=$((8445 + offset))
SINGLE_POSTGRES_PORT=$postgres
SINGLE_CLICKHOUSE_HTTP_PORT=$clickhouse_http
SINGLE_CLICKHOUSE_PORT=$clickhouse
# Múi giờ để in giờ trên web, trong thư và tin. up.sh khai nó một lần; đổi về sau bằng: siemctl install timezone <tên>.
SINGLE_TIME_ZONE=$zone
# Bật sao lưu thì WAL ra khỏi máy chậm nhất sau ngần ấy giây, tối đa 300.
#SINGLE_WAL_SECONDS=60
# Bản hằng ngày khai thêm được hai dòng, bỏ dấu # là dùng: unit của journald không thu, cách nhau một dấu cách; số sự kiện giả mỗi giây.
#SINGLE_JOURNAL_EXCLUDE=a.service b.service
#SINGLE_LOGGEN_RATE=1
ENV

[ -n "$daily" ] || exit 0

# Bản hằng ngày: compose.env đã có từ trước mà chưa khai hồ sơ thì thêm dòng đó.
if ! grep -q '^COMPOSE_PROFILES=' "$dir/compose.env"; then
  echo 'COMPOSE_PROFILES=hang-ngay' >>"$dir/compose.env"
fi
# Mọi đường dẫn đi qua current, là bản triển khai đang dùng, nên lên bản mới không phải sửa các tệp này.
for unit in siem-go.service siem-go-backup.service siem-go-backup.timer siem-go-restore-verify.service siem-go-restore-verify.timer \
  siem-go-heartbeat-pause.service siem-go-heartbeat-sleep.service; do
  sed "s|@DIR@|$dir|g; s|@USER@|$(id -un)|g" "$repo/deploy/single/$unit" | write_new "$unit" 0644
done
