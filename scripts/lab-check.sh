#!/usr/bin/env bash
# Kiểm lab đúng thiết kế, không chỉ "đã chạy". `make lab-up` gọi ở cuối; chạy riêng được.
#
# Mỗi kiểm in một dòng "ok" hoặc "HỎNG" kèm tên; mã thoát khác 0 khi có kiểm hỏng.
# LAB_SERVICES="a b c" thì chỉ kiểm chừng ấy service (CI không dựng Prometheus, Grafana, Jaeger);
# bỏ trống là mọi service của Compose.
# Các kiểm:
#   1. Mọi service của Compose đang chạy và healthy.
#   2. Mỗi cổng trong bảng cổng lab (docs/plan.md mục 7) mở trên 127.0.0.1.
#      Cổng mong đợi viết cứng ở đây, không đọc từ Compose: đổi cổng trong Compose
#      mà quên bảng cổng thì phải đỏ.
#   3. Phiên bản đang chạy khớp tag đã ghim trong Compose.
#   4. Đủ 3 broker Kafka trong cụm, mỗi broker một rack.
#   5. Topic mới tạo nhận đúng cấu hình bền của ADR-0021: RF 3, ISR đủ 3,
#      min.insync.replicas=2, unclean.leader.election.enable=false.
#   6. Topic của sản phẩm (scripts/lab-topics.sh) có mặt với đúng số partition.
#   7. ClickHouse đã nạp cấu hình máy chủ của deploy/clickhouse/config.d/siem.xml (Keeper,
#      storage policy siem_hot, macros); thiếu thì không tạo được bảng nhân bản.
set -uo pipefail

root="$(git rev-parse --show-toplevel)"
compose=(docker compose -f "$root/deploy/lab/compose.yaml")

fail=0
ok()   { printf 'ok    %s\n' "$1"; }
bad()  { printf 'HỎNG  %s: %s\n' "$1" "$2"; fail=1; }

# Bảng cổng lab (docs/plan.md mục 7): tên, cổng, service.
ports=(
  "kafka-1:19092:kafka-1" "kafka-2:29092:kafka-2" "kafka-3:39092:kafka-3"
  "clickhouse-http:8124:clickhouse" "clickhouse-native:19001:clickhouse"
  "postgres:5433:postgres"
  "prometheus:9091:prometheus" "grafana:3001:grafana"
  "jaeger-ui:16687:jaeger" "jaeger-otlp-grpc:14317:jaeger" "jaeger-otlp-http:14318:jaeger"
)

if [ -n "${LAB_SERVICES:-}" ]; then
  read -ra services <<<"$LAB_SERVICES"
else
  mapfile -t services < <("${compose[@]}" config --services | sort)
fi

# wants cho biết service $1 có nằm trong phần lab đang được kiểm không.
wants() {
  local s
  for s in "${services[@]}"; do
    [ "$s" = "$1" ] && return 0
  done
  return 1
}

# --- 1. Trạng thái service ---------------------------------------------------
for s in "${services[@]}"; do
  state=$("${compose[@]}" ps --all --format '{{.State}} {{.Health}}' "$s" 2>/dev/null | head -n1)
  case "$state" in
    "running healthy" | "running ") ok "service $s đang chạy" ;;
    "") bad "service $s" "không có container" ;;
    *) bad "service $s" "trạng thái '$state'" ;;
  esac
done

# --- 2. Cổng -----------------------------------------------------------------
for entry in "${ports[@]}"; do
  IFS=: read -r name port service <<<"$entry"
  wants "$service" || continue
  if (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then
    ok "cổng $port ($name)"
  else
    bad "cổng $port ($name)" "không mở trên 127.0.0.1"
  fi
done

# --- 3. Phiên bản ------------------------------------------------------------
# Tag của image trong Compose: "repo:tag@sha256:…" ⇒ "tag" (bỏ hậu tố -alpine).
tag_of() {
  "${compose[@]}" config --images 2>/dev/null | grep -m1 "$1:" \
    | sed -E 's/^[^:]+:([^@]+)@.*/\1/; s/-alpine$//; s/^v//'
}
check_version() { # tên, phiên bản mong đợi, phiên bản thật
  if [ -n "$3" ] && [[ "$3" == "$2"* ]]; then ok "phiên bản $1 $3"; else bad "phiên bản $1" "muốn $2, thấy '${3}'"; fi
}

# Đọc tài khoản từ biến môi trường trong container, để script không chứa mật khẩu.
ch=$("${compose[@]}" exec -T clickhouse sh -c 'clickhouse-client --user "$CLICKHOUSE_USER" --password "$CLICKHOUSE_PASSWORD" -q "SELECT version()"' 2>/dev/null)
check_version clickhouse "$(tag_of clickhouse/clickhouse-server)" "$ch"

# --- 7. Cấu hình máy chủ ClickHouse ----------------------------------------------
# Đứng trước phần Kafka vì phần đó thoát sớm khi không broker nào chạy.
chq() { "${compose[@]}" exec -T clickhouse sh -c "clickhouse-client --user \"\$CLICKHOUSE_USER\" --password \"\$CLICKHOUSE_PASSWORD\" -q \"$1\"" 2>/dev/null; }
[ "$(chq "SELECT count() FROM system.zookeeper WHERE path = '/' AND name = 'keeper'")" = "1" ] \
  && ok "clickhouse nối được Keeper" || bad "clickhouse Keeper" "chưa nạp deploy/clickhouse/config.d/siem.xml"
[ "$(chq "SELECT count() FROM system.storage_policies WHERE policy_name = 'siem_hot'")" = "1" ] \
  && ok "clickhouse có storage policy siem_hot" || bad "clickhouse storage policy" "thiếu siem_hot"
[ "$(chq "SELECT count() FROM system.macros WHERE macro IN ('shard', 'replica')")" = "2" ] \
  && ok "clickhouse có macro shard, replica" || bad "clickhouse macros" "thiếu shard hay replica"

pg=$("${compose[@]}" exec -T postgres psql -U siem_lab -d siem -tAc 'SHOW server_version' 2>/dev/null | tr -d '[:space:]')
check_version postgres "$(tag_of postgres)" "$pg"

if wants prometheus; then
  prom=$(curl -fsS --max-time 5 http://127.0.0.1:9091/api/v1/status/buildinfo 2>/dev/null | sed -nE 's/.*"version":"([^"]+)".*/\1/p')
  check_version prometheus "$(tag_of prom/prometheus)" "$prom"
fi

if wants grafana; then
  graf=$(curl -fsS --max-time 5 http://127.0.0.1:3001/api/health 2>/dev/null | sed -nE 's/.*"version": *"([^"]+)".*/\1/p')
  check_version grafana "$(tag_of grafana/grafana)" "$graf"
fi

# Lệnh Kafka chạy trong một broker còn sống.
kbroker=""
for b in kafka-1 kafka-2 kafka-3; do
  if "${compose[@]}" exec -T "$b" true 2>/dev/null; then kbroker=$b; break; fi
done
if [ -z "$kbroker" ]; then
  bad "kafka" "không broker nào chạy"
  exit 1
fi
kafka() { "${compose[@]}" exec -T "$kbroker" "/opt/kafka/bin/$1" --bootstrap-server localhost:9092 "${@:2}"; }

kv=$("${compose[@]}" exec -T "$kbroker" /opt/kafka/bin/kafka-topics.sh --version 2>/dev/null | awk '{print $1}')
check_version kafka "$(tag_of apache/kafka)" "$kv"

# --- 4. Broker và rack -------------------------------------------------------
# Dòng mẫu: "kafka-2:9092 (id: 2 rack: rack-2 isFenced: false) -> ("
brokers=$(kafka kafka-broker-api-versions.sh 2>/dev/null | grep -oE 'id: [0-9]+ rack: [^ )]+' | sort -u)
for id in 1 2 3; do
  rack=$(echo "$brokers" | awk -v id="$id" '$2 == id { print $4 }')
  if [ -n "$rack" ]; then ok "broker $id trong cụm (rack $rack)"; else bad "broker $id" "không có trong cụm"; fi
done
nracks=$(echo "$brokers" | awk 'NF { print $4 }' | sort -u | wc -l)
[ "$nracks" -eq 3 ] && ok "3 rack khác nhau" || bad "rack" "chỉ có $nracks rack khác nhau"

# Dữ liệu broker phải nằm ở chỗ gắn volume (compose.yaml). Ghi vào chỗ mặc định của image thì mọi
# thứ vẫn chạy, chỉ khi container được tạo lại mới thấy mất topic.
dirs=$(kafka kafka-log-dirs.sh --describe --broker-list 1,2,3 2>/dev/null | grep -oE '"logDir":"[^"]+"' | sort -u)
[ "$dirs" = '"logDir":"/var/lib/kafka/data"' ] && ok "dữ liệu Kafka nằm trong volume" \
  || bad "chỗ ghi dữ liệu Kafka" "muốn /var/lib/kafka/data, thấy '${dirs}'"

# --- 5. Cấu hình bền trên topic thật -----------------------------------------
topic="lab-check-$$-$RANDOM"
if kafka kafka-topics.sh --create --topic "$topic" --partitions 3 >/dev/null 2>&1; then
  desc=$(kafka kafka-topics.sh --describe --topic "$topic" 2>/dev/null)
  rf=$(echo "$desc" | sed -nE 's/.*ReplicationFactor: ([0-9]+).*/\1/p' | head -n1)
  [ "$rf" = "3" ] && ok "topic mới có RF 3" || bad "RF của topic mới" "thấy '$rf'"
  short=$(echo "$desc" | awk '/Isr:/ { for (i = 1; i <= NF; i++) if ($i == "Isr:") { n = split($(i+1), a, ","); if (n < 3) c++ } } END { print c + 0 }')
  [ "$short" -eq 0 ] && ok "mọi partition có ISR đủ 3" || bad "ISR" "$short partition thiếu bản sao đồng bộ"
  cfg=$(kafka kafka-configs.sh --describe --all --entity-type topics --entity-name "$topic" 2>/dev/null)
  # Dòng mẫu: "  min.insync.replicas=2 sensitive=false synonyms={…, DEFAULT_CONFIG:min.insync.replicas=1}".
  # Chỉ đọc giá trị có hiệu lực ở đầu dòng; cuối dòng là giá trị mặc định của Kafka.
  mis=$(echo "$cfg" | sed -nE 's/^[[:space:]]*min\.insync\.replicas=([0-9]+) .*/\1/p' | head -n1)
  [ "$mis" = "2" ] && ok "min.insync.replicas=2" || bad "min.insync.replicas" "thấy '$mis'"
  ule=$(echo "$cfg" | sed -nE 's/^[[:space:]]*unclean\.leader\.election\.enable=([a-z]+) .*/\1/p' | head -n1)
  [ "$ule" = "false" ] && ok "unclean.leader.election.enable=false" || bad "unclean.leader.election.enable" "thấy '$ule'"
  kafka kafka-topics.sh --delete --topic "$topic" >/dev/null 2>&1 || true
else
  bad "tạo topic thử" "không tạo được topic RF 3 (thiếu broker?)"
fi

# --- 6. Topic của sản phẩm ----------------------------------------------------
# Một lệnh describe mọi topic thay vì mỗi topic một lệnh: mỗi lệnh là một JVM mất vài giây.
described=$(kafka kafka-topics.sh --describe 2>/dev/null)
for entry in ingest.raw:48 events.norm:48 alert:12 ingest.raw.dlq:6 events.norm.dlq:6; do
  name=${entry%%:*} want=${entry##*:}
  # Dòng mẫu: "Topic: alert\tTopicId: …\tPartitionCount: 12\tReplicationFactor: 3\t…".
  have=$(awk -F'\t' -v name="$name" '$1 == "Topic: " name { for (i = 2; i <= NF; i++) if (split($i, kv, ": ") == 2 && kv[1] == "PartitionCount") print kv[2] }' <<<"$described")
  if [ "$have" = "$want" ]; then ok "topic $name ($want partition)"; else bad "topic $name" "muốn $want partition, thấy '${have}' (make lab-topics)"; fi
done

exit "$fail"
