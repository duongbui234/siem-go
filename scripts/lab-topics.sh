#!/usr/bin/env bash
# Tạo topic Kafka của sản phẩm trên lab. `make lab-up` gọi sau khi dựng; chạy riêng bằng
# `make lab-topics`. Broker tắt tự tạo topic (compose.yaml), nên đây là cách duy nhất topic sản
# phẩm có mặt. Từ ticket 20 của giai đoạn 0, việc này là của `siemctl migrate up`.
#
# Chạy lại an toàn: topic đã có thì không tạo lại, chỉ áp lại cấu hình (đổi số partition không làm
# ở đây: tăng partition đổi chỗ của khoá, là việc có chủ đích). RF 3 và min.insync.replicas=2 đặt
# tường minh ở từng topic, không trông vào mặc định của broker; max.message.bytes 1 MiB.
#
# Các topic được tạo song song: mỗi lệnh của Kafka khởi động một JVM mất vài giây, làm lần lượt
# thì phần này dài gần bằng phần dựng container.
set -euo pipefail

root="$(git rev-parse --show-toplevel)"
compose=(docker compose -f "$root/deploy/lab/compose.yaml")

kbroker=""
for b in kafka-1 kafka-2 kafka-3; do
  if "${compose[@]}" exec -T "$b" true 2>/dev/null; then kbroker=$b; break; fi
done
if [ -z "$kbroker" ]; then
  echo "lab-topics: không broker Kafka nào chạy (make lab-up)" >&2
  exit 1
fi
# Heap nhỏ cho công cụ dòng lệnh: mặc định nó thừa hưởng 512 MB của broker, và ở đây bảy cái chạy
# cùng lúc trong một container.
kafka() { "${compose[@]}" exec -T -e KAFKA_HEAP_OPTS=-Xmx128m "$kbroker" "/opt/kafka/bin/$1" --bootstrap-server localhost:9092 "${@:2}"; }

h=3600000 # một giờ, ms
# tên | partition | cấu hình riêng
topics=(
  "ingest.raw|48|retention.ms=$((72 * h))"
  "events.norm|48|retention.ms=$((24 * h))"
  "signals|12|retention.ms=$((7 * 24 * h))"
  "alert|12|retention.ms=$((7 * 24 * h))"
  "ingest.raw.dlq|6|retention.ms=$((14 * 24 * h))"
  "events.norm.dlq|6|retention.ms=$((14 * 24 * h))"
  # compact giữ watermark mới nhất của mỗi sink; delete sau 1 ngày bỏ sink đã chết lâu.
  "sink.watermark|1|cleanup.policy=[compact,delete],retention.ms=$((24 * h))"
)
common="min.insync.replicas=2,max.message.bytes=1048576"

# apply_topic tạo (nếu chưa có) và áp cấu hình một dòng của bảng trên, rồi kiểm số partition. Chạy
# trong một tiến trình con riêng cho mỗi topic, nên "exit" chỉ thoát tiến trình con đó.
apply_topic() {
  local name parts cfg have
  IFS='|' read -r name parts cfg <<<"$1"
  kafka kafka-topics.sh --create --if-not-exists --topic "$name" \
    --partitions "$parts" --replication-factor 3 >/dev/null
  kafka kafka-configs.sh --alter --entity-type topics --entity-name "$name" \
    --add-config "$common,$cfg" >/dev/null
  have=$(kafka kafka-topics.sh --describe --topic "$name" | sed -nE 's/.*PartitionCount: ([0-9]+).*/\1/p' | head -n1)
  if [ "$have" != "$parts" ]; then
    echo "lab-topics: $name có $have partition, muốn $parts" >&2
    exit 1
  fi
  echo "ok    topic $name ($parts partition, $cfg)"
}

out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
pids=()
for i in "${!topics[@]}"; do
  apply_topic "${topics[$i]}" >"$out/$i.log" 2>&1 &
  pids+=($!)
done
# Chờ từng cái và in theo thứ tự của bảng, để đầu ra không lẫn vào nhau.
failed=0
for i in "${!pids[@]}"; do
  wait "${pids[$i]}" || failed=1
  cat "$out/$i.log"
done
exit "$failed"
