#!/usr/bin/env bash
# Tạo topic Kafka của Phase 1 trên lab theo HLD mục 9 (ticket
# .scratch/phase-1/issues/04-ingest-gateway.md). `make lab-up` gọi sau khi dựng; chạy riêng
# bằng `make lab-topics`. Broker tắt tự tạo topic (compose.yaml), nên đây là cách duy nhất
# topic sản phẩm có mặt.
#
# Chạy lại an toàn: topic đã có thì không tạo lại, chỉ áp lại cấu hình (đổi số partition
# không làm ở đây: tăng partition đổi chỗ của khoá tenant_id|source_id, là việc có chủ đích).
# Cấu hình chung của HLD mục 9: RF 3 và min.insync.replicas=2 đặt tường minh ở từng topic
# (không trông vào mặc định của broker), max.message.bytes 1 MiB.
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
kafka() { "${compose[@]}" exec -T "$kbroker" "/opt/kafka/bin/$1" --bootstrap-server localhost:9092 "${@:2}"; }

h=3600000 # một giờ, ms
# tên | partition | cấu hình riêng (HLD mục 9: cột Partition và Lưu)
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

for entry in "${topics[@]}"; do
  IFS='|' read -r name parts cfg <<<"$entry"
  kafka kafka-topics.sh --create --if-not-exists --topic "$name" \
    --partitions "$parts" --replication-factor 3 >/dev/null
  kafka kafka-configs.sh --alter --entity-type topics --entity-name "$name" \
    --add-config "$common,$cfg" >/dev/null
  have=$(kafka kafka-topics.sh --describe --topic "$name" | sed -nE 's/.*PartitionCount: ([0-9]+).*/\1/p' | head -n1)
  if [ "$have" != "$parts" ]; then
    echo "lab-topics: $name có $have partition, HLD mục 9 muốn $parts" >&2
    exit 1
  fi
  echo "ok    topic $name ($parts partition, $cfg)"
done
