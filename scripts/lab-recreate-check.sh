#!/usr/bin/env bash
# Kiểm dữ liệu Kafka của lab nằm trong volume: ghi một bản ghi, xoá rồi tạo lại CẢ BA container
# broker, đọc lại đúng bản ghi đó. Chạy tay bằng `make lab-recreate-check` sau khi đổi image hay
# cấu hình Kafka trong Compose; cần lab đang chạy.
#
# Vì sao phải tạo lại cả ba: tạo lại một broker thì hai bản sao kia chép dữ liệu về cho nó, nên
# bài vẫn xanh dù không volume nào giữ gì.
#
# Phá: mọi tiến trình đang nối lab mất kết nối trong lúc broker dựng lại. Đừng chạy cùng lúc với
# `make test-integration`.
set -euo pipefail

root="$(git rev-parse --show-toplevel)"
compose=(docker compose -f "$root/deploy/lab/compose.yaml")
brokers=(kafka-1 kafka-2 kafka-3)

# kafka chạy một công cụ dòng lệnh của Kafka trong broker đầu tiên, nối vào cụm qua cổng nội bộ.
kafka() { "${compose[@]}" exec -T kafka-1 "/opt/kafka/bin/$1" --bootstrap-server localhost:9092 "${@:2}"; }

topic="recreate-check-$$-$RANDOM"
value="ban-ghi-$$-$RANDOM"

# Topic thử được xoá ở mọi đường thoát, kể cả khi bài đỏ, để lab không tích rác.
trap 'kafka kafka-topics.sh --delete --topic "$topic" >/dev/null 2>&1 || true' EXIT

kafka kafka-topics.sh --create --topic "$topic" --partitions 1 >/dev/null
printf '%s\n' "$value" | kafka kafka-console-producer.sh --topic "$topic" --producer-property acks=all >/dev/null
echo "lab-recreate-check: đã ghi $value vào $topic, tạo lại ba broker"

"${compose[@]}" up -d --force-recreate --wait --wait-timeout 300 "${brokers[@]}" >/dev/null 2>&1

got=$(kafka kafka-console-consumer.sh --topic "$topic" --from-beginning --max-messages 1 --timeout-ms 20000 2>/dev/null || true)
if [ "$got" != "$value" ]; then
  echo "HỎNG  lab-recreate-check: sau khi tạo lại broker đọc được '${got}', muốn '${value}'" >&2
  exit 1
fi
echo "ok    lab-recreate-check: bản ghi còn nguyên sau khi tạo lại ba broker"
