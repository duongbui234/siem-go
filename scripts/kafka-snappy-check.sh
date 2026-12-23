#!/usr/bin/env bash
# Kiểm image Kafka có chết vì lỗi nạp thư viện snappy không (xerial/snappy-java#618, TD-25).
# Chạy tay trước MỖI lần đổi phiên bản Kafka (ADR-0038):
#
#   make kafka-snappy-check                          # image đang ghim trong deploy/lab/compose.yaml
#   scripts/kafka-snappy-check.sh 520 apache/kafka:4.4.0
#
# Mỗi lần là một JVM mới, bốn luồng cùng giải nén lần đầu (scripts/kafka-snappy/SnappyRace.java),
# chạy bằng Java và thư viện nằm TRONG image được kiểm. Lỗi hiếm (khoảng 5% số lần ở 4.4.0), nên
# 0 lần chết chỉ có nghĩa khi số lần đủ lớn: ADR-0038 đòi từ 500.
#
# Mã thoát: 0 khi không lần nào hỏng, 1 khi có.
set -euo pipefail

root="$(git rev-parse --show-toplevel)"
runs=${1:-520}
image=${2:-$(sed -nE 's/^[[:space:]]*image:[[:space:]]*(apache\/kafka:[^[:space:]]+).*/\1/p' "$root/deploy/lab/compose.yaml" | head -n1)}
# Image Kafka chỉ có JRE, nên biên dịch bằng image JDK cùng bản Java.
jdk=eclipse-temurin:21-jdk-alpine@sha256:c07bb82e004a166b5d3d63b84ad70e2e822f228505e2e0c0b8dfdc2890d22f13

if [ -z "$image" ]; then
  echo "kafka-snappy-check: không đọc được image Kafka từ deploy/lab/compose.yaml" >&2
  exit 1
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
user="$(id -u):$(id -g)"

docker run --rm --user "$user" -v "$work:/out" --entrypoint sh "$image" \
  -c 'cp /opt/kafka/libs/snappy-java-*.jar /out/snappy.jar && ls /opt/kafka/libs/snappy-java-*.jar'
docker run --rm --user "$user" -v "$root/scripts/kafka-snappy:/src:ro" -v "$work:/out" "$jdk" \
  javac -cp /out/snappy.jar -d /out /src/SnappyRace.java

# Vòng lặp chạy trong một container để không trả giá dựng container ở mỗi lần.
docker run --rm --user "$user" -v "$work:/out:ro" --entrypoint sh "$image" -c '
  runs=$1
  failed=0
  crashed=0
  i=0
  while [ "$i" -lt "$runs" ]; do
    i=$((i + 1))
    if ! java -cp /out/snappy.jar:/out SnappyRace >/tmp/race.log 2>&1; then
      failed=$((failed + 1))
      grep -q recursive_init_error /tmp/race.log && crashed=$((crashed + 1))
      [ "$failed" -eq 1 ] && head -n 5 /tmp/race.log
    fi
  done
  echo "kafka-snappy-check: $failed/$runs lần hỏng, trong đó $crashed lần chết với recursive_init_error"
  [ "$failed" -eq 0 ]
' sh "$runs"
