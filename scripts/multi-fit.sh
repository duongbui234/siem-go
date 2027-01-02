#!/usr/bin/env bash
# Đo lab nhiều bản có vừa một máy CI miễn phí không (phép thử 6 của giai đoạn 3C, mục 8 kế hoạch). Lab (`make lab-up`) và
# lab nhiều bản (`make lab-multi-up`) phải đang chạy. Thay lần lượt cả 13 tiến trình hai vòng, như nâng rồi lùi, trong lúc
# loggen gửi RATE dòng mỗi giây, rồi in bảng Markdown: thời gian từng vòng, RAM và đĩa.
#
# Đây là bài đo, không phải bài đạt/hỏng: nó không đối soát kho. Yêu cầu lỗi của loggen được in ra chứ không làm script hỏng.
# Dùng: RATE=200 scripts/multi-fit.sh
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"
certs="${MULTI_CERTS:-$PWD/deploy/lab/certs-multi}"
work=$(mktemp -d)
pids=()
# dọn: dừng hai tiến trình nền rồi xoá thư mục tạm, kể cả khi bài hỏng giữa chừng.
cleanup() {
  [ ${#pids[@]} -eq 0 ] || kill "${pids[@]}" 2>/dev/null || true
  rm -rf "$work"
}
trap cleanup EXIT

# sample: mỗi 2 giây ghi một dòng "RAM đang dùng (MB) <tab> đĩa còn trống (MB)". Dùng MemAvailable: RAM làm đệm đĩa thì đòi lại được.
sample() {
  while :; do
    awk -v free="$(df -Pm / | awk 'NR==2 { print $4 }')" \
      '/^MemTotal:/ { t = $2 } /^MemAvailable:/ { a = $2 } END { printf "%d\t%d\n", (t - a) / 1024, free }' /proc/meminfo
    sleep 2
  done
}

go build -o "$work/loggen" ./cmd/loggen
sample >"$work/samples" &
pids+=($!)
"$work/loggen" -url https://172.31.86.11:8444/ingest -ca-file "$certs/ca.crt" -token-file "$certs/bastion.token" \
  -sources sshd -rate "${RATE:-200}" -no-retry 2>"$work/loggen.log" >/dev/null &
load=$!
pids+=("$load")

echo "| Vòng | Giây |"
echo "|---|---|"
for round in nâng lùi; do
  start=$SECONDS
  for service in event-sink-{1,2} jobs-{1,2} matcher-{1,2} normalizer-{1,2} ingest-{1,2,3} api-{1,2}; do
    scripts/lab-multi.sh replace "$service"
    scripts/lab-multi.sh ready >/dev/null
  done
  echo "| $round 13 tiến trình | $((SECONDS - start)) |"
done

kill -INT "$load"
wait "$load" || true
echo
echo "| Số đo | Giá trị |"
echo "|---|---|"
echo "| CPU, RAM của máy | $(nproc) CPU, $(awk '/^MemTotal:/ { print int($2 / 1024) }' /proc/meminfo) MB |"
echo "| RAM dùng cao nhất | $(cut -f1 "$work/samples" | sort -n | tail -1) MB |"
echo "| Đĩa trống thấp nhất | $(cut -f2 "$work/samples" | sort -n | head -1) MB |"
echo
echo '```text'
tail -n 5 "$work/loggen.log"
echo '```'
