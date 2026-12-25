#!/usr/bin/env bash
# Đưa một bản cài kiểu một máy lên, hay lên bản mới, theo thứ tự: ba kho khoẻ → siemctl migrate up → siem-go
# → chờ nó sẵn sàng. Chạy lại lúc nào cũng được.
#
#   deploy/single/setup.sh ~/siem-go-single && deploy/single/up.sh ~/siem-go-single
#
# Image phải có sẵn (make image). migrate hỏng thì dừng ở đó: siem-go đang chạy (nếu có) không bị đụng tới.
# Mã thoát khác 0 khi bước nào hỏng; siem-go không lên thì in 40 dòng log cuối của nó.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
dir=${1:?dùng: deploy/single/up.sh <thư mục cài>; sinh nó bằng deploy/single/setup.sh}
compose() { "$here/compose.sh" "$dir" "$@"; }
dir=$(cd "$dir" && pwd -P) # lệnh in ra ở cuối phải chạy được từ thư mục khác

compose up -d --wait --wait-timeout 300 kafka clickhouse postgres
compose run --rm -T siemctl migrate up -config /etc/siem-go/siem.yaml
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
sources=$(compose --progress quiet run --rm -T siemctl source list | tail -n +2 | wc -l)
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
