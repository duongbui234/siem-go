#!/usr/bin/env bash
# Kiểm mô hình C4 dạng mã (ticket 03, F-10):
#  1. `structurizr validate`: DSL dựng được, mọi quan hệ trỏ tới phần tử có thật.
#  2. Tên container trong DSL khớp đúng bảng 7.1 của HLD, để sơ đồ và HLD không trôi xa nhau.
#  3. (Phase 1, ADR-0005) Mọi target đăng ký trong `internal/app` có container mang thuộc tính
#     "target" cùng tên trong DSL. Phase 1 so tập con vì DSL có cả container của phase sau;
#     khi đủ target ở 1.0 thì so bằng nhau, trừ container gắn thẻ "Sau 1.0".
#
# Dùng: scripts/c4-check.sh <image structurizr đã ghim digest>
set -euo pipefail

image="${1:?cần image structurizr}"
root="$(git rev-parse --show-toplevel)"
cd "$root"
dsl=docs/kien-truc/workspace.dsl
hld=docs/03-kien-truc-backend.md

# Image chạy bằng người dùng của nó nên chỉ cần đọc repo.
docker run --rm -v "$root:/repo:ro" "$image" validate -w "/repo/$dsl"

# Container của mini-siem trong DSL, trừ hạ tầng gắn thẻ "Kho" (Kafka, ClickHouse, PostgreSQL),
# vì bảng 7.1 chỉ liệt kê container do mini-siem viết hoặc cấu hình.
dsl_names=$(grep -E '^\s*[A-Za-z0-9]+ = container "' "$dsl" | grep -v '"Kho"' \
  | sed -E 's/^[^"]*"([^"]+)".*/\1/' | sort)

# Cột đầu của bảng 7.1, bỏ hậu tố mã khối " (K7)". Dòng mẫu:
# "| Alert & Case Service (K7) | `alert-case` | …" → "Alert & Case Service".
# Dòng phân cách "|---|" không bắt đầu bằng "| " nên grep đã bỏ; tail chỉ bỏ dòng tiêu đề.
hld_names=$(sed -n '/^### 7\.1 Bảng container/,/^### \|^## 8\./p' "$hld" \
  | grep -E '^\| ' | tail -n +2 \
  | awk -F'|' '{print $2}' | sed -E 's/^ +//; s/ +$//; s/ \(K[0-9]+\)$//' | sort)

if [ -z "$hld_names" ]; then
  echo "c4-check: không đọc được bảng 7.1 trong $hld" >&2
  exit 1
fi

if ! diff_out=$(diff <(echo "$dsl_names") <(echo "$hld_names")); then
  echo "c4-check: tên container lệch giữa $dsl (<) và HLD bảng 7.1 (>):" >&2
  echo "$diff_out" | grep -E '^[<>]' >&2
  exit 1
fi
echo "c4-check: workspace hợp lệ, $(echo "$dsl_names" | wc -l) container khớp HLD bảng 7.1"

# Bước 3. Dòng mẫu trong DSL: `"target" "event-sink"` → "event-sink".
dsl_targets=$(grep -oE '"target" "[a-z0-9-]+"' "$dsl" | sed -E 's/.*"([a-z0-9-]+)"$/\1/' | sort)
app_targets=$(go run ./cmd/mini-siem -list-targets | sort)
if [ -z "$app_targets" ]; then
  echo "c4-check: không đọc được danh sách target từ mini-siem -list-targets" >&2
  exit 1
fi
missing=$(comm -23 <(echo "$app_targets") <(echo "$dsl_targets"))
if [ -n "$missing" ]; then
  echo "c4-check: target đăng ký trong internal/app nhưng không có trong $dsl:" >&2
  echo "$missing" >&2
  exit 1
fi
echo "c4-check: $(echo "$app_targets" | wc -l) target đăng ký đều có container trong DSL"
