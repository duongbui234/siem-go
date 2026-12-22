#!/usr/bin/env bash
# Kiểm hợp đồng protobuf trên bus (F-08 phần protobuf, ticket phase-1/03).
#  1. `buf lint` theo STANDARD (buf.yaml).
#  2. `buf breaking` so với bản trước: mặc định nhánh main. Máy dev chạy trước khi commit nên
#     main là bản đã phát; CI chạy sau khi push lên main, lúc đó main chính là HEAD nên phải so
#     với commit trước lần push (CI đặt PROTO_AGAINST_REF = github.event.before).
#  3. Sinh lại mã vào thư mục tạm và so với gen/ của cây làm việc: lệch nghĩa là quên
#     `make proto-gen` hoặc sửa tay gen/. So với cây làm việc chứ không với git, để máy dev
#     đã sinh lại nhưng chưa commit vẫn xanh, còn CI (cây làm việc = commit) bắt được gen/ cũ.
set -euo pipefail

root="$(git rev-parse --show-toplevel)"
cd "$root"

buf() { go tool -modfile=tools/go.mod buf "$@"; }

# protoc-gen-go (tools/go.mod) và runtime google.golang.org/protobuf (go.mod) phải cùng bản:
# mã sinh bởi generator mới hơn runtime có thể gọi API runtime chưa có, chỉ lỗi lúc build.
pb=google.golang.org/protobuf
gen_ver=$(go list -modfile=tools/go.mod -m -f '{{.Version}}' "$pb")
run_ver=$(go list -m -f '{{.Version}}' "$pb")
if [ "$gen_ver" != "$run_ver" ]; then
  echo "HỎNG  $pb lệch: tools/go.mod=$gen_ver, go.mod=$run_ver" >&2
  exit 1
fi

echo "buf lint"
buf lint

# Mã toàn số 0 là "không có commit trước" (push tạo nhánh); workflow_dispatch không có ref.
ref="${PROTO_AGAINST_REF:-}"
if [ -z "$ref" ] || [ -z "${ref//0/}" ]; then
  ref=main
fi
if ! git rev-parse --verify --quiet "$ref^{commit}" >/dev/null; then
  # Không lặng lẽ bỏ qua: ref sai (ví dụ force push làm mất commit cũ) thì phải có người xem.
  echo "HỎNG  không tìm thấy commit $ref để so buf breaking" >&2
  exit 1
fi
if git cat-file -e "$ref:api/proto" 2>/dev/null; then
  echo "buf breaking so với $ref"
  # Lần phá tương thích có chủ đích (ddevtk, 22/12/2026), làm khi chưa ai dùng hợp đồng: bỏ giá
  # trị số 5 của Origin, số giữ bằng `reserved`. Chỉ bỏ qua đúng thông báo này, mọi luật vẫn bật:
  # `ignore_only` hay `except` trong buf.yaml sẽ tắt luật cho cả những lần xoá sau. Từ lần push kế
  # tiếp bản để so không còn giá trị 5 nên dòng này không khớp gì nữa, xoá được.
  accepted='^api/proto/siem/alert/v1/alert\.proto:[0-9]+:[0-9]+:Previously present enum value "5" on enum "Origin" was deleted\.$'
  rc=0
  out=$(buf breaking --against ".git#ref=$ref,subdir=api/proto" 2>&1) || rc=$?
  if [ "$rc" -ne 0 ]; then
    left=$(grep -vE "$accepted" <<<"$out" || true)
    # Mã khác 100 là buf không chạy được (ref hỏng, lỗi đọc), không bao giờ bỏ qua.
    if [ "$rc" -ne 100 ] || [ -n "$left" ]; then
      echo "${left:-$out}" >&2
      exit "$rc"
    fi
    echo "bỏ qua vi phạm đã chấp nhận: $out"
  fi
else
  # Chỉ đúng một lần: commit đầu tiên đưa api/proto vào repo, chưa có gì để vỡ.
  echo "bỏ qua buf breaking: $ref chưa có api/proto"
fi

tmp="$(mktemp -d)"
trap 'rm -r "$tmp"' EXIT
echo "buf generate vào thư mục tạm, so với gen/"
buf generate --output "$tmp"
if ! diff -r gen "$tmp/gen"; then
  echo "HỎNG  gen/ lệch với api/proto: chạy make proto-gen rồi commit gen/" >&2
  exit 1
fi
