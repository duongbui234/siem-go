#!/usr/bin/env bash
# Kiểm bảng target (3.1) và bảng gói (3.2) của docs/kien-truc.md khớp mã (F-10).
# Hai bảng này là chỗ ddevtk nhìn để biết repo có gì; lệch mã thì chúng nói sai mà
# không ai thấy. Script chỉ so tên, không so mô tả: mô tả do người duyệt đọc.
#
# Cột cuối của mỗi dòng nói tên đó có trong mã hay chưa:
#   có        → phải có trong mã
#   gỡ (NN)   → còn trong mã, giai đoạn NN của docs/plan.md sẽ xoá
#   mới (NN)  → chưa có trong mã, giai đoạn NN sẽ tạo
# Nhờ vậy bảng mô tả được đích đến mà vẫn kiểm được hôm nay: ticket tạo hay xoá
# một gói mà quên sửa bảng thì bước này đỏ ngay trong commit đó.
#
# Trước đây F-10 so sơ đồ Structurizr với bảng container của HLD. Cách đó so hai tài
# liệu với nhau; cách này so tài liệu với mã, và không cần image riêng.
#
# Dùng: scripts/kien-truc-check.sh
set -euo pipefail

root="$(git rev-parse --show-toplevel)"
cd "$root"
doc=docs/kien-truc.md
failed=0

# doc_rows in "tên<TAB>trạng thái" cho từng dòng của bảng nằm dưới tiêu đề "### $1".
# Dòng mẫu: "| `ocsf` | Kiểu sự kiện | mới (02) |" → "ocsf<TAB>mới (02)".
# Dòng tiêu đề và dòng phân cách không có backtick ở cột đầu nên tự bị bỏ.
doc_rows() {
  awk -F'|' -v heading="### $1" '
    index($0, heading) == 1 { inside = 1; next }
    /^##/                   { inside = 0 }
    inside && $2 ~ /`/ {
      name = $2;      gsub(/[` ]/, "", name)
      state = $(NF-1); gsub(/^ +| +$/, "", state)
      print name "\t" state
    }' "$doc"
}

# compare đối chiếu một bảng với danh sách tên thật trong mã.
# $1 tên loại để in lỗi, $2 số mục trong tài liệu, $3 danh sách thật, mỗi dòng một tên.
# Ghi mọi chỗ lệch rồi đặt failed=1, không dừng ở lỗi đầu, để sửa một lần là đủ.
compare() {
  local kind=$1 section=$2 actual=$3 rows name state count=0
  rows="$(doc_rows "$section")"
  # Rỗng nghĩa là script đọc hỏng (đổi tiêu đề, đổi cờ lệnh), không phải là khớp.
  if [ -z "$rows" ] || [ -z "$actual" ]; then
    echo "kien-truc-check: không đọc được danh sách $kind (mục $section của $doc, hoặc từ mã)" >&2
    failed=1
    return
  fi

  while IFS=$'\t' read -r name state; do
    count=$((count + 1))
    case "$state" in
      "có" | "gỡ ("[0-9][0-9]")")
        if ! grep -qxF -- "$name" <<<"$actual"; then
          echo "kien-truc-check: $kind '$name' ghi '$state' nhưng không có trong mã" >&2
          failed=1
        fi ;;
      "mới ("[0-9][0-9]")")
        if grep -qxF -- "$name" <<<"$actual"; then
          echo "kien-truc-check: $kind '$name' ghi '$state' nhưng đã có trong mã; đổi thành 'có'" >&2
          failed=1
        fi ;;
      *)
        echo "kien-truc-check: $kind '$name' có trạng thái lạ '$state'" >&2
        failed=1 ;;
    esac
  done <<<"$rows"

  # Chiều ngược lại: thứ có trong mã mà bảng không nhắc tới.
  while read -r name; do
    if ! cut -f1 <<<"$rows" | grep -qxF -- "$name"; then
      echo "kien-truc-check: $kind '$name' có trong mã nhưng thiếu dòng ở mục $section của $doc" >&2
      failed=1
    fi
  done <<<"$actual"

  echo "kien-truc-check: đã so $count dòng $kind với mã"
}

compare "target" 3.1 "$(go run ./cmd/siem-go -list-targets | sort -u)"

# Một gói là một thư mục ngay dưới internal/ có tệp .go. Đọc qua git để bỏ tệp bị ignore
# nhưng vẫn thấy tệp chưa commit; lọc tệp đã xoá khỏi đĩa mà git còn nhớ. Phải dùng if: viết
# "[ -e ] && echo" thì khi tệp cuối danh sách đã bị xoá, vòng lặp trả 1, pipefail làm cả script
# thoát mà không in dòng nào.
packages="$(git ls-files --cached --others --exclude-standard -- 'internal/*.go' \
  | while read -r f; do if [ -e "$f" ]; then echo "$f"; fi; done | cut -d/ -f2 | sort -u)"
compare "gói" 3.2 "$packages"

exit "$failed"
