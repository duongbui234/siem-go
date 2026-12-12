#!/usr/bin/env bash
# Kiểm mọi sơ đồ Mermaid trong tài liệu dựng được (ticket 07, F-10 phần tài liệu).
# Sơ đồ hỏng vẫn hiện như khối mã trên GitHub nên rất dễ nằm im trong LLD; dựng
# thật bằng mermaid-cli là cách duy nhất chắc chắn cú pháp đúng.
#
# Dùng: scripts/mermaid-check.sh <image mermaid-cli đã ghim digest>
set -euo pipefail

image="${1:?cần image mermaid-cli}"
root="$(git rev-parse --show-toplevel)"
cd "$root"

# Chỉ tệp có khối mermaid; bỏ tài liệu học cũ và ghi chú riêng (CLAUDE.md, mục Ranh giới).
mapfile -t files < <(git ls-files --cached --others --exclude-standard -- '*.md' \
  | grep -vE '^(docs/hoc|notes)/' \
  | xargs -r grep -l '^```mermaid' || true)

if [ "${#files[@]}" -eq 0 ]; then
  echo "mermaid-check: không có sơ đồ nào"
  exit 0
fi

out="$(mktemp -d)"
trap 'rm -rf "$out"' EXIT

# Một container cho mọi tệp, tránh khởi động Chromium nhiều lần. mmdc thoát khác 0
# khi một sơ đồ trong tệp không dựng được; vòng lặp ghi tên tệp hỏng rồi đi tiếp để
# báo đủ mọi tệp hỏng trong một lần chạy.
docker run --rm -u "$(id -u):$(id -g)" \
  -v "$root:/data:ro" -v "$out:/out" \
  --entrypoint sh "$image" -c '
    failed=0
    for f in "$@"; do
      name=$(echo "$f" | tr "/" "_")
      if /home/mermaidcli/node_modules/.bin/mmdc -p /puppeteer-config.json -q \
           -i "/data/$f" -o "/out/$name" >/out/log 2>&1; then
        echo "ok    $f"
      else
        echo "HỎNG  $f"; grep -E -A1 "^Error" /out/log | cut -c1-200 | sed "s/^/      /"
        failed=1
      fi
    done
    exit $failed
  ' sh "${files[@]}"
