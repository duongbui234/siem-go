#!/usr/bin/env bash
# Quyết cho một lượt CI: có chạy test tích hợp không, và chạy mấy lần. Job `plan` của
# .github/workflows/ci.yml gọi; chạy tay được để thử:
#
#   EVENT=push BEFORE=HEAD~1 bash scripts/ci-plan.sh
#
# Vào (biến môi trường): EVENT là tên sự kiện của GitHub, BEFORE là commit trước lần push, SHA là
# commit được push (bỏ trống là HEAD; chỉ đặt khi thử tay một khoảng cũ), REPEAT là số lần chạy
# (bỏ trống là 1). Ra: hai dòng "integration=true|false" và "runs=[1,…,n]", ghi vào
# $GITHUB_OUTPUT hoặc stdout.
#
# Mã thoát khác 0 khi REPEAT không phải số nguyên từ 1 đến 20 hoặc git hỏng.
set -euo pipefail

repeat=${REPEAT:-1}
if ! [[ $repeat =~ ^([1-9]|1[0-9]|20)$ ]]; then
  echo "ci-plan: repeat phải là số nguyên từ 1 đến 20, nhận '$repeat'" >&2
  exit 1
fi

# Chỉ bỏ test tích hợp khi chắc chắn lần push này toàn tài liệu. Mọi trường hợp không chắc (chạy
# tay, nhánh mới với BEFORE toàn số 0, force push làm mất BEFORE) thì chạy.
integration=true
if [ "${EVENT:-}" = push ] && git cat-file -e "${BEFORE:-}^{commit}" 2>/dev/null; then
  # --no-renames: chuyển một tệp mã vào docs/ phải thấy cả đường dẫn cũ.
  changed=$(git diff --name-only --no-renames "$BEFORE" "${SHA:-HEAD}")
  code=$(grep -vE '\.md$|^(docs|\.scratch|notes|research_notes|reports)/|^LICENSE$' <<<"$changed" || true)
  if [ -z "$code" ]; then
    integration=false
  fi
fi

{
  echo "integration=$integration"
  echo "runs=[$(seq -s, 1 "$repeat")]"
} >>"${GITHUB_OUTPUT:-/dev/stdout}"
