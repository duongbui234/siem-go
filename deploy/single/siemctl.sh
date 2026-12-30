#!/usr/bin/env bash
# siemctl của đúng một bản cài kiểu một máy:
#
#   deploy/single/siemctl.sh <thư mục cài> source list
#   deploy/single/siemctl.sh <thư mục cài> backup run
#
# Hầu hết lệnh chạy trong container, không cần cài gì trên máy. Riêng `backup run`, `backup kit` và `restore` chạy thẳng trên máy
# chủ bằng <thư mục cài>/bin/siemctl, do up.sh lấy ra từ image: chúng điều khiển Docker, hay cần khoá đọc bản lưu, và không thứ nào
# trong hai thứ đó được đưa vào một container.
#
# Bí mật đi bằng môi trường của tiến trình, không bằng dòng lệnh: dòng lệnh thì ai trên máy cũng đọc được.
set -euo pipefail

if [ $# -lt 2 ] || [ -z "$1" ]; then
  echo "dùng: deploy/single/siemctl.sh <thư mục cài> <lệnh của siemctl…>" >&2
  exit 2
fi
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
dir=$(cd "$1" && pwd -P)
shift

case "$1 ${2:-}" in
  "backup status" | "backup ") host= ;;
  backup\ * | restore\ *) host=1 ;;
  *) host= ;;
esac
if [ -z "$host" ]; then
  # Lệnh nào đọc cấu hình thì chỉ cho nó tệp của bản cài, ở chỗ container thấy. Người gõ tự nêu -config thì cái sau thắng.
  case "$1 ${2:-}" in
    "archive status" | "archive verify" | "retention show" | "source health" | "audit verify" | "audit restored") set -- "$1" "$2" -config /etc/siem-go/siem.yaml "${@:3}" ;;
    "smoke setup" | "smoke status") ;;
    smoke\ *) set -- smoke -config /etc/siem-go/siem.yaml "${@:2}" ;;
    query\ *) set -- query -config /etc/siem-go/siem.yaml "${@:2}" ;;
    "content update") set -- "$1" "$2" "${3:-}" -config /etc/siem-go/siem.yaml "${@:4}" ;;
  esac
  # Tệp parser và tệp mẫu nằm trên máy chủ, container không thấy chúng: đưa nội dung vào qua stdin, ngăn bằng một byte
  # NUL. Không nêu tệp mẫu thì lấy tệp cùng tên đuôi .ndjson, nếu có.
  case "$1 ${2:-}" in
    "parser add" | "parser update" | "parser test")
      if [ $# -ge 3 ] && [ $# -le 4 ] && [ "$3" != - ]; then
        case ${3##*/} in *.*) samples=${3%.*}.ndjson ;; *) samples=$3.ndjson ;; esac
        samples=${4:-$samples}
        if [ ! -r "$3" ]; then echo "siemctl: không đọc được $3" >&2; exit 1; fi
        if [ $# -eq 4 ] && [ ! -r "$samples" ]; then echo "siemctl: không đọc được $samples" >&2; exit 1; fi
        { cat -- "$3"; printf '\0'; if [ -r "$samples" ]; then cat -- "$samples"; fi; } |
          "$here/compose.sh" "$dir" --progress quiet run --rm -T siemctl "$1" "$2"
        exit
      fi ;;
    "content import")
      # Thư mục nội dung nằm trên máy chủ: gắn nó chỉ đọc vào container và thay đường dẫn bằng chỗ container thấy.
      if [ $# -eq 3 ]; then
        if [ ! -d "$3" ]; then echo "siemctl: không có thư mục $3" >&2; exit 1; fi
        src=$(cd -- "$3" && pwd -P)
        exec "$here/compose.sh" "$dir" --progress quiet run --rm -T -v "$src:/import:ro" siemctl content import /import
      fi ;;
    "lookup load")
      # Cùng lý do: tệp CSV nằm trên máy chủ. "lookup load <tên> <tệp> [cờ…]" đưa tệp qua stdin và thay đường dẫn bằng "-".
      if [ $# -ge 4 ] && [ "$4" != - ]; then
        if [ ! -r "$4" ]; then echo "siemctl: không đọc được $4" >&2; exit 1; fi
        cat -- "$4" | "$here/compose.sh" "$dir" --progress quiet run --rm -T siemctl "$1" "$2" "$3" - "${@:5}"
        exit
      fi ;;
  esac
  exec "$here/compose.sh" "$dir" --progress quiet run --rm siemctl "$@"
fi

if [ ! -x "$dir/bin/siemctl" ]; then
  echo "siemctl: chưa có $dir/bin/siemctl; chạy up.sh (hay make single-upgrade) một lần để lấy nó ra từ image" >&2
  exit 1
fi
while read -r name; do unset "$name"; done < <(compgen -e | grep -E '^(SIEM|SINGLE|COMPOSE)_' || true)
# load <tệp>: đưa từng dòng TÊN=giá trị vào môi trường, không qua bộ đọc của shell: mật khẩu có thể có ký tự đặc biệt.
load() {
  local line
  while IFS= read -r line || [ -n "$line" ]; do
    case $line in '' | '#'*) ;; *) export "${line?}" ;; esac
  done <"$1"
}
load "$dir/secrets.env"
if [ -r "$dir/recovery.env" ]; then load "$dir/recovery.env"; fi
export SINGLE_VERIFY_FILE=$here/verify.compose.yaml
if [ -r "$here/image.env" ]; then load "$here/image.env"; fi
if [ -r "$dir/pgbackrest.conf" ]; then
  SINGLE_PGBACKREST_CONF=$(cat "$dir/pgbackrest.conf")
  export SINGLE_PGBACKREST_CONF
fi
# -config đứng ngay sau tên lệnh con; người gõ tự nêu một cái khác thì cái sau thắng.
sub=$1 action=$2
shift 2
exec "$dir/bin/siemctl" "$sub" "$action" -config "$dir/siem.yaml" "$@"
