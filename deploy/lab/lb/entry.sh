#!/bin/sh
# PID 1 của container giữ không gian mạng. ROLE chọn việc nó làm:
#   none   chỉ đứng đó để địa chỉ và card mạng còn (chưa có địa chỉ ảo)
set -eu
case $ROLE in
  none)
    # Nhân không giao SIGTERM cho PID 1 nào không tự bắt nó, nên phải có trap: thiếu thì mỗi lần dừng là chờ hết hạn rồi
    # bị giết. sleep chạy nền vì sh chỉ xử lý trap khi không đứng trong một lệnh.
    trap 'exit 0' TERM INT
    sleep infinity &
    wait ;;
  *) echo "ROLE=$ROLE: want none" >&2; exit 2 ;;
esac
