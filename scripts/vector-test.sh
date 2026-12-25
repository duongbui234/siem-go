#!/usr/bin/env bash
# Kiểm deploy/single/vector.yaml trong đúng image mà bản cài dùng, không gửi đi đâu:
#
#   1. `vector validate` với đúng cờ của compose.yaml. `vector test` không dựng nguồn và sink, nên một địa chỉ
#      hay một khoá sai vẫn qua được nó.
#   2. `vector test`: phần đổi dòng. Ca thử ở scripts/testdata/vector-test.yaml.
#   3. Đúng câu lệnh journalctl mà Vector gọi có đọc được phần của lần bật máy trước không. Cần journald của
#      máy có ít nhất hai lần bật; không có (như trên CI) thì nói là chưa kiểm.
set -euo pipefail

root="$(git rev-parse --show-toplevel)"
cd "$root"
docker info >/dev/null 2>&1 || { echo "KHÔNG CHẠY: không nối được Docker" >&2; exit 1; }
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
docker compose -f deploy/single/compose.yaml --profile hang-ngay config --format json >"$work/compose.json"
image=$(jq -r .services.vector.image "$work/compose.json")
# Cờ điền biến môi trường lấy từ chính compose.yaml: bỏ nó ở đó thì bài này phải đỏ.
flags=$(jq -r '.services.vector.command[] | select(endswith("env-var-interpolation"))' "$work/compose.json")
for t in laptop_token laptop_ssh_token; do echo thu >"$work/$t"; done
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=thu -keyout /dev/null -out "$work/ca.crt" 2>/dev/null
opts=(--rm --network none --tmpfs /var/lib/vector -e INGEST_URL=https://127.0.0.1:1/ingest -e JOURNAL_EXCLUDE=
  -v "$root/deploy/single/vector.yaml:/etc/vector/vector.yaml:ro" -v "$work:/run/secrets:ro"
  -v "$work/ca.crt:/etc/siem-go/certs/ca.crt:ro" -v "$root/scripts/testdata/vector-test.yaml:/thu.yaml:ro")
docker run "${opts[@]}" "$image" ${flags:+"$flags"} validate --skip-healthchecks /etc/vector/vector.yaml
# Ca thử khai hai unit không thu; các ca khác không mang hai tên đó nên không đổi.
docker run "${opts[@]}" -e 'JOURNAL_EXCLUDE=on-ao.service khac.service' "$image" ${flags:+"$flags"} test /etc/vector/vector.yaml /thu.yaml

previous=$(journalctl --boot=-1 --lines=1 --output=json --no-pager 2>/dev/null | jq -r ._BOOT_ID || true)
if [ -z "$previous" ] || [ ! -d /var/log/journal ]; then
  echo "KHÔNG KIỂM ĐƯỢC: journald của máy này chỉ có một lần bật, nên chưa biết phần của lần trước có được đọc không"
  exit 0
fi
# Bản giả của journalctl ghi lại tham số Vector đưa cho nó, rồi chạy bản thật.
cat >"$work/journalctl" <<'SH'
#!/bin/sh
case "$*" in *--follow*) echo "$@" >/tmp/args ;; esac
exec /usr/bin/journalctl "$@"
SH
chmod 0755 "$work/journalctl"
journalctl --boot=-1 --lines=5 --output=json --no-pager >"$work/last" # ra tệp: head đóng ống sớm là mã 141
cursor=$(head -n 1 "$work/last" | jq -r .__CURSOR)
journal=(-v /var/log/journal:/var/log/journal:ro -v /etc/machine-id:/etc/machine-id:ro -v "$work/journalctl:/usr/local/bin/journalctl:ro")
args=$(docker run "${opts[@]}" "${journal[@]}" -e VECTOR_LOG=off --entrypoint sh "$image" -c \
  "vector $flags --config /etc/vector/vector.yaml >/dev/null 2>&1 & for i in \$(seq 100); do [ -s /tmp/args ] && break; sleep 0.1; done; cat /tmp/args")
[ -n "$args" ] || { echo "vector-test: Vector không gọi journalctl" >&2; exit 1; }
# Lần đầu Vector hỏi --since=now; từ lần sau nó đưa con trỏ đã lưu. Thay đúng chỗ đó, dừng sau dòng đầu.
args=${args/--since=now/--after-cursor=$cursor}
docker run "${opts[@]}" "${journal[@]}" --entrypoint sh "$image" -c 'timeout 5 journalctl "$@" | head -n 1' _ $args >"$work/first" 2>/dev/null || true
if [ "$(jq -r ._BOOT_ID "$work/first" 2>/dev/null)" != "$previous" ]; then
  echo "vector-test: Vector bỏ qua phần của lần bật máy trước; nó gọi: journalctl $args" >&2
  exit 1
fi
echo "Vector đọc tiếp được phần journald của lần bật máy trước"
