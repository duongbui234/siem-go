#!/usr/bin/env bash
# Bài thử của bản cài hằng ngày (LLD 05 mục 3.8): journald thật của máy này qua Vector vào siem-go, dừng
# siem-go rồi bật lại, lên bản mới, và một bản mới có migrate hỏng.
#
#   scripts/single-daily-check.sh          # hoặc make single-daily-check; khoảng 5 phút
#
# Mọi thứ của bài nằm trong dự án Compose, image, volume, dải mạng và cổng (cộng 20000) riêng, rồi bị xoá ở
# mọi đường thoát; không đụng lab hay bản cài thật, không cần sudo. Bài ghi vài trăm dòng mang một nhãn ngẫu
# nhiên vào journald của máy: chúng ở lại đó tới khi journald tự dọn. Trong lúc chạy, log thật của máy cũng
# chảy vào kho tạm, và bị xoá cùng nó.
#
# Cây mã được chép ra một repo tạm có origin riêng, nên bước kiểm "cây sạch, đúng origin/main" của
# single-upgrade.sh chạy thật mà không cần push gì.
set -euo pipefail

root="$(git rev-parse --show-toplevel)"
export SINGLE_PROJECT=siem-go-daily-check SINGLE_NET=10.91.86 SINGLE_PORT_OFFSET=20000
admin=127.0.0.1:29465
stop_seconds=${STOP_SECONDS:-120}

skip() { echo "KHÔNG CHẠY: $1" >&2; exit 1; }
docker info >/dev/null 2>&1 || skip "không nối được Docker"
[ -d /var/log/journal ] || skip "journald của máy này không ghi xuống /var/log/journal"
exec 9>"/tmp/$SINGLE_PROJECT.lock"
flock -n 9 || skip "một lượt khác đang chạy trên máy này"

# Thư mục của một lượt bị giết giữa chừng. Dùng glob, không dùng find: find thoát 1 khi một thư mục của chương
# trình khác trong /tmp biến mất lúc nó đang đọc, và set -e dừng luôn cả bài.
for old in "/tmp/$SINGLE_PROJECT".??????; do
  if [ -d "$old" ] && [ ! -L "$old" ] && [ -O "$old" ]; then rm -rf "$old"; fi
done
work=$(mktemp -d "/tmp/$SINGLE_PROJECT.XXXXXX")
dir=$work/cai src=$work/src
tag="siem-thu-$(openssl rand -hex 6)"
versions=()
fail=0
ok()  { printf 'ok    %s\n' "$1"; }
bad() { printf 'HỎNG  %s: %s\n' "$1" "$2" >&2; fail=1; }
die() { bad "$1" "$2"; exit 1; }
compose() { "$dir/current/single/compose.sh" "$dir" "$@"; }

# clean xoá đúng những gì mang nhãn dự án của bài, cùng image của các phiên bản bài đã dựng.
clean() {
  local label=label=com.docker.compose.project=$SINGLE_PROJECT ids v
  ids=$(docker ps --all --quiet --filter "$label");   [ -z "$ids" ] || docker rm --force --volumes $ids >/dev/null
  ids=$(docker volume ls --quiet --filter "$label");  [ -z "$ids" ] || docker volume rm $ids >/dev/null
  ids=$(docker network ls --quiet --filter "$label"); [ -z "$ids" ] || docker network rm $ids >/dev/null
  for v in ${versions[@]+"${versions[@]}"}; do docker image rm "siem-go:$v" "siem-go-loggen:$v" >/dev/null 2>&1 || true; done
}
finish() {
  local rc=$?
  trap - EXIT
  trap '' INT TERM
  set +e
  if [ "$rc" -ne 0 ] && [ -e "$dir/current" ]; then
    compose ps --all >&2
    compose logs --tail 40 siem-go vector >&2
  fi
  clean
  rm -rf "$work"
  [ "$rc" -eq 0 ] && echo "single-daily-check: đạt, đã dọn sạch" || echo "single-daily-check: HỎNG (mã $rc), đã dọn" >&2
  exit "$rc"
}
trap finish EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
clean

# release <thông điệp>: commit mọi thứ đang có trong repo tạm, push, và nhớ phiên bản để dọn image.
release() {
  git -C "$src" add -A
  git -C "$src" commit --quiet --allow-empty -m "$1"
  git -C "$src" push --quiet origin main
  versions+=("$(git -C "$src" describe --tags --always)")
}
upgrade() { (cd "$src" && scripts/single-upgrade.sh "$dir"); }
running() { docker inspect "$(compose ps --quiet siem-go)" --format '{{.Id}} {{.Config.Image}} {{.State.Status}}'; }
ready() { curl -fsS --max-time 3 "http://$admin/readyz" >/dev/null 2>&1; }
store() { compose exec -T clickhouse sh -c 'clickhouse-client --user "$CLICKHOUSE_USER" --password "$(cat /run/secrets/password)" -q "$1"' _ "$1"; }
# write <từ> <tới>: ghi các dòng đánh số vào journald.
write() { for i in $(seq "$1" "$2"); do logger -t "$tag" "$tag dong $i"; done; }
# arrived <số>: chờ tới 90 giây cho ngần ấy dòng khác nhau của bài nằm trong kho, rồi in "khác-nhau tổng".
arrived() {
  local got=
  for _ in $(seq 45); do
    got=$(store "SELECT uniqExact(raw_data), count() FROM siem.events WHERE position(raw_data, '$tag dong ') > 0" | tr '\t' ' ')
    [ "${got%% *}" = "$1" ] && break
    sleep 2
  done
  echo "$got"
}

git init --quiet --initial-branch=main "$src"
git init --quiet --bare "$work/origin.git"
git -C "$src" config user.name kiem && git -C "$src" config user.email kiem@example.invalid && git -C "$src" config commit.gpgsign false
git -C "$src" remote add origin "$work/origin.git"
(cd "$root" && git ls-files -co --exclude-standard -z | while IFS= read -r -d '' f; do [ ! -e "$f" ] || printf '%s\0' "$f"; done \
  | rsync -a --from0 --files-from=- . "$src/")
release "bản một"

# Không tải GeoIP: bài không được gọi ra Internet.
"$src/deploy/single/setup.sh" --no-geoip-download --hang-ngay "$dir" >/dev/null

# --- Cây bẩn, hay chưa push, thì từ chối -----------------------------------------
touch "$src/ban"
said=$(upgrade 2>&1) && bad "cây bẩn" "vẫn lên bản mới" || { [[ $said == *"chưa commit"* ]] && ok "cây bẩn thì từ chối" || bad "cây bẩn" "$said"; }
rm "$src/ban"
git -C "$src" commit --quiet --allow-empty -m "chưa push"
said=$(upgrade 2>&1) && bad "chưa push" "vẫn lên bản mới" || { [[ $said == *"origin/main"* ]] && ok "chưa push thì từ chối" || bad "chưa push" "$said"; }
[ ! -e "$dir/current" ] && ok "bị từ chối thì chưa tạo gì" || bad "current" "đã có"
release "bản hai"

# --- Lần đầu ------------------------------------------------------------------
start=$SECONDS
upgrade >"$work/up.log" 2>&1 || { cat "$work/up.log" >&2; die "đưa lên lần đầu" "single-upgrade.sh hỏng"; }
ok "đưa lên lần đầu sau $((SECONDS - start)) giây"
[ "$(compose ps --quiet | wc -l)" -eq 6 ] && ok "sáu container đang chạy" || bad "container" "$(compose ps --services | paste -sd' ')"
[ "$(stat -c %a "$dir/tokens.env")" = 600 ] && ok "tokens.env là 0600" || bad "tokens.env" "quyền sai"
leaked=$(while IFS='=' read -r name value; do docker inspect $(compose ps --quiet) | grep -qF -- "$value" && echo "$name"; done <"$dir/tokens.env" || true)
[ -z "$leaked" ] && ok "token không có trong docker inspect" || bad "token trong docker inspect" "$leaked"
grep -q '^SINGLE_SMOKE_TOKEN=sgo_' "$dir/tokens.env" && ok "sự kiện thử bật từ lần đầu" || bad "tokens.env" "không có token của smoke"

# --- journald thật tới kho -------------------------------------------------------
write 1 50
got=$(arrived 50)
[ "$got" = "50 50" ] && ok "50 dòng journald tới kho, không trùng dòng nào" || die "journald" "kho có '$got', muốn '50 50'"
printf 'mot mat khau du dai cho bai thu\n' | compose run --rm -T siemctl user create tim-1 -role analyst -password-stdin >/dev/null 2>"$work/user.log" \
  || die "tạo người tìm" "$(cat "$work/user.log")"
compose run --rm -T siemctl apikey create script-tim -user tim-1 -perm events.search -expires-in 1h >"$work/key" 2>"$work/apikey.log" \
  || die "tạo khoá tìm" "$(cat "$work/apikey.log")"
SIEM_API_KEY=$(cat "$work/key") "$dir/siemctl" query -from -1h '* | stats count by source_id' >"$work/q" 2>&1 || true
grep -q gia-lap "$work/q" && grep -q laptop "$work/q" && ok "siemctl query thấy cả laptop lẫn gia-lap" || bad "siemctl query" "$(cat "$work/q")"

# --- Dừng siem-go, Vector chờ ------------------------------------------------------
compose stop siem-go >/dev/null 2>&1
echo "      dừng siem-go $stop_seconds giây, trong lúc đó ghi 200 dòng"
write 51 150
sleep "$stop_seconds"
write 151 250
compose start siem-go >/dev/null 2>&1
got=$(arrived 250)
kept=$(journalctl -t "$tag" -o cat --no-pager | wc -l)
[ "$got" = "250 250" ] && [ "$kept" = 250 ] && ok "bật lại: kho có đủ 250 dòng, journald có $kept, không trùng" || bad "sau khi dừng" "kho '$got', journald $kept"
own=$(store "SELECT count() FROM siem.events WHERE match(raw_data, '\"unit\":\"(docker|containerd|siem-go)\\.service\"')")
[ "$own" = 0 ] && ok "không dòng nào của Docker hay của chính siem-go" || bad "vòng lặp" "$own dòng của Docker, containerd hay siem-go"

# --- Tắt và bật như systemd ---------------------------------------------------------
# verify in ra khoá lạ, tệp chạy thiếu, và unit không có; không cần root. Cảnh báo về unit khác thì bỏ qua.
said=$(systemd-analyze verify "$dir/siem-go.service" 2>&1 | grep siem-go || true)
[ -z "$said" ] && ok "systemd nhận siem-go.service" || bad "siem-go.service" "$said"
stop=$(sed -n 's/^ExecStop=//p' "$dir/siem-go.service") up=$(sed -n 's/^ExecStart=//p' "$dir/siem-go.service")
# systemd đưa cho lệnh của nó gần như không biến môi trường nào, khác với shell đang chạy bài này.
bare=(env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin)
start=$SECONDS
"${bare[@]}" $stop >/dev/null 2>&1
code=$(docker inspect "$(compose ps --all --quiet siem-go)" --format '{{.State.ExitCode}}')
[ "$code" = 0 ] && ok "ExecStop: cả bản cài dừng sau $((SECONDS - start)) giây, siem-go thoát 0" || bad "ExecStop" "siem-go thoát $code"
write 251 300
"${bare[@]}" $up >/dev/null 2>&1
got=$(arrived 300)
[ "$got" = "300 300" ] && ok "ExecStart: dòng ghi lúc cả bản cài tắt vẫn tới đủ" || bad "ExecStart" "kho '$got', muốn '300 300'"

# --- Lên bản mới --------------------------------------------------------------------
release "bản ba"
upgrade >"$work/up.log" 2>&1 || { cat "$work/up.log" >&2; die "lên bản mới" "single-upgrade.sh hỏng"; }
new=${versions[-1]}
[[ $(running) == *" siem-go:$new running" ]] && [ "$(readlink "$dir/current")" = "releases/$new" ] \
  && ok "lên bản mới: đang chạy siem-go:$new" || bad "lên bản mới" "$(running)"
[ "$(arrived 300)" = "300 300" ] && ok "dữ liệu cũ còn nguyên" || bad "dữ liệu cũ" "$(arrived 300)"

# --- migrate hỏng ---------------------------------------------------------------------
before=$(running)
printf -- '-- +goose Up\nSELECT chu_nay_khong_co();\n' >"$src/migrations/postgres/siem/09999_hong.sql"
release "bản hỏng"
if upgrade >"$work/up.log" 2>&1; then bad "migrate hỏng" "single-upgrade.sh vẫn thoát 0"; else ok "migrate hỏng thì single-upgrade.sh thoát khác 0"; fi
[ "$(running)" = "$before" ] && [ "$(readlink "$dir/current")" = "releases/$new" ] && ready \
  && ok "bản cũ vẫn chạy, đúng container cũ, và current không đổi" || bad "sau migrate hỏng" "$(running); current $(readlink "$dir/current")"

exit "$fail"
