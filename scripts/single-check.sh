#!/usr/bin/env bash
# Bài thử của kiểu một máy trên container thật (LLD 05 mục 3.8, 9): dựng, tạo nguồn, gửi, tìm thấy, tắt
# êm, `down`, `up`, dữ liệu vẫn còn. Cùng lượt đó kiểm những thứ chỉ thấy được khi đang chạy: bí mật không
# nằm trong `docker inspect`, tiến trình là uid 65532, Kafka fsync mọi topic, cổng chỉ mở ở loopback trừ web đã khai cho máy khác.
#
# Rồi đi trọn đường của người vận hành với chỗ lưu ngoài máy (mục 3.10 tới 3.16), trên một SeaweedFS riêng: storage.sh, lên lại, sao lưu,
# xuất, in phiếu, khôi phục thử.
#
#   scripts/single-check.sh          # hoặc make single-check; 2 tới 4 phút, cần Docker, khoảng 3 GB RAM và 8 GB đĩa trống
#
# Web của bản thử mở qua TLS (setup.sh --ip), nên trong lúc chạy cổng 18087 nghe trên mọi địa chỉ của máy.
#
# Chạy được khi lab và bản cài thật đang chạy: dự án Compose, image, volume, dải mạng và cổng (cộng 10000)
# đều riêng. Mọi thứ nó tạo mang tên siem-go-single-check, và nó chỉ xoá theo đúng tên đó, ở mọi đường thoát.
# Bị kill -9 thì phần sót lại được dọn ở lượt sau, trước khi dựng. Mỗi lúc một lượt trên cả máy.
#
# Mã thoát khác 0 khi một kiểm hỏng, hay khi không chạy được (in "KHÔNG CHẠY").
set -euo pipefail

root="$(git rev-parse --show-toplevel)"
export SINGLE_PROJECT=siem-go-single-check SINGLE_IMAGE=siem-go:single-check
export SINGLE_NET=10.91.85 SINGLE_PORT_OFFSET=10000
ingest=127.0.0.1:18445 api=127.0.0.1:18087 admin=127.0.0.1:19465

skip() { echo "KHÔNG CHẠY: $1" >&2; exit 1; }
docker info >/dev/null 2>&1 || skip "không nối được Docker"
# Khoá và thư mục tạm ở /tmp, không theo TMPDIR: dự án Compose là của cả máy, nên hai lượt có TMPDIR khác
# nhau vẫn phải thấy nhau.
exec 9>"/tmp/$SINGLE_PROJECT.lock"
flock -n 9 || skip "một lượt single-check khác đang chạy trên máy này"

# Đang giữ khoá, nên thư mục tạm nào mang tên này cũng là của một lượt đã bị kill -9; trong đó có mật khẩu.
# Dùng glob, không dùng find: find thoát 1 khi một thư mục của chương trình khác trong /tmp biến mất lúc nó
# đang đọc, và set -e dừng luôn cả bài.
for old in "/tmp/$SINGLE_PROJECT".??????; do
  if [ -d "$old" ] && [ ! -L "$old" ] && [ -O "$old" ]; then rm -rf "$old"; fi
done
work=$(mktemp -d "/tmp/$SINGLE_PROJECT.XXXXXX")
dir=$work/cai # thư mục cài
fail=0
ok()  { printf 'ok    %s\n' "$1"; }
bad() { printf 'HỎNG  %s: %s\n' "$1" "$2" >&2; fail=1; }
die() { bad "$1" "$2"; exit 1; }
compose() { "$root/deploy/single/compose.sh" "$dir" "$@"; }

# clean xoá image của bài và mọi container, volume, mạng mang nhãn của dự án thử, rồi đếm lại; trả 1 và nói
# ra khi còn sót. Tìm theo nhãn chứ không qua compose.yaml, nên vẫn dọn được khi hỏng trước lúc có thư mục
# cài, và không bao giờ chạm dự án khác.
clean() {
  local label=label=com.docker.compose.project=$SINGLE_PROJECT ids left
  # Chỗ khôi phục thử có dự án Compose riêng, và siemctl tự dọn nó. Chỉ còn lại khi bài chết giữa lúc siemctl đang chạy.
  if [ -r "$dir/siem.yaml" ]; then
    SINGLE_PGBACKREST_CONF=x VERIFY_CLICKHOUSE_PASSWORD=x docker compose --progress quiet -f "$root/deploy/single/verify.compose.yaml" \
      --project-name "siem-go-verify-$(sed -n 's/^  id: //p' "$dir/siem.yaml" | cut -c1-8)" --profile '*' down --volumes || true
  fi
  ids=$(docker ps --all --quiet --filter "$label");      [ -z "$ids" ] || docker rm --force --volumes $ids >/dev/null
  ids=$(docker volume ls --quiet --filter "$label");     [ -z "$ids" ] || docker volume rm $ids >/dev/null
  ids=$(docker network ls --quiet --filter "$label");    [ -z "$ids" ] || docker network rm $ids >/dev/null
  ids=$(docker images --quiet "$SINGLE_IMAGE");          [ -z "$ids" ] || docker image rm "$SINGLE_IMAGE" >/dev/null
  left=$(docker ps --all --quiet --filter "$label"; docker volume ls --quiet --filter "$label"
    docker network ls --quiet --filter "$label"; docker images --quiet "$SINGLE_IMAGE")
  [ -z "$left" ] || { echo "single-check: còn sót, chưa xoá được: $(paste -sd' ' <<<"$left")" >&2; return 1; }
}
# finish chạy ở mọi đường thoát: in log khi hỏng, rồi dọn. Dọn không sạch cũng là hỏng. Bỏ qua Ctrl+C trong
# lúc dọn, để bấm hai lần không bỏ lại container đang chạy.
finish() {
  local rc=$? cleaned="đã dọn sạch"
  trap - EXIT
  trap '' INT TERM
  set +e
  if [ "$rc" -ne 0 ] && [ -e "$dir/compose.env" ]; then
    echo "--- trạng thái và log khi hỏng" >&2
    compose ps --all >&2
    compose logs --tail 60 >&2
  fi
  clean || { cleaned="CHƯA dọn sạch"; [ "$rc" -ne 0 ] || rc=1; }
  rm -rf "$work"
  if [ "$rc" -eq 0 ]; then echo "single-check: đạt, $cleaned"; else echo "single-check: HỎNG (mã $rc), $cleaned" >&2; fi
  exit "$rc"
}
trap finish EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
clean

# --- Image -------------------------------------------------------------------
version=$(git -C "$root" describe --tags --always --dirty)
make -C "$root" --no-print-directory image image-postgres IMAGE="$SINGLE_IMAGE" >"$work/build.log" 2>&1 || {
  tail -n 40 "$work/build.log" >&2
  die "dựng image" "xem log ở trên"
}
user=$(docker image inspect "$SINGLE_IMAGE" --format '{{.Config.User}}')
[ "$user" = 65532:65532 ] && ok "image khai uid $user" || bad "uid của image" "thấy '$user', muốn 65532:65532"

# --- Bước cài đặt chạy lại được --------------------------------------------------
# Địa chỉ của máy chủ nhìn từ container: chỗ lưu giả ở cuối bài nghe ở đó, và chứng chỉ của nó do CA của bản cài ký. CA
# chỉ ký được cho địa chỉ đã khai (T-64), nên khai luôn lúc cài; web vì thế chạy TLS.
gateway=$(docker network inspect bridge --format '{{(index .IPAM.Config 0).Gateway}}')
# Không tải GeoIP: bài không được gọi ra Internet.
"$root/deploy/single/setup.sh" --no-geoip-download --ip "$gateway" "$dir" >/dev/null
sums() { (cd "$dir" && find . -type f -exec sha256sum {} + | sort -k2); }
before=$(sums)
"$root/deploy/single/setup.sh" "$dir" >/dev/null
[ "$before" = "$(sums)" ] && ok "chạy lại setup.sh không đổi tệp nào" || bad "chạy lại setup.sh" "có tệp bị đổi"
for f in secrets.env certs/ca.key certs/ingest.key; do
  mode=$(stat -c %a "$dir/$f")
  [ "$mode" = 600 ] && ok "$f là 0600" || bad "quyền của $f" "thấy $mode"
done

# --- Dựng ----------------------------------------------------------------------
# Các phần dưới đếm đúng từng sự kiện, nên tắt sự kiện thử; phần cuối bật nó lại.
(umask 077 && echo SINGLE_SMOKE_TOKEN= >"$dir/tokens.env")
# Shell đang giữ biến của `make lab-env` là ca hay gặp nhất khi dựng bản thật: chúng không được lọt vào.
start=$SECONDS
SIEM_PASSWORD_SIEM_APP=lab-only-postgres SIEM_INSTALL_KEY=1ab01ab01ab01ab01ab01ab01ab01ab01ab01ab01ab01ab01ab01ab01ab01ab0 \
  "$root/deploy/single/up.sh" "$dir" >"$work/up.log" 2>&1 || { cat "$work/up.log" >&2; die "dựng lần đầu" "up.sh hỏng"; }
ok "dựng xong sau $((SECONDS - start)) giây"
# Ghi ra tệp rồi mới tìm: `grep -q` thoát ngay ở dòng khớp, curl đang ghi dở thì lỗi, và pipefail biến một
# lần khớp thành hỏng, lúc có lúc không.
curl -fsS --max-time 5 "http://$admin/metrics" >"$work/metrics" || die "/metrics" "cổng quản trị không trả lời"
grep -qF "siem_build_info{target=\"all\",version=\"$version\"} 1" "$work/metrics" \
  && ok "siem_build_info mang $version" || bad "phiên bản đang chạy" "không thấy $version ở /metrics"

# --- Những thứ chỉ thấy khi đang chạy ------------------------------------------------
pid=$(docker inspect "$(compose ps --quiet siem-go)" --format '{{.State.Pid}}')
uid=$(awk '$1 == "Uid:" { print $2, $3, $4, $5 }' "/proc/$pid/status")
[ "$uid" = "65532 65532 65532 65532" ] && ok "tiến trình siem-go chạy bằng uid 65532" || bad "uid của tiến trình" "thấy '$uid'"

# siemctl chỉ sống vài giây mỗi lần gọi, mà nó cầm mật khẩu quản trị: tạo sẵn một container của nó, không
# chạy, để cùng được soi.
compose create siemctl >/dev/null 2>&1 || bad "container siemctl" "không tạo được"
mapfile -t containers < <(docker ps --all --quiet --filter "label=com.docker.compose.project=$SINGLE_PROJECT")
[ "${#containers[@]}" -eq 5 ] || bad "số container" "thấy ${#containers[@]}, muốn 5"
docker inspect "${containers[@]}" >"$work/inspect.json"
leaked=0
while IFS='=' read -r name value; do
  case "$name" in '' | '#'*) continue ;; esac
  if grep -qF -- "$value" "$work/inspect.json"; then bad "bí mật trong docker inspect" "$name"; leaked=1; fi
done <"$dir/secrets.env"
if grep -qF -- "$(sed -n 2p "$dir/certs/ingest.key")" "$work/inspect.json"; then bad "bí mật trong docker inspect" "ingest.key"; leaked=1; fi
[ "$leaked" -eq 0 ] && ok "không bí mật nào trong docker inspect của năm container"
docker rm "$(compose --profile cong-cu ps --all --quiet siemctl)" >/dev/null

# siem-go nghe thẳng ở mạng của máy chủ nên Docker không biết cổng của nó: hỏi nhân. Lúc cài đã khai --ip, nên đúng
# cổng web nghe mọi địa chỉ, ba cổng còn lại thì không. LC_ALL=C để thứ tự không đổi theo ngôn ngữ của máy.
heard=$(for port in "${ingest##*:}" 16515 "${api##*:}" "${admin##*:}"; do ss -ltnH "sport = :$port" | awk '{ print $4 }'; done | LC_ALL=C sort | paste -sd' ')
[ "$heard" = "*:18087 127.0.0.1:16515 127.0.0.1:18445 127.0.0.1:19465" ] \
  && ok "web nghe mọi địa chỉ, ba cổng còn lại của siem-go chỉ ở 127.0.0.1" || bad "cổng của siem-go" "thấy '$heard'"
ports=$(jq -r '.[].NetworkSettings.Ports // {} | to_entries[] | .value // [] | .[] | .HostIp' "$work/inspect.json" | sort -u)
[ "$ports" = 127.0.0.1 ] && ok "cổng Docker mở chỉ ở 127.0.0.1" || bad "địa chỉ nghe" "thấy '$ports'"

unnamed=$(jq -r '.[].Mounts[] | select(.Type == "volume") | .Name' "$work/inspect.json" | grep -v "^${SINGLE_PROJECT}_" || true)
[ -z "$unnamed" ] && ok "mọi volume đều có tên, down không để sót cái nào" || bad "volume không tên" "$(paste -sd' ' <<<"$unnamed")"

conns=$(compose exec -T postgres psql -U siem_admin -d siem -tAc 'SHOW max_connections')
[ "$conns" -ge 40 ] && ok "PostgreSQL cho $conns kết nối, ba pool của siem-go cần tối đa 25" || bad "max_connections" "$conns là quá ít"

# --- Nguồn, gửi, tìm ---------------------------------------------------------------
siemctl() { compose run --rm -T siemctl "$@"; }
siemctl source create may-thu -parser sshd -tz Asia/Ho_Chi_Minh 2>/dev/null
siemctl token create may-thu 2>/dev/null >"$work/token" # token ra stdout, lời báo ra stderr
[ -s "$work/token" ] || die "tạo token" "siemctl không in ra token"
# Lệnh siemctl mà người vận hành gõ: phần lớn chạy trong container, `backup run` chạy trên máy chủ bằng binary lấy từ image. Chưa
# khai chỗ sao lưu nên lệnh sau phải từ chối, và nói vì sao.
"$dir/siemctl" retention show >/dev/null 2>"$work/show.log" || bad "retention show" "$(cat "$work/show.log")"
"$dir/siemctl" source list 2>/dev/null | grep -q may-thu && ok "siemctl của bản cài chạy được" || bad "siemctl" "source list không thấy nguồn vừa tạo"
said=$("$dir/siemctl" backup status 2>&1) || true
grep -q 'chưa bật sao lưu' <<<"$said" && ok "backup status nói chưa bật sao lưu" || bad "backup status" "$said"
# Lệnh đổi trạng thái chạy trong container phải ghi vào sổ kiểm toán tên người gõ trên máy chủ, không phải tài khoản của
# container (distroless chạy bằng uid 65532, nên rơi về đó là mất hẳn câu "ai làm").
who=${SUDO_USER:-$(id -un)}
said=$("$dir/siemctl" audit list 2>/dev/null) || true
grep -F "cli:$who " <<<"$said" | grep -q 'source.create' && ok "sổ kiểm toán ghi đúng người gõ lệnh" || bad "người trong sổ kiểm toán" "không thấy dòng source.create của cli:$who: $said"
# verify so chuỗi trong PostgreSQL với bản sao mà jobs chép vào kho, nên bài chờ việc chép đuổi kịp: được vậy thì siemctl
# của bản cài đọc được kho và đường jobs, Kafka, event-sink thông.
copied=
for _ in $(seq 30); do
  if "$dir/siemctl" audit verify >"$work/verify.log" 2>&1 && grep -q 'bản sao ngoài khớp tới dòng [0-9.]*, 0 dòng đang chờ xuất' "$work/verify.log"; then
    copied=1
    break
  fi
  sleep 3
done
[ -n "$copied" ] && ok "chuỗi kiểm toán còn nguyên và khớp bản sao ngoài" || bad "audit verify" "$(cat "$work/verify.log")"
said=$("$dir/siemctl" backup run 2>&1) && bad "backup run" "chạy khi chưa có chỗ sao lưu" || {
  grep -q 'archive_mode is off' <<<"$said" && ok "backup run từ chối khi chưa có chỗ sao lưu" || bad "backup run" "$said"; }
for _ in $(seq 30); do
  if curl -fsS --max-time 2 "http://$admin/readyz" >"$work/ready" 2>/dev/null; then break; fi
  sleep 1
done
grep -q '"status":"ready"' "$work/ready" && ok "có nguồn đầu tiên thì /readyz 200" || die "/readyz" "chưa 200 sau 30 giây"

# bearer <token>: header xác thực cho curl đọc từ tệp, để token không nằm trên dòng lệnh mà `ps` thấy.
bearer() { printf 'Authorization: Bearer %s' "$1"; }
# send <mã lô>: gửi ba dòng sshd mang mã lô đó; thành công nghĩa là 200, tức Kafka đã fsync. Thử lại tới 20
# giây: token mới có hiệu lực trong 10 giây (T-31). Cùng mã lô và cùng thân nên gửi lại không sinh bản thứ hai.
send() {
  local now
  now=$(LC_ALL=C TZ=Asia/Ho_Chi_Minh date '+%b %e %T')
  for i in 1 2 3; do
    echo "$now may-thu sshd[$i]: Failed password for invalid user $1 from 203.0.113.$i port 4242 ssh2"
  done >"$work/lo"
  for _ in $(seq 10); do
    curl -fsS --max-time 20 --cacert "$dir/certs/ca.crt" -H @<(bearer "$(cat "$work/token")") -H "Idempotency-Key: $1" \
      --data-binary @"$work/lo" "https://$ingest/ingest" >/dev/null 2>"$work/curl.log" && return 0
    sleep 2
  done
  cat "$work/curl.log" >&2
  return 1
}
# found <mã lô> <số>: chờ tới 60 giây cho đúng ngần ấy sự kiện khác nhau của lô nằm trong kho.
found() {
  local got=
  for _ in $(seq 30); do
    got=$(SIEM_API_KEY=$(cat "$work/search-key") "$dir/siemctl" query -from -1h "user.name=$1 | stats count() as n" 2>"$work/query.log" | tail -n1) || true
    [ "$got" = "$2" ] && return 0
    sleep 2
  done
  echo "thấy '$got' sự kiện của $1, muốn $2" >&2
  cat "$work/query.log" >&2
  return 1
}
# Người tìm của bài, riêng khỏi truc-1 vì truc-1 bị khoá giữa bài. Khoá đi bằng môi trường, không nằm trên dòng lệnh.
printf 'mot mat khau du dai cho bai thu\n' | siemctl user create tim-1 -role analyst -password-stdin >/dev/null 2>"$work/user.log" \
  || die "tạo người tìm" "$(cat "$work/user.log")"
siemctl apikey create script-tim -user tim-1 -perm events.search -expires-in 1h >"$work/search-key" 2>"$work/apikey.log" \
  || die "tạo khoá tìm" "$(cat "$work/apikey.log")"
send lo-mot || die "gửi lần đầu" "cửa nhận không trả 200"
found lo-mot 3 && ok "gửi 3 dòng, tìm thấy 3" || die "tìm lần đầu" "không đủ sự kiện"

# alerts_code <token>: mã HTTP của GET /v1/alerts khi mang token đó.
alerts_code() { curl -s -o /dev/null -w '%{http_code}' --max-time 5 --cacert "$dir/certs/ca.crt" -H @<(bearer "$1") "https://$api/v1/alerts"; }
printf 'mot mat khau du dai cho bai thu\n' | siemctl user create truc-1 -role analyst -password-stdin >/dev/null 2>"$work/user.log" \
  || die "tạo người trực" "$(cat "$work/user.log")"
siemctl apikey create script-1 -user truc-1 -perm alerts.read -expires-in 1h >"$work/apikey" 2>"$work/apikey.log" \
  || die "tạo khoá API" "$(cat "$work/apikey.log")"
code=$(alerts_code "$(cat "$work/apikey")")
[ "$code" = 200 ] && ok "api trả 200 với khoá do siemctl tạo" || bad "api" "trả $code"
code=$(alerts_code lab-only-alert-api-token-0123456789)
[ "$code" = 401 ] && ok "token tĩnh cũ bị từ chối" || bad "token tĩnh cũ" "api trả $code, muốn 401"
"$dir/siemctl" user disable truc-1 >/dev/null 2>&1 || bad "user disable" "không khoá được người trực"
code=$(alerts_code "$(cat "$work/apikey")")
[ "$code" = 401 ] && ok "khoá người chủ thì khoá API ngừng ngay" || bad "khoá của người bị khoá" "api trả $code, muốn 401"

# --- Kafka fsync mọi topic -----------------------------------------------------------
# Hỏi giá trị CÓ HIỆU LỰC (--all) sau khi đã có nhóm đọc, để __consumer_offsets có mặt.
kafka() { compose exec -T kafka "/opt/kafka/bin/$1" --bootstrap-server localhost:9092 "${@:2}"; }
kafka kafka-topics.sh --list | sort >"$work/topics"
grep -qx __consumer_offsets "$work/topics" || bad "danh sách topic" "thiếu __consumer_offsets"
kafka kafka-configs.sh --describe --all --entity-type topics >"$work/configs"
while read -r topic; do
  flush=$(awk -v t="$topic" '/^All configs for topic / { inside = ($5 == t) } inside && $1 ~ /^flush\.messages=/ { print $1; exit }' "$work/configs")
  [ "$flush" = flush.messages=1 ] && ok "topic $topic được fsync từng lô" || bad "topic $topic" "'$flush', muốn flush.messages=1"
done <"$work/topics"
# topic_id in mã của events.norm: mã do Kafka sinh lúc tạo topic, nên đổi mã nghĩa là topic đã mất và được
# tạo lại, dù kho vẫn còn đủ sự kiện.
topic_id() { kafka kafka-topics.sh --describe --topic events.norm | sed -nE 's/.*TopicId: ([^[:space:]]+).*/\1/p'; }
id_before=$(topic_id)

# --- Đổi chứng chỉ khi đang chạy ------------------------------------------------
# Đi đúng đường người vận hành gõ (docs/van-hanh/cai-ca.md mục 6): xoá chứng chỉ lá rồi chạy lại setup.sh, không
# khởi động lại gì. Test của Go thử được việc đọc lại tệp; chỉ ở đây mới thấy tệp mới có vào tới trong container, và
# vai thật của PostgreSQL có ghi được hạn mới.

# sql <câu>: chạy một câu trên kho PostgreSQL của bản thử bằng tài khoản quản trị, in kết quả trần.
sql() { compose exec -T postgres psql -U siem_admin -d siem -qtAc "$1"; }
# served <cổng>: in số serial của chứng chỉ mà cổng đó chìa ra cho một kết nối mới, và không in gì khi bắt tay hỏng.
# Luôn trả 0: cửa syslog đòi chứng chỉ client nên openssl thoát khác 0 sau khi đã nhận được chứng chỉ máy chủ.
served() {
  { openssl s_client -connect "127.0.0.1:$1" -CAfile "$dir/certs/ca.crt" -verify_return_error </dev/null 2>/dev/null || true; } \
    | openssl x509 -noout -serial 2>/dev/null || true
}
# all_serve <serial>: cả ba cổng TLS (nhận HTTP, web và REST, syslog) đang chìa đúng chứng chỉ đó.
all_serve() {
  local port
  for port in 18445 18087 16515; do [ "$(served "$port")" = "$1" ] || return 1; done
}
old=$(openssl x509 -in "$dir/certs/ingest.crt" -noout -serial)
all_serve "$old" && ok "cả ba cổng TLS đang dùng chứng chỉ của bản cài" || die "chứng chỉ ban đầu" "có cổng chìa chứng chỉ khác"
booted=$(docker inspect "$(compose ps --quiet siem-go)" --format '{{.State.StartedAt}}')
rm "$dir/certs/ingest.crt"
"$root/deploy/single/setup.sh" "$dir" >"$work/renew.log" 2>&1 || die "cấp lại chứng chỉ" "$(cat "$work/renew.log")"
new=$(openssl x509 -in "$dir/certs/ingest.crt" -noout -serial)
[ "$new" != "$old" ] || die "cấp lại chứng chỉ" "setup.sh không cấp chứng chỉ mới"
start=$SECONDS
for _ in $(seq 45); do
  if all_serve "$new"; then break; fi
  sleep 2
done
all_serve "$new" && ok "cấp lại chứng chỉ: cả ba cổng đổi sau $((SECONDS - start)) giây" || die "đổi chứng chỉ" "sau 90 giây vẫn có cổng dùng bản cũ"
[ "$(docker inspect "$(compose ps --quiet siem-go)" --format '{{.State.StartedAt}}')" = "$booted" ] \
  && ok "không container nào phải khởi động lại để đổi chứng chỉ" || bad "đổi chứng chỉ" "siem-go đã khởi động lại"
# Mỗi phút tiến trình ghi hạn của chứng chỉ đang dùng một lần: chờ tới khi cả ba dòng mang hạn của bản mới.
end=$(date -u -d "$(openssl x509 -in "$dir/certs/ingest.crt" -noout -enddate | cut -d= -f2)" '+%F %T')
for _ in $(seq 50); do
  got=$(sql "SELECT string_agg(port, ' ' ORDER BY port) FROM siem.cert_status WHERE not_after = '$end+00' AND problem = ''")
  [ "$got" = "ingest_http syslog_tls web" ] && break
  sleep 2
done
[ "$got" = "ingest_http syslog_tls web" ] && ok "siem.cert_status mang hạn mới của cả ba cổng" || bad "siem.cert_status" "thấy '$got' mang hạn $end"
ran=$(sql "SELECT last_ok_at IS NOT NULL FROM siem.job_state WHERE job = 'certs'")
[ "$ran" = t ] && ok "việc certs của jobs chạy được bằng vai thật" || bad "việc certs" "chưa lượt nào thành công"

# --- Tắt êm ----------------------------------------------------------------------
app=$(compose ps --quiet siem-go)
start=$SECONDS
docker stop "$app" >/dev/null
code=$(docker inspect "$app" --format '{{.State.ExitCode}}')
last=$(compose logs --no-log-prefix --tail 1 siem-go)
if [ "$code" = 0 ] && [[ $last == *'"msg":"stopped"'* ]]; then
  ok "docker stop: thoát 0 sau $((SECONDS - start)) giây, dòng log cuối là stopped"
else
  bad "docker stop" "mã thoát $code, muốn 0 và dòng cuối là stopped"
fi

# --- down rồi up ----------------------------------------------------------------
compose down >/dev/null 2>&1
left=$(docker ps --all --quiet --filter "label=com.docker.compose.project=$SINGLE_PROJECT" | wc -l)
[ "$left" -eq 0 ] || bad "down" "còn $left container"
"$root/deploy/single/up.sh" "$dir" >"$work/up.log" 2>&1 || { cat "$work/up.log" >&2; die "dựng lần hai" "up.sh hỏng"; }
found lo-mot 3 && ok "sau down và up: 3 sự kiện cũ vẫn còn" || die "tìm sau khi dựng lại" "mất dữ liệu cũ"
[ -n "$id_before" ] && [ "$(topic_id)" = "$id_before" ] && ok "sau down và up: vẫn đúng topic cũ của Kafka" \
  || bad "dữ liệu Kafka" "events.norm là một topic mới: volume không giữ gì"
send lo-hai || die "gửi sau khi dựng lại" "token cũ không còn dùng được, hay cửa nhận hỏng"
found lo-hai 3 && ok "sau down và up: gửi tiếp bằng token cũ, tìm thấy" || die "tìm sau khi gửi tiếp" "không đủ sự kiện"

# --- Chỗ lưu ngoài máy ------------------------------------------------------------
# SeaweedFS đứng thay nhà cho thuê, ở địa chỉ mà cả máy chủ lẫn mọi container tới được, với khoá ngẫu nhiên: kiểu single từ chối các khoá
# công khai của lab.
s3=$gateway:18334
mkdir -p "$work/s3"
sed "s/lab-only-s3/$(openssl rand -hex 16)/" "$root/deploy/lab/seaweedfs/s3.json" >"$work/s3/s3.json"
chmod 0644 "$work/s3/s3.json" # chỉ sống trong thư mục 0700 của bài
# shellcheck source=certs.sh
. "$root/scripts/certs.sh"
certs_issue "$dir/certs" "$work/s3/s3" "/O=siem-go/CN=s3" serverAuth "IP:$gateway" >/dev/null
lab() { docker compose -f "$root/deploy/lab/compose.yaml" config --format json | jq -r ".services.seaweedfs.$1"; }
mapfile -t weed < <(lab 'command[]')
docker run --detach --name "$SINGLE_PROJECT-s3" --label "com.docker.compose.project=$SINGLE_PROJECT" --publish "$s3:8334" \
  --volume "$work/s3:/certs:ro" --volume "$work/s3/s3.json:/etc/seaweedfs/s3.json:ro" --entrypoint sh "$(lab image)" \
  -c 'install -o seaweed -g seaweed -m 0400 /certs/s3.crt /certs/s3.key /etc/seaweedfs/ && exec /entrypoint.sh "$@"' seaweedfs "${weed[@]}" >/dev/null
for _ in $(seq 60); do
  if curl -fsS --max-time 2 --cacert "$dir/certs/ca.crt" "https://$s3/readyz" >/dev/null 2>&1; then break; fi
  sleep 1
done
S3_URL=https://$s3 S3_CA=$dir/certs/ca.crt S3_IDENTITIES=$work/s3/s3.json "$root/scripts/lab-s3.sh" setup >"$work/s3.log" 2>&1 \
  || { docker logs --tail 20 "$SINGLE_PROJECT-s3" >&2; die "SeaweedFS" "$(cat "$work/s3.log")"; }
s3_secret() { jq -r ".identities[] | select(.name == \"$1\") | .credentials[0].secretKey" "$work/s3/s3.json"; }
printf '%s\n' "$s3" lab siem-go-archive lab-jobs "$(s3_secret jobs)" siem-go-pg lab-pgbackrest "$(s3_secret pgbackrest)" \
  lab-recovery "$(s3_secret recovery)" | "$root/deploy/single/storage.sh" "$dir" >"$work/storage.log" 2>&1 || die "storage.sh" "$(cat "$work/storage.log")"
# Ba dòng này chỉ có vì chứng chỉ của SeaweedFS do CA riêng ký; nhà cho thuê thật thì không cần.
sed -i "s|^archive:|archive:\n  ca_file: /etc/siem-go/certs/ca.crt|" "$dir/siem.yaml"
sed -i "s|^  # max_bytes: 9000000000$|  max_bytes: 50000000|; s|^recovery:|recovery:\n  max_bytes: 100000000|" "$dir/siem.yaml"
echo repo1-storage-verify-tls=n >>"$dir/pgbackrest.conf"
echo "SIEM_ARCHIVE_CA_FILE=$dir/certs/ca.crt" >>"$dir/recovery.env" # siemctl trên máy chủ thấy tệp đó ở chỗ khác
"$root/deploy/single/up.sh" "$dir" >"$work/up.log" 2>&1 || { cat "$work/up.log" >&2; die "lên lại sau storage.sh" "up.sh hỏng"; }
ok "khai chỗ lưu rồi lên lại được"

said=$("$dir/siemctl" backup run 2>&1) && ok "backup run: $(grep '^Đã sao lưu' <<<"$said")" || die "backup run" "$said"
grep -qE '^Dung lượng cả kho: [0-9.]+ trên 100 MB' <<<"$said" && ok "backup run đo được dung lượng cả kho PostgreSQL" || bad "dung lượng kho PostgreSQL" "$said"
# job <tên>: cho một việc nền chạy ngay thay vì chờ tới lượt.
job() { sql "UPDATE siem.job_state SET next_run_at = now() WHERE job = '$1'"; }
# in_store [điều kiện]: số sự kiện khác nhau kho đang giữ. Ngoài 6 sự kiện của bài, kho còn giữ bản sao nhật ký kiểm toán
# (LLD 10 mục 3.13), và bản lưu phải giữ đủ cả hai.
in_store() { compose exec -T clickhouse sh -c 'clickhouse-client --user "$CLICKHOUSE_USER" --password "$(cat /run/secrets/password)" -q "$1"' _ "SELECT uniqExact(event_id) FROM siem.events ${1:-}"; }
kept=
for _ in $(seq 40); do
  job reconcile; job archive
  "$dir/siemctl" archive status >"$work/archive" 2>&1 || true
  kept=$(in_store)
  if grep -q "Trong bản lưu: [0-9]* tệp, $kept sự kiện.*còn 0 sự kiện" "$work/archive"; then break; fi
  sleep 3
done
grep -q " $kept sự kiện" "$work/archive" && ok "cả $kept sự kiện của kho đã có trong bản lưu" || die "xuất" "kho có $kept; $(cat "$work/archive")"
logs=$(in_store "WHERE source_id != 'audit'")
[ "$logs" = 6 ] && [ "$kept" -gt "$logs" ] && ok "trong đó $logs sự kiện của bài, còn lại là nhật ký kiểm toán" \
  || bad "sự kiện trong kho" "kho có $kept sự kiện, $logs không phải nhật ký kiểm toán; muốn 6 và phần kiểm toán"
grep -qE '^Dung lượng: đã dùng [0-9.]+ trên 50 MB' "$work/archive" && ok "archive status nói đã dùng bao nhiêu trên trần" || bad "trần của bản lưu" "$(cat "$work/archive")"

[ "$("$dir/siemctl" backup kit -force | grep -c 'AGE-SECRET-KEY')" = 1 ] && ok "in được phiếu khôi phục" || bad "backup kit" "không in ra phiếu"
sql 'SELECT pg_switch_wal()' >/dev/null
for _ in $(seq 60); do
  [ "$(sql "SELECT last_archived_time > now() - interval '1 minute' FROM pg_stat_archiver")" = t ] && break
  sleep 1
done
start=$SECONDS
said=$("$dir/siemctl" restore verify 2>&1) || die "restore verify" "$said"
# So "không ít hơn", không so bằng: lượt `archive` ép chạy ở vòng chờ trên có thể chạy sau lúc đếm $kept và mang
# thêm vài dòng kiểm toán vào bản lưu trước khi khôi phục. Bản lưu chỉ được thêm, nên ít hơn $kept mới là mất.
restored=$(sed -n 's/^ĐẠT .* \([0-9]\{1,\}\) sự kiện.*/\1/p' <<<"$said")
[ "${restored:-0}" -ge "$kept" ] && ok "khôi phục thử đạt sau $((SECONDS - start)) giây, khôi phục $restored sự kiện, đã đếm $kept" \
  || bad "restore verify" "muốn ít nhất $kept sự kiện; $said"
"$dir/siemctl" restore verify -last | grep -q '^ĐẠT' && ok "kết quả khôi phục thử được ghi lại" || bad "restore verify -last" "không thấy lần đạt"
left=$(docker ps --all --quiet --filter name=siem-go-verify; docker volume ls --quiet --filter name=siem-go-verify)
[ -z "$left" ] && ok "khôi phục thử không để lại gì" || bad "khôi phục thử" "còn sót: $(paste -sd' ' <<<"$left")"

# --- Sự kiện thử ----------------------------------------------------------------
# Như một bản cài đã có nguồn, lên bản có sự kiện thử lần đầu.
rm "$dir/tokens.env"
"$root/deploy/single/up.sh" "$dir" >"$work/up.log" 2>&1 || { cat "$work/up.log" >&2; die "bật sự kiện thử" "up.sh hỏng"; }
[ "$(stat -c %a "$dir/tokens.env")" = 600 ] && grep -q '^SINGLE_SMOKE_TOKEN=sgo_' "$dir/tokens.env" || bad "tokens.env" "không có token của smoke, hay quyền sai"
probed=
for _ in $(seq 45); do
  curl -fsS --max-time 2 "http://$admin/metrics" >"$work/metrics" || true
  probed=$(sed -n 's/^siem_probe_total{result="ok"} //p' "$work/metrics")
  [ "${probed:-0}" != 0 ] && break
  sleep 2
done
[ "${probed:-0}" != 0 ] && ok "siem-go gửi sự kiện thử qua cửa của chính nó và tìm lại được" || bad "sự kiện thử" "$(grep '^siem_probe_total' "$work/metrics" | paste -sd' ')"
said=$("$dir/siemctl" smoke status 2>&1) && grep -q 'sự kiện thử từ' <<<"$said" && ok "siemctl smoke status đọc được số đo" || bad "smoke status" "$said"
said=$("$dir/siemctl" source health 2>&1) && grep -q '^may-thu ' <<<"$said" && ok "siemctl source health đọc được cả hai kho" || bad "source health" "$said"

# Sáu chặng đầu của siemctl smoke phải đạt; chặng thứ bảy hỏng, và nói vì sao, vì bản cài này chưa khai kênh nào.
said=$("$dir/siemctl" smoke 2>&1) && bad "siemctl smoke" "đạt khi chưa có kênh nào" \
  || { [ "$(grep -c ' đạt ' <<<"$said")" = 6 ] && grep -q '^7 .*chưa có kênh nào' <<<"$said" && ok "siemctl smoke đi được từ cửa nhận tới cảnh báo" || bad "siemctl smoke" "$said"; }

# --- Kênh gửi ---------------------------------------------------------------------
# Đích là loopback nên jobs phải từ chối nối, và từ chối vì đúng lý do đó: tức là nó đã mở được bí mật bằng khoá bản cài.
said=$("$dir/siemctl" notify add thu -kind email -target nhan@vi-du.test -server 127.0.0.1:2525 <<<'mat-khau-thu' 2>&1) \
  && ok "khai được một kênh gửi" || bad "notify add" "$said"
said=$("$dir/siemctl" notify test thu 2>&1) && bad "notify test" "gửi được tới loopback" \
  || { grep -q 'not sent: blocked' <<<"$said" && ok "tin thử tới jobs, và cửa ra chặn địa chỉ nội bộ" || bad "notify test" "$said"; }

compose ps --all --quiet | xargs docker stats --no-stream --format 'ram   {{.Name}} {{.MemUsage}}'
exit "$fail"
