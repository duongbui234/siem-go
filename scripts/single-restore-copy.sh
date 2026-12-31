#!/usr/bin/env bash
# Dựng một "bản khôi phục" của bản cài bằng script để diễn tập `siemctl install -adopt` mà không đụng bản thật
# (docs/van-hanh/tiep-quan.md, LLD 13 mục 3.8). Bản sao có thư mục, dự án Compose, volume, dải mạng và cổng riêng, chung
# CA và bí mật.
#
#   scripts/single-restore-copy.sh <thư mục cài thật> <thư mục bản sao, chưa có>
#
# Biến: COPY_PROJECT (mặc định siem-go-tap), COPY_NET (10.91.93), COPY_PORT_SHIFT (1000).
#
# Bản thật DỪNG trong lúc chép volume (vài phút với log nhiều ngày): syslog UDP gửi trong lúc đó mất. Script luôn bật
# lại bản thật, kể cả khi chép hỏng hay bị Ctrl-C.
#
# Bản sao bị gỡ mọi đường đi ra ngoài trước khi chạy: không kênh báo, không chuông canh, không sao lưu và bản lưu ngoài
# máy. Thiếu bước nào trong số đó thì bản sao báo trùng, làm chuông canh tưởng bản thật còn sống, hay ghi đè kho sao lưu
# của bản thật.
set -euo pipefail

die() { echo "bản sao: $*" >&2; exit 1; }

[ $# -eq 2 ] || die "dùng: scripts/single-restore-copy.sh <thư mục cài thật> <thư mục bản sao>"
dir=$(cd "$1" && pwd -P) || die "không vào được $1"
[ ! -e "$2" ] || die "$2 đã có; chọn thư mục chưa có"
copy=$(mkdir -p "$(dirname "$2")" && cd "$(dirname "$2")" && pwd -P)/$(basename "$2")
for f in compose.env siem.yaml secrets.env certs/ingest.key current/single/compose.sh; do
  [ -r "$dir/$f" ] || die "không đọc được $dir/$f: đây có phải bản cài bằng script không, và bạn có phải người đã cài không?"
done

# setting <tệp> <khoá> <mặc định>: đọc một dòng TÊN=giá trị, lần khai cuối thắng như Compose.
setting() { local v; v=$(sed -n "s/^$2=//p" "$1" | tail -1); echo "${v:-$3}"; }
project=$(setting "$dir/compose.env" SINGLE_PROJECT siem-go-single)
net=$(setting "$dir/compose.env" SINGLE_NET 10.91.84)
new_project=${COPY_PROJECT:-siem-go-tap}
new_net=${COPY_NET:-10.91.93}
export SHIFT=${COPY_PORT_SHIFT:-1000}
[ "$new_project" != "$project" ] || die "COPY_PROJECT trùng dự án của bản thật"
[ "$new_net" != "$net" ] || die "COPY_NET trùng dải mạng của bản thật"

[ -z "$(docker volume ls --quiet --filter "name=^${new_project}_")" ] || die "đã có volume của dự án $new_project; dọn bản diễn tập trước"
[ -z "$(docker ps --all --quiet --filter "label=com.docker.compose.project=$new_project")" ] || die "đã có container của dự án $new_project"
if docker network ls --quiet | xargs -r docker network inspect --format '{{range .IPAM.Config}}{{.Subnet}} {{end}}' | grep -qF "$new_net."; then
  die "dải $new_net đã có mạng Docker dùng; đặt COPY_NET khác"
fi
volumes=$(docker volume ls --quiet --filter "label=com.docker.compose.project=$project")
[ -n "$volumes" ] || die "không thấy volume nào của dự án $project"
image=$(docker inspect --format '{{.Image}}' "$project-postgres-1") || die "container $project-postgres-1 không có; bản thật phải đang chạy"

# Đủ chỗ cho bản thứ hai của dữ liệu, dôi một phần năm.
in_volume() { docker run --rm --user 0 --network none -v "$1:/from:ro" --entrypoint /bin/sh "$image" -c "$2"; }
used=0
for v in $volumes; do
  used=$((used + $(in_volume "$v" 'du -sk /from | cut -f1')))
done
free=$(in_volume "$(echo "$volumes" | head -1)" 'df -Pk /from | tail -1' | awk '{print $4}')
[ "$free" -gt $((used + used / 5)) ] || die "cần khoảng $((used * 6 / 5 / 1024)) MiB trống ở ổ của Docker, còn $((free / 1024)) MiB"

echo "bản sao: chép thư mục cài vào $copy"
cp -a "$dir" "$copy"
cd "$copy"
chmod u+w compose.env siem.yaml secrets.env
# Những thứ của riêng bản thật. pgbackrest.conf: để lại thì PostgreSQL của bản sao đẩy WAL vào đúng kho sao lưu của bản
# thật. Unit systemd và trạng thái nâng cấp trỏ vào đường dẫn cũ.
rm -rf pgbackrest.conf recovery.env upgrades upgrade.json .lock ./*.service ./*.timer
# Đường dẫn tuyệt đối trong lệnh bọc và symlink current phải đổi sang bản sao, không thì gõ lệnh ở bản sao là chạy
# trên bản thật.
if [ -f siemctl ]; then
  wrapper=$(cat siemctl)
  printf '%s\n' "${wrapper//"$dir"/"$copy"}" >siemctl
fi
release=$(readlink current)
[ "${release#/}" = "$release" ] || ln -sfn "${release#"$dir"/}" current

# Chuông canh và khoá của bản lưu sự kiện: bỏ hẳn dòng.
sed -i '/^SIEM_NOTIFY_HEARTBEAT_URL=/d; /^SIEM_ARCHIVE_SECRET_KEY=/d' secrets.env
awk '/^archive:/ {skip = 1; next} skip && /^[^ #]/ {skip = 0} !skip' siem.yaml >siem.yaml.new
cat siem.yaml.new >siem.yaml
rm siem.yaml.new

# Cổng: mọi cổng cộng thêm SHIFT, một lượt để không cổng nào bị cộng hai lần.
ingest=$(($(setting compose.env SINGLE_INGEST_PORT 8445) + SHIFT))
postgres=$(($(setting compose.env SINGLE_POSTGRES_PORT 5434) + SHIFT))
ch_http=$(($(setting compose.env SINGLE_CLICKHOUSE_HTTP_PORT 8125) + SHIFT))
ch=$(($(setting compose.env SINGLE_CLICKHOUSE_PORT 19002) + SHIFT))
old_ports=$( {
  grep -E '^[[:space:]]*(addr|[a-z_]+_addr|http_url)[[:space:]]*:' "$dir/siem.yaml" | grep -oE ':[0-9]{4,5}' | tr -d ':'
  sed -n 's/^SINGLE_[A-Z_]*PORT=//p' "$dir/compose.env"
  grep -oE '@127\.0\.0\.1:[0-9]+' "$dir/secrets.env" | cut -d: -f2
  printf '8445\n5434\n8125\n19002\n'
} | sort -u)
sed -i '/^SINGLE_PROJECT=/d; /^SINGLE_NET=/d; /^SINGLE_INGEST_PORT=/d; /^SINGLE_POSTGRES_PORT=/d; /^SINGLE_CLICKHOUSE_HTTP_PORT=/d; /^SINGLE_CLICKHOUSE_PORT=/d' compose.env
{
  echo "SINGLE_PROJECT=$new_project"
  echo "SINGLE_NET=$new_net"
  echo "SINGLE_INGEST_PORT=$ingest"
  echo "SINGLE_POSTGRES_PORT=$postgres"
  echo "SINGLE_CLICKHOUSE_HTTP_PORT=$ch_http"
  echo "SINGLE_CLICKHOUSE_PORT=$ch"
} >>compose.env
perl -pi -e 's{:(\d{4,5})(?=["\x27\]\s,/]|$)}{":" . ($1 + $ENV{SHIFT})}ge if /^\s*(addr|[a-z_]+_addr|http_url)\s*:/' siem.yaml
perl -pi -e 's{\@127\.0\.0\.1:(\d+)/}{"\@127.0.0.1:" . ($1 + $ENV{SHIFT}) . "/"}ge' secrets.env
sed -i "s/\b${net//./\\.}\./$new_net./g" siem.yaml
sed -i -E "s/^([[:space:]]*postgres_container:[[:space:]]*)${project}-/\1${new_project}-/" siem.yaml

# Chốt chặn: còn một địa chỉ, tên hay đường dẫn của bản thật trong bản sao thì dừng, chưa bật gì.
left=$(
  for f in compose.env siem.yaml secrets.env siemctl; do
    [ -f "$f" ] || continue
    text=$(grep -v '^[[:space:]]*#' "$f" || true)
    text=${text//"$copy"/}
    # siem.yaml chỉ được đọc trong container, nơi compose.yaml gắn <thư mục cài>/certs/public vào /etc/siem-go/certs.
    # Bản cài ở /etc/siem-go (mặc định) thì chuỗi đó trùng tên thư mục thật mà không trỏ vào nó; chỉ bỏ đúng tiền tố
    # này, mọi đường dẫn khác của bản thật vẫn làm script dừng.
    [ "$f" != siem.yaml ] || text=${text//"/etc/siem-go/certs/"/}
    for p in $old_ports; do
      if grep -qE "(:|PORT=)$p([^0-9]|\$)" <<<"$text"; then echo "$f: còn cổng $p"; fi
    done
    if grep -qF "$net." <<<"$text"; then echo "$f: còn dải $net"; fi
    if grep -qE "(^|[^a-z0-9_-])$project(\$|[^a-z0-9_-]|-(postgres|kafka|clickhouse)-1)" <<<"$text"; then echo "$f: còn dự án $project"; fi
    if grep -qF "$dir" <<<"$text"; then echo "$f: còn đường dẫn $dir"; fi
  done
)
[ -z "$left" ] || die "bản sao vẫn trỏ vào bản thật, đã dừng trước khi bật:
$left"

echo "bản sao: dừng bản thật để chép volume"
trap 'echo "bản sao: bật lại bản thật"; "$dir/current/single/compose.sh" "$dir" start' EXIT
"$dir/current/single/compose.sh" "$dir" stop
for v in $volumes; do
  name=${v#"${project}"_}
  echo "bản sao: chép volume $name"
  docker volume create --label "com.docker.compose.project=$new_project" --label "com.docker.compose.volume=$name" "${new_project}_$name" >/dev/null
  docker run --rm --user 0 --network none -v "$v:/from:ro" -v "${new_project}_$name:/to" --entrypoint /bin/sh "$image" -c 'cp -a /from/. /to/'
done
trap - EXIT
echo "bản sao: bật lại bản thật"
"$dir/current/single/compose.sh" "$dir" start

# Kênh báo tắt TRƯỚC khi siem-go của bản sao chạy lần đầu.
echo "bản sao: tắt mọi kênh báo"
"$copy/current/single/compose.sh" "$copy" up -d --wait postgres
"$copy/current/single/compose.sh" "$copy" exec -T postgres psql -X -v ON_ERROR_STOP=1 -U siem_admin -d siem \
  -c 'UPDATE siem.notify_channels SET enabled = false'
"$copy/current/single/compose.sh" "$copy" up -d --wait

cat <<NEXT

Bản khôi phục đang chạy: $copy (dự án $new_project, cổng nhận $ingest).
Diễn tập tiếp quản theo docs/van-hanh/tiep-quan.md mục 3. Xong thì gỡ:
  $copy/current/single/compose.sh $copy down --volumes     # trước khi tiếp quản
  $copy/siemctl compose down --volumes                      # sau khi tiếp quản
  rm -rf $copy
NEXT
