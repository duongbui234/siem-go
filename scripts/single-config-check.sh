#!/usr/bin/env bash
# Kiểm cấu hình của kiểu một máy mà không dựng gì: chạy setup.sh vào thư mục tạm rồi đọc thứ Compose hiểu
# được (LLD 05 mục 3.8). Nằm trong `make check`; chỉ cần lệnh docker, không cần Docker daemon. Phần chỉ
# thấy được khi container chạy thật ở scripts/single-check.sh.
#
# Các kiểm, mỗi kiểm một dòng "ok" hoặc "HỎNG":
#   1. compose.yaml hợp lệ, kể cả khi chưa có thư mục cài.
#   2. Bảy cổng của siem-go và hai kho đúng bằng câu "Kiểu một máy" ở docs/plan.md mục 7, đều ở 127.0.0.1;
#      Kafka không mở cổng nào.
#   3. Ba kho chạy đúng image của lab: đổi một bên mà quên bên kia là lab thôi không thử thứ đang chạy thật.
#   4. Kafka fsync từng lô ở mức broker; bốn container chạy lâu đều restart: always, container nào cũng có
#      trần bộ nhớ; hạn dừng của siem-go dài hơn hạn tắt êm của nó. Broker Kafka của cả lab lẫn bản cài được kiểm khoẻ
#      thưa, vì mỗi lượt là một JVM.
#   5. Biến còn sót trong shell (của `make lab-env`, hay COMPOSE_PROJECT_NAME) không đổi được bản cài.
#   6. Không bí mật nào hiện trong cấu hình đã ghép, kể cả của siemctl; tệp bí mật là 0400; siem-go chỉ
#      cầm sáu bí mật của nó, không cái nào là của quản trị (T-05, T-12).
#   7. Có pgbackrest.conf thì PostgreSQL mới đẩy WAL ra ngoài, và chỉ nó cầm khoá sao lưu (T-34).
#   8. storage.sh khai chỗ lưu mà không in khoá, khoá đọc không vào container nào, phiếu in ra đủ mục (T-11, T-45).
#   9. Vector và loggen chỉ có mặt ở bản cài hằng ngày; Vector chờ siem-go thay vì bỏ log, đọc tiếp qua lần
#      bật máy, và bỏ qua log của Docker cùng siem-go; hạn dừng trong unit systemd dài hơn tổng hạn của Compose.
#  10. setup.sh từ chối thư mục nằm trong cây mã, không ghi mật khẩu rỗng khi openssl hỏng, và sinh lại
#      đúng thứ bị mất của chứng chỉ.
#  11. Bản cài mới mang múi giờ của máy; chạy lại setup.sh không thêm nó vào một bản cài đang chạy (ADR-0048).
#  12. Container gắn thư mục certs/public, chỉ đọc, không tự tạo; trong đó không có khoá nào. Không có --name, --ip thì
#      web chỉ nghe 127.0.0.1; có thì chạy TLS và CA ký được đúng các tên đó. Bản cài kiểu cũ được chuyển sang bố cục
#      mới mà CA giữ nguyên (LLD 10 mục 3.3).
#  13. siem.yaml mới bật việc tải GeoIP và setup.sh nói rõ; --no-geoip-download thì tắt, và không đổi tệp đã có
#      (LLD 11d mục 3.5).
set -euo pipefail

root="$(git rev-parse --show-toplevel)"
cd "$root"
# Trỏ vào chỗ không có daemon nào: kiểm nào lỡ cần daemon thì đỏ ở mọi máy, không chỉ ở máy không có nó.
export DOCKER_HOST=unix:///khong-co-daemon

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fail=0
ok()  { printf 'ok    %s\n' "$1"; }
bad() { printf 'HỎNG  %s: %s\n' "$1" "$2"; fail=1; }

docker compose -f deploy/single/compose.yaml config --quiet && ok "deploy/single/compose.yaml hợp lệ" \
  || bad "deploy/single/compose.yaml" "docker compose config báo lỗi"

deploy/single/setup.sh "$work/cai" >/dev/null
SIEM_PASSWORD_SIEM_APP=lab-only-postgres COMPOSE_PROJECT_NAME=khong-phai-toi SINGLE_POSTGRES_PORT=5433 SIEM_OPERATOR=nguoi-la \
  deploy/single/compose.sh "$work/cai" --profile '*' config --format json >"$work/config.json"
SIEM_PASSWORD_SIEM_APP=lab-only-postgres \
  deploy/single/compose.sh "$work/cai" config --environment >"$work/env"
q() { jq -r "$1" "$work/config.json"; }

[ "$(q .name)" = siem-go-single ] && ok "tên dự án siem-go-single" || bad "tên dự án" "thấy '$(q .name)'"
if grep -q 'lab-only' "$work/env"; then bad "biến của shell" "lọt vào bản cài"; else ok "biến của shell không lọt vào bản cài"; fi
# Trong container chỉ có người dùng của image, nên tên người gõ lệnh phải đi vào từ máy chủ, cho kiểm toán.
who=$(q '.services.siemctl.environment.SIEM_OPERATOR')
[ "$who" = "${SUDO_USER:-$(id -un)}" ] && ok "kiểm toán ghi tên người gõ lệnh trên máy chủ" || bad "SIEM_OPERATOR" "thấy '$who'"

# Cổng: bốn cổng siem-go tự nghe (siem.yaml) cộng ba cổng Compose mở.
want=$(sed -nE 's/^Kiểu một máy \(`deploy\/single`[^:]*: (.*)\. Kafka của nó không mở.*/\1/p' docs/plan.md | grep -oE '\b[0-9]{4,5}\b' | sort -n | paste -sd' ')
got=$({ sed -nE 's/^  [a-z_]*addr: 127\.0\.0\.1:([0-9]+)$/\1/p' "$work/cai/siem.yaml"
  q '.services[].ports // [] | .[] | select(.host_ip == "127.0.0.1") | .published'; } | sort -n | paste -sd' ')
[ -n "$want" ] && [ "$got" = "$want" ] && ok "cổng khớp plan.md mục 7: $got" || bad "cổng" "đang mở '$got', plan.md ghi '$want'"
open=$(q '.services[].ports // [] | .[] | select(.host_ip != "127.0.0.1") | .published')
[ -z "$open" ] && ok "không cổng nào ngoài 127.0.0.1" || bad "địa chỉ nghe" "cổng $open mở ra mạng"
[ "$(q '.services.kafka.ports // [] | length')" = 0 ] && ok "Kafka không mở cổng" || bad "Kafka" "có mở cổng"
# Hai chỗ khai cổng của kho phải là một: siem.yaml và DSN trỏ vào đúng cổng Compose mở.
ch=$(q '.services.clickhouse.ports[] | select(.target == 9000) | .published')
pg=$(q '.services.postgres.ports[] | .published')
grep -q "\"127.0.0.1:$ch\"" "$work/cai/siem.yaml" && [ "$(grep -c "@127.0.0.1:$pg/siem" "$work/cai/secrets.env")" = 3 ] \
  && ok "siem.yaml và DSN trỏ đúng cổng của hai kho" || bad "địa chỉ kho" "lệch với cổng Compose mở ($ch, $pg)"

lab=$(docker compose -f deploy/lab/compose.yaml config --format json)
for s in kafka:kafka-1 clickhouse:clickhouse postgres:postgres; do
  mine=$(q ".services[\"${s%%:*}\"].image")
  # Của PostgreSQL thì so image nền: phần thêm vào chỉ là pgBackRest.
  [ "$s" != postgres:postgres ] || mine=$(sed -n 's/^FROM //p' deploy/postgres/Dockerfile)
  theirs=$(jq -r ".services[\"${s##*:}\"].image" <<<"$lab")
  [ "$mine" = "$theirs" ] && ok "${s%%:*} cùng image với lab" || bad "image của ${s%%:*}" "$mine, lab dùng $theirs"
done

[ "$(q .services.kafka.environment.KAFKA_LOG_FLUSH_INTERVAL_MESSAGES)" = 1 ] \
  && ok "Kafka fsync từng lô ở mức broker" || bad "KAFKA_LOG_FLUSH_INTERVAL_MESSAGES" "không phải 1"
weak=$(q '.services | to_entries[] | select((.value.restart != "always" and .key != "siemctl") or (.value.mem_limit // "0") == "0") | .key')
[ -z "$weak" ] && ok "container chạy lâu tự bật lại, container nào cũng có trần bộ nhớ" || bad "container" "thiếu restart: always hay mem_limit: $weak"
# Mặc định của shutdown_timeout là 30 giây (internal/platform/config), và siem.yaml không đổi nó.
grace=$(q '.services["siem-go"].stop_grace_period')
[[ $grace =~ ^([0-9]+)s$ ]] && [ "${BASH_REMATCH[1]}" -gt 30 ] \
  && ok "Docker chờ siem-go $grace, dài hơn 30 giây tắt êm" || bad "stop_grace_period của siem-go" "'$grace', muốn trên 30 giây"
# Mỗi lượt kiểm khoẻ của một broker khởi động một JVM, tốn vài giây CPU: 10 giây một lượt trên bốn broker là hơn một nhân
# chạy suốt. Khoẻ rồi thì 60 giây một lượt; lúc khởi động thì 5 giây, để `up --wait` không phải chờ cả phút. Đếm đủ bốn
# broker (ba của lab, một của bản cài) để phép kiểm không xanh vì chẳng tìm thấy broker nào.
probes=$(jq -rs '[.[].services[].healthcheck // empty | select((.test | join(" ")) | contains("kafka-broker-api-versions"))
  | "\(.interval)/\(.start_interval)"] | "\(length) \(unique | join(" "))"' <(printf '%s' "$lab") "$work/config.json")
[ "$probes" = "4 1m0s/5s" ] && ok "bốn broker được kiểm khoẻ 60 giây một lượt, 5 giây lúc khởi động" \
  || bad "nhịp kiểm khoẻ của Kafka" "thấy '$probes', muốn '4 1m0s/5s'"

leaked=0
while IFS='=' read -r name value; do
  case "$name" in '' | '#'*) continue ;; esac
  if grep -qF -- "$value" "$work/config.json"; then bad "bí mật trong cấu hình đã ghép" "$name"; leaked=1; fi
done <"$work/cai/secrets.env"
[ "$leaked" -eq 0 ] && ok "không bí mật nào trong cấu hình đã ghép"
loose=$(q '.services | to_entries[] | .key as $s | .value.secrets // [] | .[] | select(.mode != "0400") | "\($s):\(.source)"')
[ -z "$loose" ] && ok "mọi tệp bí mật là 0400" || bad "quyền tệp bí mật" "$loose"
held=$(q '.services["siem-go"].secrets[].source' | sort | paste -sd' ')
[ "$held" = "ingest_key siem_api_clickhouse_password siem_api_postgres_dsn siem_archive_secret_key siem_heartbeat_url siem_install_key siem_jobs_password siem_lookup_source_password siem_lookup_writer_password siem_postgres_dsn siem_sink_password smoke_token" ] \
  && ok "siem-go không cầm mật khẩu quản trị" || bad "bí mật đưa cho siem-go" "$held"
[ "$(q .services.siemctl.logging.driver)" = none ] \
  && ok "token mà siemctl in ra không vào log của Docker" || bad "log của siemctl" "phải là driver none"
# Lúc khởi tạo, image của PostgreSQL bật một máy chủ tạm chỉ nghe trên socket, rồi tắt nó. Hỏi qua socket thì up.sh tưởng đã xong, và migrate nối vào đúng lúc máy chủ tạm đang tắt.
q '.services.postgres.healthcheck.test[]' | grep -q 'pg_isready -h 127.0.0.1' && ok "PostgreSQL chỉ khoẻ khi nghe được TCP" || bad "healthcheck của PostgreSQL" "phải hỏi qua -h 127.0.0.1"

zone=$(sed -n 's/^SINGLE_TIME_ZONE=//p' "$work/cai/compose.env")
[ -n "$zone" ] && [ "$(readlink -f "/usr/share/zoneinfo/$zone")" = "$(readlink -f /etc/localtime)" ] \
  && ok "bản cài mới mang múi giờ của máy: $zone" || bad "SINGLE_TIME_ZONE" "thấy '$zone', /etc/localtime là $(readlink -f /etc/localtime)"
cp -r "$work/cai" "$work/chua-co-gio"
sed -i '/^SINGLE_TIME_ZONE=/d' "$work/chua-co-gio/compose.env"
deploy/single/setup.sh "$work/chua-co-gio" >/dev/null
! grep -q '^SINGLE_TIME_ZONE=' "$work/chua-co-gio/compose.env" \
  && ok "bản cài đang chạy không tự đổi múi giờ" || bad "compose.env" "setup.sh chạy lại đã thêm SINGLE_TIME_ZONE"

# --- Sao lưu PostgreSQL ---
# archiving <tệp json>: in archive_mode mà PostgreSQL sẽ chạy với.
archiving() { jq -r '.services.postgres.command[]' "$1" | sed -n 's/^-carchive_mode=//p'; }
[ "$(archiving "$work/config.json")" = off ] && ok "chưa khai chỗ sao lưu thì archive_mode=off" || bad "archive_mode" "bật khi chưa có pgbackrest.conf"
printf '[global]\nrepo1-cipher-pass=khoa-thu-sao-luu\n' >"$work/cai/pgbackrest.conf"
deploy/single/compose.sh "$work/cai" config --format json >"$work/backup.json"
rev() { jq -r '.services.postgres.labels["siem-go.backup"]' "$1"; }
[ "$(archiving "$work/backup.json")" = on ] && [ "$(rev "$work/backup.json")" != "$(rev "$work/config.json")" ] \
  && ok "có pgbackrest.conf thì archive_mode=on, và container được tạo lại" || bad "bật sao lưu" "archive_mode hay nhãn không đổi"
if grep -q khoa-thu-sao-luu "$work/backup.json"; then bad "khoá sao lưu" "hiện trong cấu hình đã ghép"; else ok "khoá sao lưu không hiện trong cấu hình đã ghép"; fi
[ "$(jq -r '.services | to_entries[] | select(any(.value.secrets[]?; .source == "pgbackrest")) | .key' "$work/backup.json")" = postgres ] \
  && ok "chỉ PostgreSQL cầm khoá sao lưu" || bad "khoá sao lưu" "có ở container khác"
rm "$work/cai/pgbackrest.conf"

# --- Khai chỗ lưu ngoài máy ---
# storage.sh hỏi mười câu; ở đây trả lời thay. siemctl sinh khoá thì lấy từ cây mã, vì không có image nào ở bước này.
deploy/single/setup.sh "$work/luu" >/dev/null
mkdir -p "$work/luu/bin"
go build -o "$work/luu/bin/siemctl" ./cmd/siemctl
cp -r "$work/luu" "$work/luu-moi"
sed -i '/^  http_url:/d; /^recovery:/,$d' "$work/luu/siem.yaml" # như một bản cài sinh từ trước khi có hai khoá này
printf '%s\n' s3.vi-du.test vung-1 kho-su-kien ma-jobs bi-mat-jobs kho-pg ma-pg bi-mat-pg ma-doc bi-mat-doc >"$work/tra-loi"
said=$(deploy/single/storage.sh "$work/luu" <"$work/tra-loi" 2>&1) || bad "storage.sh" "$said"
if grep -qE 'bi-mat-(jobs|pg|doc)|AGE-SECRET' <<<"$said"; then bad "storage.sh" "in khoá ra màn hình"; else ok "storage.sh không in khoá nào"; fi
deploy/single/storage.sh "$work/luu-moi" <"$work/tra-loi" >/dev/null 2>&1 || bad "storage.sh" "hỏng trên bản cài mới sinh"
kept=$(sed -n 's/^  http_url: \|^  postgres_container: //p' "$work/luu/siem.yaml" | cut -d' ' -f1 | paste -sd' ')
[ "$kept" = "http://127.0.0.1:8125 siem-go-single-postgres-1" ] && [ "$(grep -cE '^  (http_url|postgres_container):' "$work/luu-moi/siem.yaml")" = 2 ] \
  && ok "storage.sh thêm hai khoá mà siem.yaml cũ thiếu, và không thêm lần hai" || bad "siem.yaml sau storage.sh" "'$kept'"
[ "$(stat -c %a "$work/luu/pgbackrest.conf" "$work/luu/recovery.env" "$work/luu/secrets.env" | sort -u)" = 600 ] \
  && ok "ba tệp có khoá là 0600" || bad "quyền tệp" "có tệp không phải 0600"
if grep -qE 'bi-mat|AGE-SECRET' "$work/luu/siem.yaml"; then bad "siem.yaml" "có bí mật"; else ok "siem.yaml vẫn không có bí mật"; fi
deploy/single/compose.sh "$work/luu" --profile '*' config --format json >"$work/luu.json"
if grep -qE 'bi-mat-(jobs|pg|doc)|AGE-SECRET' "$work/luu.json"; then bad "chỗ lưu" "khoá hiện trong cấu hình đã ghép"; else ok "khoá của chỗ lưu không hiện trong cấu hình đã ghép"; fi
if grep -q SIEM_RECOVERY "$work/luu.json"; then bad "khoá đọc" "đưa vào một container"; else ok "khoá đọc bản lưu không vào container nào"; fi
kit=$(deploy/single/siemctl.sh "$work/luu" backup kit -force) || bad "backup kit" "không in được phiếu từ thư mục cài vừa khai"
install_key() { sed -n 's/^SIEM_INSTALL_KEY=//p' "$1/secrets.env"; }
[ "$(grep -cE 's3.vi-du.test|vung-1|kho-su-kien|kho-pg|ma-doc|bi-mat-doc|AGE-SECRET-KEY-PQ-1' <<<"$kit")" = 7 ] && grep -qF "$(install_key "$work/luu")" <<<"$kit" && ! grep -qE 'bi-mat-(jobs|pg)$' <<<"$kit" \
  && ok "phiếu in từ thư mục cài có đủ mục, và chỉ có khoá đọc" || bad "phiếu" "thiếu mục, hay có khoá ghi"
again=$(deploy/single/storage.sh "$work/luu" <"$work/tra-loi" 2>&1) && bad "storage.sh lần hai" "khai đè lên chỗ lưu đang dùng" || {
  grep -q 'đã có' <<<"$again" && ok "khai lần hai thì từ chối" || bad "storage.sh lần hai" "$again"; }

# --- Bí mật mà bản cài cũ chưa có ---
# Một bản cài sinh từ trước khi có khoá bản cài, tài khoản siem_api, siem_search và hai tài khoản bảng tra: secrets.env
# không có dòng nào của các thứ đó, và không kết thúc bằng dấu xuống dòng (người sửa tay hay để vậy).
cp -r "$work/cai" "$work/cu"
printf '%s' "$(grep -vE 'SIEM_INSTALL_KEY|Khoá của bản cài|SIEM_PASSWORD_SIEM_API|SIEM_API_POSTGRES_DSN|SIEM_PASSWORD_SIEM_SEARCH|SIEM_API_CLICKHOUSE_PASSWORD|_LOOKUP_' "$work/cai/secrets.env")" >"$work/cu/secrets.env"
before=$(cat "$work/cu/secrets.env")
value() { sed -n "s/^$2=//p" "$1/secrets.env"; }
deploy/single/compose.sh "$work/cu" config --quiet && ok "bản cài cũ thiếu bí mật mới vẫn ghép được cấu hình" || bad "compose.sh" "dừng khi thiếu bí mật mới"
deploy/single/missing-secrets.sh "$work/cu" >/dev/null || bad "missing-secrets.sh" "hỏng trên bản cài cũ"
added=$(cat "$work/cu/secrets.env")
deploy/single/missing-secrets.sh "$work/cu" >/dev/null || bad "missing-secrets.sh" "hỏng ở lần hai"
[ "$(cat "$work/cu/secrets.env")" = "$added" ] && ok "missing-secrets.sh chạy lần hai không đổi gì" || bad "missing-secrets.sh" "lần hai đổi secrets.env"
# Bản cài còn khai token tĩnh đã bỏ: được nhắc gỡ, và không lời nào chép lại token.
mkdir "$work/token-cu"
printf '%s\nSIEM_API_TOKEN=token-tinh-cua-ban-cu\n' "$added" >"$work/token-cu/secrets.env"
said=$(deploy/single/missing-secrets.sh "$work/token-cu") || bad "missing-secrets.sh" "hỏng trên bản cài còn token tĩnh"
grep -q 'SIEM_API_TOKEN.*không còn tác dụng' <<<"$said" && ! grep -q 'token-tinh-cua-ban-cu' <<<"$said" \
  && ok "bản cài còn token tĩnh được nhắc gỡ, không in token" || bad "nhắc token tĩnh" "$said"
key=$(value "$work/cu" SIEM_INSTALL_KEY) api=$(value "$work/cu" SIEM_PASSWORD_SIEM_API)
[[ $key =~ ^[0-9a-f]{64}$ ]] && [ "$key" != "$(value "$work/cai" SIEM_INSTALL_KEY)" ] && [[ $api =~ ^[0-9a-f]{48}$ ]] && [ "$api" != "$(value "$work/cu" SIEM_PASSWORD_SIEM_APP)" ] \
  && ok "missing-secrets.sh sinh khoá bản cài và mật khẩu siem_api mới" || bad "missing-secrets.sh" "khoá '$key', mật khẩu '$api'"
[ "$(value "$work/cu" SIEM_API_POSTGRES_DSN)" = "$(value "$work/cu" SIEM_POSTGRES_DSN | sed "s|//siem_app:[^@]*@|//siem_api:$api@|")" ] \
  && ok "DSN của api trỏ cùng máy và cổng, đăng nhập bằng siem_api" || bad "SIEM_API_POSTGRES_DSN" "$(value "$work/cu" SIEM_API_POSTGRES_DSN)"
search=$(value "$work/cu" SIEM_PASSWORD_SIEM_SEARCH)
[[ $search =~ ^[0-9a-f]{48}$ ]] && [ "$search" = "$(value "$work/cu" SIEM_API_CLICKHOUSE_PASSWORD)" ] && [ "$search" != "$(value "$work/cu" SIEM_PASSWORD_SIEM_READER)" ] \
  && ok "missing-secrets.sh sinh một mật khẩu riêng cho siem_search, đúng cả hai tên" || bad "missing-secrets.sh" "mật khẩu siem_search sai hay lệch"
source=$(value "$work/cu" SIEM_PASSWORD_SIEM_LOOKUP_SOURCE) writer=$(value "$work/cu" SIEM_PASSWORD_SIEM_LOOKUP_WRITER)
[[ $source =~ ^[0-9a-f]{48}$ ]] && [[ $writer =~ ^[0-9a-f]{48}$ ]] && [ "$source" != "$writer" ] \
  && [ "$source" = "$(value "$work/cu" SIEM_JOBS_LOOKUP_SOURCE_PASSWORD)" ] && [ "$writer" = "$(value "$work/cu" SIEM_JOBS_LOOKUP_CLICKHOUSE_PASSWORD)" ] \
  && ok "missing-secrets.sh sinh hai mật khẩu bảng tra, mỗi cái đúng cả hai tên" || bad "missing-secrets.sh" "mật khẩu bảng tra sai hay lệch"
[ "$(head -n "$(wc -l <<<"$before")" "$work/cu/secrets.env")" = "$before" ] && [ "$(stat -c %a "$work/cu/secrets.env")" = 600 ] \
  && ok "missing-secrets.sh giữ nguyên các dòng cũ, tệp vẫn 0600" || bad "missing-secrets.sh" "đổi nội dung cũ hay quyền của secrets.env"

# --- Chứng chỉ và web qua TLS ---
# Mỗi bản Compose lược giá trị mặc định một kiểu: 2.38 không in create_host_path: false, 5.8 không in true. So với chữ
# cố định thì đỏ ở máy này, xanh ở máy kia, còn coi "không thấy" là đạt thì bản mới cho lọt đúng lỗi cần bắt. Vì vậy hỏi
# chính bản đang chạy xem nó in khối bind có create_host_path: false thế nào, và chắc nó khác với khi đặt true.
bind_as() {
  printf 'services:\n  x:\n    image: x\n    volumes: [{type: bind, source: /tmp, target: /x, bind: {create_host_path: %s}}]\n' "$1" \
    | docker compose -f - config --format json | jq -r '.services.x.volumes[0].bind | tostring'
}
off=$(bind_as false)
[ "$off" != "$(bind_as true)" ] || bad "gắn chứng chỉ" "bản Compose này in create_host_path true và false giống nhau"
mounts=$(q '[.services[] | (.volumes // [])[] | select(.source | test("/certs"))
  | [.type, (.source | sub(".*/certs"; "certs")), .target, (.read_only | tostring), (.bind | tostring)] | join(" ")] | unique | join(";")')
[ "$mounts" = "bind certs/public /etc/siem-go/certs true $off" ] && ok "container chỉ gắn thư mục certs/public, chỉ đọc, không tự tạo" \
  || bad "gắn chứng chỉ" "thấy '$mounts', muốn bind '$off'"
public=$(cd "$work/cai/certs/public" && printf '%s ' * )
[ "$public" = "ca.crt ingest.crt " ] && ! grep -rq 'PRIVATE KEY' "$work/cai/certs/public" && ok "certs/public chỉ có chứng chỉ" || bad "certs/public" "$public"
grep -qx '  listen_addr: 127.0.0.1:8087' "$work/cai/siem.yaml" && ! sed -n '/^api:/,/^[a-z]/p' "$work/cai/siem.yaml" | grep -q tls_ \
  && ok "không nêu tên hay địa chỉ thì web chỉ nghe 127.0.0.1" || bad "api" "$(sed -n '/^api:/,/^[a-z]/p' "$work/cai/siem.yaml")"
said=$(deploy/single/setup.sh "$work/geoip-bat") && grep -qx '    download: true' "$work/geoip-bat/siem.yaml" && [[ $said == *download.db-ip.com* ]] \
  && ok "bản cài mới tải GeoIP hằng tháng, và setup.sh nói ra" || bad "enrich.geoip" "$(sed -n '/^enrich:/,$p' "$work/geoip-bat/siem.yaml")"
said=$(deploy/single/setup.sh --no-geoip-download "$work/geoip-tat") && grep -qx '    download: false' "$work/geoip-tat/siem.yaml" \
  && [[ $said != *download.db-ip.com* ]] && ok "--no-geoip-download thì không tải" || bad "--no-geoip-download" "không ghi download: false"
said=$(deploy/single/setup.sh --no-geoip-download "$work/geoip-bat" 2>&1) && grep -qx '    download: true' "$work/geoip-bat/siem.yaml" \
  && [[ $said == *"không đổi gì"* ]] && ok "cờ không đổi siem.yaml đã có, và nói ra" || bad "--no-geoip-download lần sau" "$said"
deploy/single/setup.sh --name may-siem --ip 192.168.1.10 "$work/mo" >/dev/null
opened=$(sed -n '/^api:/,/^recovery:/p' "$work/mo/siem.yaml" | grep -v '^ *#' | paste -sd'|')
[ "$opened" = 'api:|  listen_addr: ":8087"|  tls_cert: /etc/siem-go/certs/ingest.crt|  tls_key: /run/secrets/ingest.key|recovery:' ] \
  && ok "có --name, --ip thì web nghe mọi địa chỉ, qua TLS" || bad "api khi mở" "$opened"
if openssl verify -CAfile "$work/mo/certs/ca.crt" -verify_hostname may-siem "$work/mo/certs/ingest.crt" >/dev/null 2>&1 \
  && openssl verify -CAfile "$work/mo/certs/ca.crt" -verify_ip 192.168.1.10 "$work/mo/certs/ingest.crt" >/dev/null 2>&1; then
  ok "chứng chỉ mang tên và địa chỉ đã khai"
else
  bad "chứng chỉ khi mở" "không dùng được cho may-siem hay 192.168.1.10"
fi
said=$(deploy/single/setup.sh --name may-khac "$work/mo" 2>&1) && bad "tên ngoài giới hạn" "setup.sh vẫn thoát 0" || {
  [[ $said == *renew-ca.sh* ]] && ok "thêm tên sau khi đã có CA thì chỉ sang renew-ca.sh" || bad "tên ngoài giới hạn" "$said"; }
said=$(deploy/single/setup.sh --name 192.168.1.10 "$work/nham" 2>&1) && bad "--name nhận địa chỉ" "không từ chối" \
  || { [ ! -e "$work/nham/siem.yaml" ] && ok "--name nhận địa chỉ thì từ chối trước khi ghi gì" || bad "--name nhận địa chỉ" "đã ghi siem.yaml"; }
# Bản cài kiểu cũ: chứng chỉ nằm ngay trong certs/.
cp -r "$work/cai" "$work/bo-cuc-cu"
(cd "$work/bo-cuc-cu/certs" && rm ca.crt ingest.crt && mv public/ca.crt public/ingest.crt . && rmdir public)
was=$(sha256sum <"$work/bo-cuc-cu/certs/ca.crt")
deploy/single/missing-secrets.sh "$work/bo-cuc-cu" >/dev/null || bad "missing-secrets.sh" "hỏng trên bố cục cũ"
[ -f "$work/bo-cuc-cu/certs/public/ingest.crt" ] && [ -L "$work/bo-cuc-cu/certs/ca.crt" ] && [ "$(sha256sum <"$work/bo-cuc-cu/certs/public/ca.crt")" = "$was" ] \
  && ok "bản cài cũ được chuyển sang certs/public, CA giữ nguyên" || bad "bố cục cũ" "$(ls -l "$work/bo-cuc-cu/certs")"

# --- Bản cài hằng ngày ---
plain=$(deploy/single/compose.sh "$work/cai" config --services | sort | paste -sd' ')
[ "$plain" = "clickhouse kafka postgres siem-go" ] && ok "bản cài thường không có Vector hay loggen" || bad "dịch vụ" "$plain"
deploy/single/setup.sh --hang-ngay "$work/ngay" >/dev/null
printf 'SINGLE_LAPTOP_TOKEN=thu-a\nSINGLE_LAPTOP_SSH_TOKEN=thu-b\nSINGLE_LOGGEN_TOKEN=thu-c\nSINGLE_SMOKE_TOKEN=thu-d\n' >"$work/ngay/tokens.env"
deploy/single/compose.sh "$work/ngay" config --format json >"$work/ngay.json"
daily=$(jq -r '.services | keys | join(" ")' "$work/ngay.json")
[ "$daily" = "clickhouse kafka loggen postgres siem-go vector" ] && ok "bản hằng ngày có thêm Vector và loggen" || bad "dịch vụ" "$daily"
if grep -q 'thu-[abcd]' "$work/ngay.json"; then bad "token" "hiện trong cấu hình đã ghép"; else ok "token không hiện trong cấu hình đã ghép"; fi
v=deploy/single/vector.yaml
[ "$(grep -c 'acknowledgements: {enabled: true}' $v)" = 2 ] && [ "$(grep -c 'buffer: {type: memory, .*when_full: block}' $v)" = 2 ] \
  && grep -q '^    extra_args: \["--boot=all", "--merge"\]$' $v && grep -q 'exclude_units: \[docker.service, containerd.service, siem-go.service\]' $v \
  && ok "Vector chờ thay vì bỏ, đọc tiếp qua lần bật máy, bỏ qua log của Docker và siem-go" || bad "$v" "mất một trong các khoá giữ log"
tuned() { jq -r '[.services.vector.environment.JOURNAL_EXCLUDE, (.services.loggen.command[] | select(startswith("-rate=")))] | join("|")' "$1"; }
cp -R "$work/ngay" "$work/ngay-rieng"
printf 'SINGLE_JOURNAL_EXCLUDE=a.service b.service\nSINGLE_LOGGEN_RATE=0.1\n' >>"$work/ngay-rieng/compose.env"
deploy/single/compose.sh "$work/ngay-rieng" config --format json >"$work/ngay-rieng.json"
[ "$(tuned "$work/ngay.json") $(tuned "$work/ngay-rieng.json")" = "|-rate=1 a.service b.service|-rate=0.1" ] \
  && ok "compose.env bớt được unit không muốn thu và nhịp của loggen; không khai thì như cũ" || bad "compose.env" "$(tuned "$work/ngay.json") $(tuned "$work/ngay-rieng.json")"
wal() { jq -r '.services.postgres.command[] | select(startswith("-carchive_timeout="))' "$1"; }
echo SINGLE_WAL_SECONDS=300 >>"$work/ngay-rieng/compose.env"
deploy/single/compose.sh "$work/ngay-rieng" config --format json >"$work/ngay-rieng.json"
[ "$(wal "$work/ngay.json") $(wal "$work/ngay-rieng.json")" = "-carchive_timeout=60 -carchive_timeout=300" ] \
  && ok "compose.env giãn được nhịp đẩy WAL; không khai thì 60 giây" || bad "SINGLE_WAL_SECONDS" "$(wal "$work/ngay.json") $(wal "$work/ngay-rieng.json")"
# Vector và loggen dừng cùng lúc, rồi siem-go, rồi ba kho cùng lúc.
grace() { jq -r "[.services | to_entries[] | select(.key | IN($1)) | .value.stop_grace_period | rtrimstr(\"s\") | if contains(\"m\") then (split(\"m\") | (.[0] | tonumber) * 60 + (.[1] | if . == \"\" then 0 else tonumber end)) else tonumber end] | max" "$work/ngay.json"; }
total=$(($(grace '"vector","loggen"') + $(grace '"siem-go"') + $(grace '"kafka","clickhouse","postgres"')))
unit=$(sed -n 's/^TimeoutStopSec=//p' "$work/ngay/siem-go.service")
[ "$unit" -gt "$total" ] && ok "systemd chờ $unit giây, Compose cần nhiều nhất $total" || bad "TimeoutStopSec" "$unit giây, Compose cần tới $total"
grep -q '^RemainAfterExit=yes$' "$work/ngay/siem-go.service" && ok "unit còn active sau khi compose up thoát" \
  || bad "RemainAfterExit" "thiếu thì systemd chạy ExecStop ngay sau khi lên"
units=0
for u in deploy/single/*.service deploy/single/*.timer; do
  made=$work/ngay/$(basename "$u")
  if [ -e "$made" ] && ! grep -qE '@DIR@|@USER@|@COMPOSE@|@PAUSE@' "$made"; then units=$((units + 1)); else bad "$(basename "$u")" "setup.sh không sinh ra, hay còn chỗ chưa điền"; fi
done
[ "$units" -ge 7 ] && ok "$units unit systemd đã điền thư mục cài" || bad "unit systemd" "chỉ có $units"

# --- Chuông canh: tạm dừng khi máy tắt hay ngủ ---
# Lệnh tạm dừng phải chạy sau khi siem-go và Docker đã dừng (nhịp đi sau nó bật chuông lại), và không được dính vào việc dừng siem-go.
p=$work/ngay/siem-go-heartbeat-pause.service
grep -q '^Before=docker.service siem-go.service$' "$p" && ! grep -qE '^(PartOf|BindsTo|Requires)=.*siem-go' "$p" \
  && ok "tắt máy thì chuông tạm dừng sau Docker, còn dừng siem-go thì không" || bad "$(basename "$p")" "sai thứ tự, hay dính vào siem-go.service"
# curl giả: ghi lại dòng lệnh và phần đọc từ stdin, không gọi ra ngoài.
mkdir "$work/gia"
printf '#!/bin/sh\nprintf "%%s\\n" "$*" >"%s/curl.args"\ncat >"%s/curl.stdin"\n' "$work" "$work" >"$work/gia/curl"
chmod 0755 "$work/gia/curl"
# pause <dòng của secrets.env…>: chạy heartbeat-pause.sh trên một thư mục cài chỉ có các dòng đó, với curl giả.
pause() {
  rm -rf "$work/chuong" "$work/curl.args" "$work/curl.stdin"
  mkdir "$work/chuong" && printf '%s\n' "$@" >"$work/chuong/secrets.env"
  PATH=$work/gia:$PATH deploy/single/heartbeat-pause.sh "$work/chuong" >/dev/null 2>&1
}
ma=0f3a1c2e-5b7d-4e9a-8c1b-2d4f6a8b0c1e
nhip=SIEM_NOTIFY_HEARTBEAT_URL=https://hc-ping.com/$ma
if pause "$nhip" SINGLE_HEARTBEAT_API_KEY=khoa-chuong-thu \
  && grep -qF "url = \"https://healthchecks.io/api/v3/checks/$ma/pause\"" "$work/curl.stdin" && grep -qF 'X-Api-Key: khoa-chuong-thu' "$work/curl.stdin" \
  && ! grep -qE "khoa-chuong-thu|$ma" "$work/curl.args"; then
  ok "heartbeat-pause.sh gọi đúng lệnh tạm dừng, khoá không nằm trên dòng lệnh"
else bad "heartbeat-pause.sh" "không gọi, gọi sai, hay để khoá trên dòng lệnh"; fi
pause SINGLE_HEARTBEAT_API_KEY=khoa-chuong-thu && [ ! -e "$work/curl.args" ] && ok "chưa khai chuông thì không làm gì" || bad "heartbeat-pause.sh" "gọi khi chưa khai chuông"
# Docker Compose nhận giá trị đặt trong dấu nháy và bỏ nháy đi, nên script đọc cùng tệp đó cũng phải vậy.
if pause "SIEM_NOTIFY_HEARTBEAT_URL=\"https://hc-ping.com/$ma\"" "SINGLE_HEARTBEAT_API_KEY='khoa-chuong-thu'" \
  && grep -qF "checks/$ma/pause\"" "$work/curl.stdin" && grep -qF 'X-Api-Key: khoa-chuong-thu"' "$work/curl.stdin"; then
  ok "giá trị đặt trong dấu nháy vẫn đọc đúng"
else bad "heartbeat-pause.sh" "giữ nguyên dấu nháy của secrets.env"; fi
! pause "$nhip" && [ ! -e "$work/curl.args" ] && ok "thiếu khoá API thì hỏng, và nói ra" || bad "heartbeat-pause.sh" "thiếu khoá mà vẫn thoát 0"
! pause SIEM_NOTIFY_HEARTBEAT_URL=https://vi-du.test/ping SINGLE_HEARTBEAT_API_KEY=k && [ ! -e "$work/curl.args" ] \
  && ok "chuông của dịch vụ khác thì không gửi khoá đi đâu" || bad "heartbeat-pause.sh" "gửi khoá tới một địa chỉ lạ"
# Bản cài của siemctl cất mỗi bí mật một tệp trong secrets/, không có secrets.env.
rm -rf "$work/chuong" "$work/curl.args" "$work/curl.stdin"
mkdir -p "$work/chuong/secrets"
printf 'https://hc-ping.com/%s' "$ma" >"$work/chuong/secrets/SIEM_NOTIFY_HEARTBEAT_URL"
printf 'khoa-chuong-thu\n' >"$work/chuong/secrets/SINGLE_HEARTBEAT_API_KEY"
if PATH=$work/gia:$PATH deploy/single/heartbeat-pause.sh "$work/chuong" >/dev/null 2>&1 \
  && grep -qF "checks/$ma/pause\"" "$work/curl.stdin" && grep -qF 'X-Api-Key: khoa-chuong-thu"' "$work/curl.stdin"; then
  ok "bản cài của siemctl: chuông đọc từ secrets/"
else bad "heartbeat-pause.sh" "không đọc được secrets/"; fi

# --- Tệp nhúng vào image ---
# .dockerignore là danh sách cho phép: một tệp go:embed thiếu ở đó thì `make image` hỏng mà `go build` trên máy vẫn xanh.
missing=
for pattern in $(sed -n 's|^//go:embed ||p' deploy/embed.go); do
  for f in deploy/$pattern; do
    allowed=
    while read -r rule; do
      case $rule in '!'*) if [[ $f == ${rule#!} ]]; then allowed=1; fi ;; esac
    done <.dockerignore
    [ -n "$allowed" ] || missing="$missing $f"
  done
done
[ -z "$missing" ] && ok "mọi tệp deploy/embed.go nhúng đều vào được image" || bad ".dockerignore" "thiếu:$missing"

# --- Khôi phục thử ---
# Chỗ tạm chạy cạnh bản thật: không được trùng cổng, không được đẩy WAL, và phải dùng đúng image của bản thật.
SINGLE_PGBACKREST_CONF=x VERIFY_CLICKHOUSE_PASSWORD=khoa-thu-tam \
  docker compose -f deploy/single/verify.compose.yaml --project-name siem-go-verify-thu --profile '*' config --format json >"$work/verify.json"
v() { jq -r "$1" "$work/verify.json"; }
[ -z "$(v '.services[].ports // [] | .[] | select(.host_ip != "127.0.0.1" or .published != null) | .target')" ] \
  && ok "chỗ khôi phục thử chỉ mở cổng ngẫu nhiên trên 127.0.0.1" || bad "cổng của chỗ khôi phục thử" "cố định, hay mở ra ngoài"
[ "$(archiving "$work/verify.json")" = off ] && ok "PostgreSQL dựng lại có archive_mode=off" || bad "verify.compose.yaml" "PostgreSQL dựng lại đẩy WAL vào kho của bản thật"
[ "$(v .services.clickhouse.image)" = "$(q .services.clickhouse.image)" ] && ok "chỗ khôi phục thử cùng image ClickHouse với bản thật" \
  || bad "image của verify.compose.yaml" "$(v .services.clickhouse.image)"
if grep -q khoa-thu-tam "$work/verify.json"; then bad "mật khẩu kho tạm" "hiện trong cấu hình đã ghép"; else ok "mật khẩu kho tạm không hiện trong cấu hình đã ghép"; fi

inside=$(mktemp -u "$root/single-config-check.XXXXXX") # chỉ là một cái tên chưa ai dùng, không tạo gì
if deploy/single/setup.sh "$inside" >/dev/null 2>&1 || [ -e "$inside" ]; then
  bad "setup.sh" "chịu ghi vào cây mã, xoá tay $inside"
else
  ok "setup.sh từ chối thư mục trong cây mã"
fi

# setup.sh khi openssl hỏng ở mật khẩu thứ hai: phải dừng, không để lại secrets.env có chỗ rỗng.
mkdir "$work/bin"
cat >"$work/bin/openssl" <<SH
#!/usr/bin/env bash
if [ "\$1" = rand ]; then echo x >>"$work/rand"; [ "\$(wc -l <"$work/rand")" -ne 2 ] || exit 1; fi
exec "$(command -v openssl)" "\$@"
SH
chmod +x "$work/bin/openssl"
if PATH="$work/bin:$PATH" deploy/single/setup.sh "$work/hong" >/dev/null 2>&1 || [ -e "$work/hong/secrets.env" ]; then
  bad "setup.sh khi openssl hỏng" "vẫn ghi secrets.env"
else
  ok "openssl hỏng giữa chừng thì setup.sh dừng, không ghi mật khẩu rỗng"
fi

# Mất khoá của cửa nhận thì có cặp mới khớp nhau, do CA cũ ký. Cất ca.key đi thì không sinh khoá CA lạ; tới
# lúc phải ký mới đòi nó.
crt=$work/cai/certs
rm "$crt/ingest.key"
deploy/single/setup.sh "$work/cai" >/dev/null
if [ "$(openssl pkey -in "$crt/ingest.key" -pubout)" = "$(openssl x509 -in "$crt/ingest.crt" -pubkey -noout)" ] \
  && openssl verify -CAfile "$crt/ca.crt" "$crt/ingest.crt" >/dev/null 2>&1; then
  ok "mất ingest.key thì cấp lại cả cặp"
else
  bad "cấp lại chứng chỉ" "ingest.key và ingest.crt không khớp nhau hay không do CA cũ ký"
fi
rm "$crt/ca.key"
deploy/single/setup.sh "$work/cai" >/dev/null && [ ! -e "$crt/ca.key" ] \
  && ok "cất ca.key đi thì setup.sh vẫn chạy lại được, không sinh khoá CA khác" || bad "ca.key" "bị sinh lại, không khớp ca.crt"
rm "$crt/ingest.crt"
said=$(deploy/single/setup.sh "$work/cai" 2>&1 >/dev/null) && bad "thiếu ca.key khi phải ký" "setup.sh vẫn thoát 0"
[[ $said == *"$crt/ca.key"* ]] && ok "phải ký mà thiếu ca.key thì nói rõ" || bad "thiếu ca.key khi phải ký" "không nói lý do: '$said'"

exit "$fail"
