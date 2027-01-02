#!/usr/bin/env bash
# Kiểm cấu hình của lab nhiều bản mà không dựng gì (LLD 15 mục 9.1). Nằm trong `make check`. Cần Docker để chạy
# `haproxy -c`; không cần lab. Dùng chứng chỉ sinh vào thư mục tạm, nên không đụng deploy/lab/certs-multi.
#
# Các kiểm, mỗi kiểm một dòng "ok" hoặc "HỎNG":
#   1. CA ký được mọi tên và địa chỉ cần, và không ký được tên khác.
#   2. HAProxy nhận cấu hình; sai một từ thì scripts/lab-multi.sh check thoát lỗi, tức phép kiểm này có bắt được lỗi.
#   3. Không service nào mở cổng ra máy, chạy privileged, thiếu trần bộ nhớ hay giữ quyền thừa; mạng multi là internal.
#   4. Đủ 13 tiến trình Go, mỗi tiến trình một volume riêng, cổng quản trị ở mạng multi, hạn dừng dài hơn hạn tắt êm.
#   5. Không tiến trình nào đặt `instance`, ở cả biến môi trường lẫn siem.yaml.
#   6. HAProxy kiểm chứng chỉ của từng máy, đúng tên của máy đó.
#   7. Hai tệp HAProxy và Compose nói cùng địa chỉ; trusted_proxies gồm mọi máy cân bằng tải.
set -euo pipefail

root="$(git rev-parse --show-toplevel)"
cd "$root"
docker info >/dev/null 2>&1 || { echo "multi-config-check: KHÔNG CHẠY, cần Docker" >&2; exit 1; }

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fail=0
# ok <điều đã kiểm>, bad <điều đã kiểm> <thấy gì>: in kết quả một kiểm; bad làm script thoát 1 ở cuối.
ok()  { printf 'ok    %s\n' "$1"; }
bad() { printf 'HỎNG  %s: %s\n' "$1" "$2"; fail=1; }
# empty <điều đã kiểm> <danh sách vi phạm>: đạt khi danh sách rỗng.
empty() { if [ -z "$2" ]; then ok "$1"; else bad "$1" "${2//$'\n'/ }"; fi; }

export MULTI_CERTS="$work/certs" MULTI_IMAGE=siem-go:khong-dung-toi
cfg=deploy/lab/lb/haproxy.cfg

# --- Chứng chỉ ---
scripts/lab-multi-certs.sh "$work/certs" >/dev/null
broken=""
for c in lb ingest-1 ingest-2 ingest-3 api-1 api-2; do
  openssl verify -CAfile "$work/certs/ca.crt" -verify_hostname siem.multi.lab "$work/certs/$c.crt" >/dev/null 2>&1 || broken+="$c "
done
empty "CA ký được sáu chứng chỉ, cái nào cũng mang siem.multi.lab" "$broken"
(
  . scripts/certs.sh
  certs_issue "$work/certs" "$work/la" "/CN=la" serverAuth "$(certs_san multi.lab.example 172.31.86.99)" >/dev/null
)
if openssl verify -CAfile "$work/certs/ca.crt" "$work/la.crt" >/dev/null 2>&1; then
  bad "giới hạn tên của CA" "ký được cho multi.lab.example và 172.31.86.99"
else
  ok "CA không ký được tên và địa chỉ ngoài danh sách"
fi
loose=$(find "$work/certs" \( -name '*.key' -o -name '*.pem' \) -perm /077)
empty "khoá chỉ chủ sở hữu đọc được" "$loose"

# --- HAProxy ---
if said=$(scripts/lab-multi.sh check 2>&1); then ok "HAProxy và Compose nhận cấu hình"; else bad "scripts/lab-multi.sh check" "$said"; fi
sed 's/balance leastconn/balance leastcon/' $cfg >"$work/sai.cfg"
if MULTI_HAPROXY_CFG="$work/sai.cfg" scripts/lab-multi.sh check >"$work/sai.out" 2>&1; then
  bad "cấu hình HAProxy sai một từ" "check vẫn thoát 0"
elif grep -q leastcon "$work/sai.out"; then
  ok "cấu hình HAProxy sai một từ thì check thoát lỗi và nói đúng chỗ"
else
  bad "cấu hình HAProxy sai một từ" "check hỏng vì lý do khác: $(head -3 "$work/sai.out")"
fi
# Mỗi dòng server phải đòi đúng tên của chính nó, và mọi nhóm nối bằng TLS phải đòi kiểm chứng chỉ.
names=$(awk '$1 == "server" && !/send-proxy/ && $4 != "sni" { print $2 } $1 == "server" && $4 == "sni" && $5 != "str(" $2 ".multi.lab)" { print $2 }' $cfg)
empty "HAProxy đòi đúng tên trong chứng chỉ của từng máy" "$names"
if grep -q 'ssl-server-verify required' $cfg && ! grep -q 'verify none' $cfg; then
  ok "HAProxy luôn kiểm chứng chỉ của máy phía sau"
else
  bad "ssl-server-verify" "phải là required, và không nhóm nào được 'verify none'"
fi

# --- Compose ---
scripts/lab-multi.sh compose config --format json >"$work/config.json"
# q <biểu thức jq>: đọc cấu hình Compose đã ghép.
q() { jq -r "$1" "$work/config.json"; }
[ "$(q .name)" = siem-go-multi ] && ok "tên dự án siem-go-multi" || bad "tên dự án" "$(q .name)"
empty "không service nào mở cổng, chạy privileged hay dùng mạng của máy" \
  "$(q '.services | to_entries[] | select((.value.ports // []) != [] or .value.privileged or .value.network_mode == "host") | .key')"
empty "service nào cũng có trần bộ nhớ, trần CPU và bỏ hết quyền mặc định" \
  "$(q '.services | to_entries[] | select((.value.mem_limit // "0") == "0" or (.value.cpus // 0) == 0 or .value.cap_drop != ["ALL"]
    or .value.security_opt != ["no-new-privileges:true"]) | .key')"
empty "chỉ container giữ không gian mạng có quyền thêm" \
  "$(q '.services | to_entries[] | select(.value.cap_add and (.key | test("^(lb|node)-[0-9]$") | not)) | .key')"
[ "$(q '.networks.multi.internal')" = true ] && ok "mạng multi không có đường ra ngoài" || bad "mạng multi" "không phải internal"
[ "$(q '.networks.lab | "\(.external) \(.name)"')" = "true siem-go-lab_default" ] && ok "mạng của lab chỉ được nối vào" || bad "mạng lab" "phải là external"
empty "image kéo từ mạng đều ghim digest" \
  "$(q '.services[].image' | sort -u | grep -vE '^(siem-go-lab-keepalived:local|siem-go:khong-dung-toi)$|@sha256:' || true)"

go='.services | to_entries[] | select(.value.image == "siem-go:khong-dung-toi")'
count=$(q "$go | .value.command[0]" | sort | uniq -c | awk '{ print $2 "=" $1 }' | paste -sd' ')
[ "$count" = "-target=api=2 -target=event-sink=2 -target=ingest=3 -target=jobs=2 -target=matcher=2 -target=normalizer=2" ] \
  && ok "đủ 13 tiến trình Go" || bad "số tiến trình Go" "$count"
volumes=$(q "$go | .value.volumes[] | select(.target == \"/var/lib/siem-go\") | .type + \" \" + .source" | sort -u | grep -c '^volume ')
[ "$volumes" = 13 ] && ok "mỗi tiến trình một state_dir riêng" || bad "state_dir" "thấy $volumes volume khác nhau, muốn 13"
empty "cổng quản trị chỉ nghe ở mạng multi" \
  "$(q "$go | select((.value.environment.SIEM_ADMIN_ADDR // \"\") | test(\"^172[.]31[.]86[.][0-9]+:9464$\") | not) | .key")"
empty "hạn dừng dài hơn 30 giây tắt êm" "$(q "$go | select(.value.stop_grace_period != \"35s\") | .key")"
if q "$go | .value.environment | keys[]" | grep -q '^SIEM_INSTANCE$' || grep -qE '^instance:' deploy/lab/multi/siem.yaml; then
  bad "khoá instance" "có đặt; lúc tắt êm tiến trình sẽ không rời nhóm Kafka"
else
  ok "không tiến trình nào đặt khoá instance"
fi
# Khoá của từng tiến trình không nằm trong cấu hình đã ghép: `docker inspect` in ra được thứ đó.
if grep -q 'PRIVATE KEY' "$work/config.json"; then bad "khoá TLS" "hiện trong cấu hình đã ghép"; else ok "không khoá TLS nào trong cấu hình đã ghép"; fi

# Địa chỉ viết ở ba tệp: Compose, haproxy.cfg, siem.yaml.
want=$(q "$go | select(.key | test(\"^(ingest|api)-\")) | .key + \" \" + (.value.environment.SIEM_INGEST_HTTP_ADDR // .value.environment.SIEM_API_LISTEN_ADDR)" | sort -u)
got=$(awk '$1 == "server" && $4 == "sni" { print $2, $3 }' $cfg | sort -u)
[ "$want" = "$got" ] && ok "HAProxy gọi đúng địa chỉ của ba ingest và hai api" || bad "địa chỉ trong haproxy.cfg" "$got; Compose nói $want"
for key in ingest api; do
  trusted=$(awk -v key="$key:" '$1 == key && !/^ / { on = 1; next } /^[a-z]/ { on = 0 } on && /trusted_proxies/' deploy/lab/multi/siem.yaml)
  absent=""
  while read -r ip; do [[ $trusted == *"$ip/32"* ]] || absent+="$ip "; done \
    < <(q '.services | to_entries[] | select(.key | test("^lb-")) | .value.networks.multi.ipv4_address')
  empty "$key.trusted_proxies gồm mọi máy cân bằng tải" "$absent"
done

exit "$fail"
