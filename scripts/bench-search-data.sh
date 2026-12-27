#!/usr/bin/env bash
# Dữ liệu đo tìm kiếm của LLD 08 (NFR-21), sinh thẳng trong ClickHouse của lab, vào database riêng siem_bench:
#
#   scripts/bench-search-data.sh load [số triệu dòng]   # mặc định 86.4: 24 giờ ở 1.000 sự kiện mỗi giây
#   scripts/bench-search-data.sh drop                   # xoá cả database, trả lại đĩa
#
# Cần lab đang chạy. Dữ liệu tất định theo số thứ tự dòng, nên chạy lại ra đúng bộ cũ: 24 giờ của ngày 20/12/2026
# (UTC), bốn loại nguồn theo tỉ lệ sshd 40%, nginx 30%, tường lửa 20%, sysmon 10%, 50.000 địa chỉ, 2.000 tài khoản,
# và 100.000 dòng cuối là bản gửi lại của 100.000 sự kiện đầu (cùng event_id), để hai cách đếm phải khác nhau khi
# đếm dòng.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."
eval "$(make -s lab-env)"
url=${SIEM_BENCH_CLICKHOUSE_URL:-http://127.0.0.1:8124/}

# ch <câu>: chạy một câu bằng tài khoản quản trị của lab; lỗi của máy chủ in ra và thoát khác 0. Mật khẩu đi qua
# tệp header, không qua dòng lệnh.
ch() {
  curl -sS --fail-with-body -H "X-ClickHouse-User: $SIEM_CLICKHOUSE_ADMIN_USER" \
    -H @<(printf 'X-ClickHouse-Key: %s\n' "$SIEM_CLICKHOUSE_ADMIN_PASSWORD") "$url" --data-binary "$1"
}

case "${1:-}" in
  drop)
    ch "DROP DATABASE IF EXISTS siem_bench SYNC"
    echo "bench: đã xoá siem_bench"
    exit 0
    ;;
  load) ;;
  *)
    echo "dùng: scripts/bench-search-data.sh load [số triệu dòng] | drop" >&2
    exit 2
    ;;
esac

millions=${2:-86.4}
total=$(awk -v m="$millions" 'BEGIN { printf "%d", m * 1000000 }')
dups=100000
[ "$total" -gt "$dups" ] || { echo "bench: cần hơn $dups dòng" >&2; exit 2; }
unique=$((total - dups))

ch "DROP DATABASE IF EXISTS siem_bench SYNC"
ch "CREATE DATABASE siem_bench"
# Cùng cột, chỉ mục, khoá phân vùng, khoá sắp và cài đặt với bảng thật của lab; chỉ đổi tên database, kể cả trong
# đường dẫn của Keeper, để hai bảng không coi nhau là hai bản sao.
ddl=$(ch "SHOW CREATE TABLE siem.events FORMAT TabSeparatedRaw")
ddl=${ddl//CREATE TABLE siem.events/CREATE TABLE siem_bench.events}
ddl=${ddl//\/siem\/events/\/siem_bench\/events}
ch "$ddl"

# insert <dòng đầu> <số dòng>: một lô. n là số thứ tự sự kiện; n >= unique lặp lại sự kiện n - unique.
insert() {
  ch "INSERT INTO siem_bench.events
      (event_id, source_id, source_auth, time, received_at, ingest_time, class_uid, category_uid, activity_id, type_uid,
       severity_id, status_id, ocsf_version, parser, parser_version, storage_class, expires_at, user_name, src_ip,
       src_port, dst_ip, dst_port, device_hostname, process_name, process_cmd_line, raw_data, ocsf_json, partition, offset)
    WITH
      number AS row,
      toUInt64(if(row >= $unique, row - $unique, row)) AS n, -- thiếu toUInt64 thì if() trả Variant, và cùng n băm ra hai mã
      toDateTime64('2026-12-20 00:00:00', 3, 'UTC') + toIntervalMillisecond(intDiv(n * 86400000, $unique)) AS at,
      n % 10 AS kind,
      multiIf(kind < 4, 3002, kind < 7, 4002, kind < 9, 4001, 1007) AS class,
      multiIf(kind < 4, 'bastion', kind < 6, 'web-01', kind < 7, 'web-02', kind < 9, 'fw-01', 'win-01') AS src,
      multiIf(kind < 4, 'sshd', kind < 7, 'nginx', kind < 9, 'firewall', 'sysmon') AS parsed_by,
      if(cityHash64(n, 1) % 10 = 0, cityHash64(n, 2) % 100, cityHash64(n, 3) % 50000) AS host_no,
      concat(toString(11 + intDiv(host_no, 256) % 200), '.', toString(host_no % 256), '.', toString(intDiv(host_no, 7) % 256), '.', toString(1 + host_no % 250)) AS ip,
      if(cityHash64(n, 4) % 8 = 0, ['root', 'admin', 'deploy'][1 + cityHash64(n, 5) % 3], concat('user', toString(cityHash64(n, 6) % 2000))) AS who,
      toUInt16(1024 + cityHash64(n, 7) % 60000) AS port,
      cityHash64(n, 8) % 10 < 7 AS failed,
      formatDateTime(at, '%b %e %H:%i:%S') AS stamp,
      multiIf(
        kind < 4, concat(stamp, ' bastion sshd[', toString(1000 + cityHash64(n, 9) % 30000), ']: ', if(failed, 'Failed password for ', 'Accepted publickey for '), who, ' from ', ip, ' port ', toString(port), ' ssh2'),
        kind < 7, concat(ip, ' - ', who, ' [', formatDateTime(at, '%d/%b/%Y:%H:%i:%S +0000'), '] \"GET /api/v1/items/', toString(cityHash64(n, 10) % 100000), '?q=', hex(cityHash64(n, 11) % 1000000), ' HTTP/1.1\" ', if(failed, '404 ', '200 '), toString(cityHash64(n, 12) % 90000), ' \"-\" \"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36\"'),
        kind < 9, concat(stamp, ' fw-01 kernel: action=', if(failed, 'deny', 'allow'), ' proto=tcp src=', ip, ' dst=10.0.', toString(cityHash64(n, 13) % 16), '.', toString(1 + cityHash64(n, 14) % 250), ' sport=', toString(port), ' dport=', toString([22, 80, 443, 3389, 8080][1 + cityHash64(n, 15) % 5]), ' bytes=', toString(cityHash64(n, 16) % 1000000)),
        concat('<Event><EventID>1</EventID><Computer>win-01</Computer><User>', who, '</User><Image>C:\\\\Windows\\\\System32\\\\', ['cmd.exe', 'powershell.exe', 'svchost.exe', 'rundll32.exe'][1 + cityHash64(n, 17) % 4], '</Image><CommandLine>-id ', toString(cityHash64(n, 18) % 1000000), '</CommandLine><Hashes>SHA256=', hex(SHA256(toString(n))), '</Hashes></Event>')
      ) AS raw
    SELECT
      sipHash128(n), src, 'token', at, at + toIntervalMillisecond(200), at + toIntervalMillisecond(900),
      class, intDiv(class, 1000), 1, class * 100 + 1, 1, if(failed, 2, 1), '1.3.0', parsed_by, '1', 1,
      toDateTime('2035-01-01 00:00:00', 'UTC'), who, toIPv6(concat('::ffff:', ip)), port,
      toIPv6(concat('::ffff:10.0.', toString(cityHash64(n, 13) % 16), '.', toString(1 + cityHash64(n, 14) % 250))),
      toUInt16([22, 80, 443, 3389, 8080][1 + cityHash64(n, 15) % 5]), src,
      multiIf(kind < 4, 'sshd', kind < 7, 'nginx', kind < 9, '', 'cmd.exe'),
      if(kind = 9, concat('-id ', toString(cityHash64(n, 18) % 1000000)), ''),
      raw,
      concat('{\"class_uid\":', toString(class), ',\"category_uid\":', toString(intDiv(class, 1000)), ',\"activity_id\":1,\"severity_id\":1,\"status_id\":', if(failed, '2', '1'),
             ',\"time\":', toString(toUnixTimestamp64Milli(at)), ',\"metadata\":{\"version\":\"1.3.0\",\"product\":{\"name\":\"', parsed_by, '\"}},\"src_endpoint\":{\"ip\":\"', ip, '\",\"port\":', toString(port), '},\"user\":{\"name\":\"', who, '\"},\"device\":{\"hostname\":\"', src, '\"}}'),
      toUInt16(n % 12), row
    FROM numbers($1, $2)"
}

step=1000000
for ((start = 0; start < total; start += step)); do
  count=$((total - start < step ? total - start : step))
  insert "$start" "$count"
  if ((start / step % 10 == 9)); then echo "bench: $((start + count)) dòng"; fi
done

ch "SELECT 'bench: ' || toString(sum(rows)) || ' dòng, ' || formatReadableSize(sum(bytes_on_disk)) || ', ' || toString(round(sum(bytes_on_disk) / sum(rows), 1)) || ' byte mỗi dòng' FROM system.parts WHERE active AND database = 'siem_bench' AND table = 'events'"
