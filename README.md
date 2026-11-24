# mini-siem

Một SIEM (Security Information and Event Management) thu nhỏ viết bằng Go: thu thập, chuẩn hoá, lưu trữ và phân tích log và sự kiện bảo mật của nhiều khách hàng (tenant).

Đây là dự án học trong 30 ngày, đi từ con số 0 về Go tới một pipeline log có kiến trúc giống hệ thống thật. Kế hoạch và bài học từng ngày nằm trong [`docs/`](docs/plan.md).

## Kiến trúc (đích đến của ngày 28)

```
loggen (sshd, nginx, Sysmon, firewall CEF + kịch bản tấn công)
   │ syslog TCP/TLS · HTTP · Filebeat · Vector
   ▼
collector ─raw─► Kafka ─► normalizer: parse → ECS → GeoIP/IOC
                              │ events.normalized (Protobuf)
          ┌───────────────────┼────────────────────┐
     indexer-es → ES     indexer-ch → ClickHouse   detector → alerts
          └──────────── query-api ─────────────────┘
```

## Đã có

| Ngày | Thành phần | Trạng thái |
|---|---|---|
| 1 | `loggen`: sinh log 4 nguồn, 4 kịch bản tấn công, 3 định dạng | ✅ |

## Chạy thử

Cần Go 1.25+.

```sh
make            # xem các lệnh
make check      # gofmt + vet + test
make loggen     # sinh log mẫu 10 giây

go run ./cmd/loggen -h
go run ./cmd/loggen -rate 1000 -format rfc3164 -out /tmp/siem.log -truth /tmp/truth.jsonl
```
