# siem-go

Một SIEM viết bằng Go cho một tổ chức: nhận log bảo mật, chuẩn hoá về [OCSF](https://schema.ocsf.io/), lưu, tìm kiếm bằng ngôn ngữ riêng, chạy luật phát hiện và quản lý cảnh báo.

Dự án là một cách **học Go**: dựng lại hành vi của [nano](https://github.com/nano-rs/nano), một SIEM mã mở, bằng thiết kế và mã của riêng mình. Không có dòng mã nào của nano ở đây. Đây không phải sản phẩm để chạy thật.

## Trạng thái

Đang ở **bước 0**: thiết kế mới chờ duyệt, mã trong repo còn là của kiến trúc cũ (nhiều tenant, Kafka) và sẽ được dọn ở ba ticket đầu.

| Có ngay | Việc |
|---|---|
| `loggen` | Sinh log sshd, nginx, Sysmon, firewall, kèm bốn kịch bản tấn công và tệp đáp án |
| Parser `sshd`, `syslog` | Dòng log thành sự kiện OCSF |
| Lab, CI | Compose, linter, kiểm lỗ hổng, kiểm sơ đồ |

## Đích của lát cắt đầu

```text
loggen ──HTTP + token──▶ ingest ──▶ ClickHouse ◀── truy vấn ◀── bộ lập lịch luật
                                                                      │
                               curl ◀── API cảnh báo ◀── PostgreSQL ◀─┘
```

Phát một đợt dò mật khẩu SSH, thấy đúng một cảnh báo với đúng IP. `kill -9` ở bất kỳ lúc nào cũng không mất sự kiện đã báo nhận.

Các bước sau đó, tới một kho cột tự viết bằng Go thay ClickHouse, ở [docs/plan.md](docs/plan.md).

## Đọc gì trước

| Muốn biết | Đọc |
|---|---|
| Nó gồm những gì, một sự kiện đi đường nào | [docs/kien-truc.md](docs/kien-truc.md) |
| Đang làm gì, tiếp theo là gì | [docs/plan.md](docs/plan.md), [.scratch/lat-cat-1/spec.md](.scratch/lat-cat-1/spec.md) |
| Chi tiết lát cắt đầu | [docs/thiet-ke/01-lat-cat-dau.md](docs/thiet-ke/01-lat-cat-dau.md) |
| Vì sao chọn như vậy | [docs/adr/](docs/adr/README.md) |
| Học Go qua mã của dự án | [docs/bai-hoc/](docs/bai-hoc/README.md) |
| Từ này nghĩa là gì | [GLOSSARY.md](GLOSSARY.md) |

## Chạy thử

Cần Go 1.27 và Docker.

```sh
make            # xem các lệnh
make loggen     # sinh log mẫu 10 giây ra màn hình
make check      # mọi bước kiểm mà CI chạy
make lab-up     # dựng lab, chỉ nghe trên 127.0.0.1

go run ./cmd/loggen -rate 1000 -format rfc3164 -out /tmp/siem.log -truth /tmp/truth.jsonl
```

Mới dùng Docker thì xem [bài học Docker](docs/docker-mini-siem.md), viết khi lab còn Kafka.

## Đóng góp

Dự án có một người làm. Quy ước ở [CLAUDE.md](CLAUDE.md) và [docs/quy-trinh-ky-thuat.md](docs/quy-trinh-ky-thuat.md). Báo lỗ hổng theo [SECURITY.md](SECURITY.md).

## Giấy phép

MIT ([LICENSE](LICENSE)).
