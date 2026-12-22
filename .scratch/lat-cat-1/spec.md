# Lát cắt 1: từ một dòng sshd tới đúng một cảnh báo

Status: wontfix
Loại: feature
Khu vực: ingest, normalize, storage, query, detect, alert, api, loggen, ops

**Đã ngừng ngày 22/12/2026.** ddevtk duyệt spec này rồi đổi hướng cùng ngày: giữ Kafka, làm sản phẩm HA (ADR-0020, 0021). Spec và ticket mới sẽ ở `.scratch/giai-doan-0/` và `.scratch/giai-doan-1/`. Các ticket ghi `needs-triage` có phần nội dung dùng lại được; đừng làm chúng theo bản này.

Spec này gồm bước 0 (ticket 01–03) và bước 1 (ticket 04–15) của [docs/plan.md](../../docs/plan.md). Thiết kế: [LLD 01](../../docs/thiet-ke/01-lat-cat-dau.md). Hình chung và bất biến: [kien-truc.md](../../docs/kien-truc.md).

## Tiêu chí thoát

Mỗi tiêu chí là một test chạy trong CI, tên test ở LLD mục 16.

1. Phát một kịch bản `ssh-bruteforce` có giờ bắt đầu cố định: **đúng một** cảnh báo, đúng IP trong tệp đáp án, đúng số lần hỏng.
2. `kill -9` ngay sau khi client nhận 200, bật lại: số dòng trong kho bằng số đã báo nhận.
3. Dừng ClickHouse: client nhận 503, không có 200 nào; bật lại thì chạy tiếp mà không khởi động lại siem-go.
4. Token sai: 401, không dòng nào vào kho. Thân tự khai nguồn khác: nguồn vẫn theo token.
5. Dòng rác thành Base Event, đọc lại được bản gốc.
6. Chạy lại cùng cửa sổ: không có cảnh báo thứ hai.

## Vì sao làm lát này trước

Mỗi phần riêng lẻ (HTTP, kho, truy vấn, lịch) đều dễ. Phần khó nằm ở chỗ nối: ai giữ dữ liệu lúc kho chết, chạy lại thì có trùng không, tắt giữa chừng thì mất gì. Lát cắt mỏng đi qua mọi chỗ nối một lần, nên sai ở đâu thì lộ sớm.

## Kết quả ddevtk thấy được

| Sau ticket | Chạy được gì |
|---|---|
| 03 | `make lab-up` nhẹ hơn hẳn; `siemctl migrate up` tạo lược đồ mới |
| 06 | `curl` gửi một dòng log, đọc lại nó trong ClickHouse |
| 10 | `siemctl query` trả lời "IP nào đăng nhập hỏng nhiều nhất" |
| 13 | `make run`, `loggen`, chờ một phút, thấy cảnh báo |
| 14 | Cả sáu tiêu chí xanh trong CI |

## Việc xong chung cho mọi ticket

Không nhắc lại trong từng ticket:

- [ ] `make check` xanh; ticket chạm kho thì `make test-integration` cũng xanh
- [ ] Mọi hàm mới và hàm bị sửa có comment đầy đủ (`docs/quy-tac-code.md` mục 7); comment trỏ tài liệu cũ trong tệp bị sửa thì sửa luôn
- [ ] Làm khác LLD thì sửa LLD trong cùng commit
- [ ] Bảng gói và target ở `docs/kien-truc.md` mục 3 đổi trạng thái đúng ("mới (NN)" thành "có"; dòng "gỡ (NN)" bị xoá), `make docs-check` xanh
- [ ] Bài học ở `docs/bai-hoc/lat-cat-1/`, đúng khuôn trong [docs/bai-hoc/README.md](../../docs/bai-hoc/README.md), trong cùng commit

## Ticket

| # | Ticket | Chặn bởi | Bài học |
|---|---|---|---|
| 01 | [Gỡ Kafka và đường ống cũ](issues/01-go-kafka.md) | | Đồ thị import, xoá mã có test giữ |
| 02 | [Sự kiện chỉ còn nguồn](issues/02-su-kien-chi-con-nguon.md) | 01 | Kiểu dữ liệu chặn lỗi, refactor theo trình biên dịch |
| 03 | [Lược đồ mới và migration](issues/03-luoc-do-moi.md) | 01 | `embed`, `io/fs` và migration |
| 04 | [Nguồn và token](issues/04-nguon-va-token.md) | 03 | `crypto/rand`, băm, lỗi sentinel |
| 05 | [Ghi sự kiện vào ClickHouse](issues/05-ghi-clickhouse.md) | 02, 03 | Interface nhỏ ở phía người dùng, `errors.As` |
| 06 | [`POST /ingest`](issues/06-post-ingest.md) | 04, 05 | `net/http`: handler, middleware, thân yêu cầu |
| 07 | [loggen gửi HTTP](issues/07-loggen-http.md) | 02 | HTTP client, `100-continue`, gửi lại |
| 08 | [Gom lô, trần, tắt êm](issues/08-gom-lo.md) | 06 | Channel, `select`, gom lô |
| 09 | [Ngôn ngữ truy vấn](issues/09-ngon-ngu-truy-van.md) | 02 | Lexer, parser đệ quy, type switch, fuzz |
| 10 | [Quét kho và `siemctl query`](issues/10-quet-kho-va-siemctl-query.md) | 05, 09 | `iter.Seq2` |
| 11 | [Cảnh báo: kho và API](issues/11-canh-bao-kho-va-api.md) | 02, 03 | `ServeMux`, middleware, upsert |
| 12 | [Một luật trên một cửa sổ](issues/12-mot-luat-mot-cua-so.md) | 10, 11 | Ghép interface, đọc YAML nghiêm ngặt |
| 13 | [Bộ lập lịch](issues/13-bo-lap-lich.md) | 12 | `time.Ticker`, `testing/synctest` |
| 14 | [E2E và diễn tập trong CI](issues/14-e2e-va-dien-tap.md) | 07, 08, 13 | Test tiến trình thật: `os/exec`, tín hiệu |
| 15 | [Không lộ nội dung log](issues/15-khong-lo-noi-dung-log.md) | 14 | `slog.LogValuer` |

```mermaid
flowchart LR
  T01[01] --> T02[02]
  T01 --> T03[03]
  T03 --> T04[04]
  T02 --> T05[05]
  T03 --> T05
  T04 --> T06[06]
  T05 --> T06
  T02 --> T07[07]
  T06 --> T08[08]
  T02 --> T09[09]
  T05 --> T10[10]
  T09 --> T10
  T02 --> T11[11]
  T03 --> T11
  T10 --> T12[12]
  T11 --> T12
  T12 --> T13[13]
  T07 --> T14[14]
  T08 --> T14
  T13 --> T14
  T14 --> T15[15]
```

Đường dài nhất: 01 → 02 → 05 → 10 → 12 → 13 → 14 → 15.

## Ngoài phạm vi

TLS, syslog, WAL, khoá idempotency, API tìm kiếm, web, người dùng và quyền, sửa luật khi đang chạy, cửa sổ gối nhau, lệnh truy vấn ngoài `stats` và `where`. Chỗ của từng thứ ở `docs/plan.md` mục 4.

## Phần còn giá trị của kế hoạch cũ

Kế hoạch cũ (`phase-0`, `phase-1`) đã xoá khỏi `.scratch/` ngày 22/12/2026; git vẫn giữ. Sáu ticket của nó chưa xong lúc xoá:

| Ticket cũ của phase-1 | Phần còn giá trị đi đâu |
|---|---|
| 08 Detection Scheduler | Ticket 12, 13 |
| 10 E2E trong CI | Ticket 14 |
| 11 Dashboard Grafana | Bước 11; metric có từ ticket 06 |
| 12 Diễn tập Phase 1 | Ticket 14 |
| 13 Test T-17 | Ticket 15 |
| 14 Đối chiếu quy trình | Không còn: quy trình sản phẩm cũ đã hết hiệu lực |
