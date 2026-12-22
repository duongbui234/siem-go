# Quy trình kỹ thuật siem-go

**Trạng thái:** Đề xuất, chờ ddevtk duyệt. Viết lại ngày 22/12/2026, thay bản 1.0 của sản phẩm thương mại.

Một người đọc và duyệt (ddevtk), một tác giả (Claude), một mục đích: học Go bằng cách dựng một thứ chạy đúng. Quy trình chỉ giữ phần tạo ra chất lượng hoặc dạy được điều gì đó. Đã bỏ: RFC có thời hạn góp ý, duyệt vận hành riêng, SLO và ngân sách lỗi, trực, nhánh phát hành, LTS, ký image, ánh xạ SSDF, ASVS, SLSA, pháp lý, beta, GA.

Số mục 2.3, 2.5, 3.1 và 3.4 giữ như bản cũ vì mã và tài liệu khác trỏ tới.

[plan.md](plan.md) nói làm gì và theo thứ tự nào; [quy-tac-code.md](quy-tac-code.md) nói viết từng dòng mã thế nào.

## 1. Nguyên tắc

| # | Nguyên tắc | Vì sao |
|---|---|---|
| QT-1 | Quyết định kiến trúc được máy kiểm khi có thể: `depguard`, `forbidigo`, test, `F-xx` | Quy tắc chỉ nằm trong tài liệu sẽ trôi |
| QT-2 | Có ngưỡng rõ để **không** phải viết tài liệu | Không có ngưỡng thì quy trình thành thủ tục |
| QT-3 | Phần đáng giá nhất của một thiết kế là phương án đã loại và hành vi khi hỏng | Đó cũng là phần học được nhiều nhất |
| QT-4 | Đo trước khi tin | Mọi câu "nhanh hơn", "không mất" có benchmark hoặc test |
| QT-5 | Mã mà người đọc chưa hiểu thì chưa xong | Mục đích là học. Bài học là một phần của ticket |

## 2. Thiết kế trước mã

### 2.1 Khi nào viết gì

| Thay đổi | Viết | ddevtk duyệt trước khi có mã |
|---|---|---|
| Sửa lỗi, refactor không đổi hành vi | Thân commit | Không |
| Đổi hành vi bên trong một gói | Sửa LLD trong cùng commit với mã | Không, trừ khi khác điều đã duyệt |
| Một bước mới của kế hoạch | LLD mới và các ticket | Có |
| Đổi hợp đồng (`quy-tac-code.md` mục 9), biên tin cậy, chiều phụ thuộc giữa các gói, thêm phần mềm hạ tầng | ADR, rồi sửa LLD | Có |

### 2.2 RFC

Không dùng nữa: với một người duyệt, ADR ở trạng thái Đề xuất làm đúng việc đó. [RFC-0001](rfc/README.md) giữ lại vì có số đo.

### 2.3 ADR

- Ở `docs/adr/NNNN-ten.md`, theo khuôn trong [adr/README.md](adr/README.md). Có mục **Xác nhận**: test, luật lint hay `F-xx` nào chứng minh quyết định đang được giữ. Không có cách kiểm bằng máy thì ghi vì sao.
- Trạng thái: Đề xuất, Chấp nhận (người duyệt, ngày), Từ chối, Bỏ, Bị thay bởi ADR-xxxx.
- ADR đã Chấp nhận không sửa nội dung. Muốn đổi thì viết ADR mới "Thay thế ADR-xxxx" và thêm đúng một dòng "Bị thay bởi" vào bản cũ.

### 2.4 LLD

Một LLD cho mỗi bước, ở `docs/thiet-ke/NN-ten.md`, theo [khuôn](mau/lld.md). Nó phải đủ để người khác viết mã mà không phải đoán: dạng của yêu cầu và phản hồi, lược đồ, interface, trần, thứ tự các bước, hành vi khi từng thứ hỏng. DDL và câu SQL trong LLD phải **đã chạy** trên phiên bản thật trước khi xin duyệt.

### 2.5 Tiêu chí đủ thiết kế

LLD đủ để bắt đầu viết mã khi trả lời được cả 11 câu. Danh sách nằm ở đầu khuôn LLD.

1. Mục tiêu, không phải mục tiêu; `INV-xx`, `NFR-xx` nào liên quan.
2. Phương án đã loại, kèm lý do.
3. Hợp đồng đã chạy thử trên phiên bản thật.
4. Trình tự có nhánh lỗi; mỗi phụ thuộc chết hoặc chậm thì sao.
5. Danh tính lấy từ đâu; `T-xx` mới đã vào mô hình đe doạ.
6. Mọi trần có số, và có hành vi khi chạm.
7. Metric và log nào cho biết nó đang chạy đúng.
8. Kế hoạch test, gồm ca hỏng.
9. Chuyển từ mã hiện có sang thế nào mà cây mã luôn xanh.
10. Việc còn mở không chặn mã; việc nào chặn thì đã thử trước.
11. ddevtk đã duyệt.

## 3. Tổ chức codebase

### 3.1 Cây thư mục

```text
siem-go/
├── cmd/
│   ├── siem-go/          # binary server duy nhất; main.go chỉ gọi internal/app
│   ├── siemctl/          # CLI quản trị: migrate, nguồn, token, truy vấn
│   └── loggen/           # sinh log và kịch bản tấn công
├── internal/             # các gói: bảng ở docs/kien-truc.md mục 3.2
├── content/rules/        # tệp luật (từ ticket 12)
├── migrations/
│   ├── clickhouse/       # NNNN_ten.{up,down}.sql, accounts.sql
│   └── postgres/         # bootstrap.sql, siem/NNNNN_ten.sql (khuôn goose)
├── deploy/lab/           # Compose của lab
├── docs/                 # bảng tài liệu ở docs/plan.md mục 3
├── .scratch/             # spec và ticket
├── scripts/              # chạy qua Makefile
└── tools/go.mod          # công cụ dev, tách khỏi go.mod của sản phẩm
```

- Không có `pkg/`: không ai ngoài repo import mã này.
- `cmd/<binary>/main.go` chỉ nối tín hiệu, cờ và mã thoát, để mọi thứ khác test được.
- `internal/platform` không import gói nghiệp vụ.
- Test tích hợp nằm cùng gói, tên `*_integration_test.go`, build tag `integration`.
- Bộ mẫu fuzz ở `testdata/fuzz/` cạnh gói được fuzz.

### 3.2 Lệnh Make

`make` không tham số in danh sách. Ba lệnh dùng hằng ngày:

| Lệnh | Việc |
|---|---|
| `make check` | Mọi bước kiểm mà CI chạy khi push, trừ test tích hợp |
| `make lab-up`, `make lab-down` | Dựng và dọn lab |
| `make test-integration` | Test trên lab đang chạy, mỗi test một database riêng |

### 3.3 Ticket

Tệp markdown trong `.scratch/`, theo [agents/issue-tracker.md](agents/issue-tracker.md). Một ticket là một lát dọc chạy được, có tiêu chí kiểm được, `Blocked by`, và tên bài học.

### 3.4 Commit và duyệt

- Commit thẳng lên `main`, không nhánh, không PR. `make check` xanh trước mỗi commit; push ngay sau đó để CI chạy. CI đỏ thì sửa trước mọi việc khác.
- Conventional Commits. Thân commit nói **vì sao**; xong ticket thì có dòng `Issue: .scratch/…`, đổi `Status:` của ticket trong cùng commit. Không có dòng ghi công AI.
- Claude viết, ddevtk duyệt. Chỉ ghi "Chấp nhận (ddevtk, ngày)" khi ddevtk đã nói vậy.
- Có người thứ hai cùng viết mã thì quay lại nhánh ngắn và PR; sửa mục này trước.

## 4. Kiểm thử

| Kích cỡ | Được dùng | Chạy |
|---|---|---|
| Nhỏ | Một tiến trình, không mạng ngoài `httptest`, không ngủ thật | `make test`, mỗi lần push |
| Vừa | ClickHouse, PostgreSQL thật trên lab | `make test-integration`, mỗi lần push |
| Lớn | Tiến trình siem-go thật, bị giết và bị cắt mạng | Cùng `make test-integration` |

| Kỹ thuật | Dùng khi |
|---|---|
| Test dạng bảng | Mặc định |
| `testing/synctest` | Mã có thời gian: lập lịch, gom lô, thử lại |
| Fuzz | Mọi hàm đọc byte do người lạ gửi: parser log, tách dòng, ngôn ngữ truy vấn. Bộ mẫu chạy mỗi lần push; chạy dài khi sửa hàm đó |
| Property | Có hai cách tính cùng một thứ (INV-08), hoặc một luật đúng với mọi đầu vào |
| Golden | Hợp đồng JSON, đầu ra của parser |
| Benchmark | Đường nóng, trước và sau khi tối ưu, so bằng `benchstat` |
| Tiêm lỗi | Mọi chỗ "đã ghi nhưng chưa xác nhận" |

- Test bảo vệ bất biến hay mối đe doạ thì mang mã trong tên: `_INV03_T01`.
- Test quan trọng phải từng đỏ: cố ý làm sai mã một lần để chắc rằng nó bắt được.
- Test chập chờn thì sửa hoặc xoá ngay, không chạy lại cho xanh.
- Không mock database. Interface kho được thay bằng bản trong bộ nhớ khi thứ cần test không phải là kho.

## 5. Bài học

Mỗi ticket có mã đi kèm một bài trong `docs/bai-hoc/`, cùng commit, theo [khuôn](bai-hoc/README.md). Bài viết cho người biết TypeScript và NestJS, đang học Go. Bài giải thích mã **thật** của ticket, không phải ví dụ rời.

## 6. Phiên bản và phát hành

Tag `vX.Y.0` theo SemVer khi một bước của kế hoạch đạt tiêu chí thoát: bước 1 là `v0.1.0`, bước 2 là `v0.2.0`. Không cam kết tương thích giữa các bản trước 1.0; thay đổi phá dữ liệu cũ thì ghi trong thân commit và ghi chú của tag.

## 7. An ninh chuỗi cung ứng

Giữ những gì chạy tự động và rẻ (T-10, T-11):

- Mọi GitHub Action ghim SHA, quyền mặc định rỗng; `actionlint` và `zizmor` kiểm workflow.
- `gitleaks` và `govulncheck` mỗi lần push. Image ghim digest.
- Phụ thuộc mới: ghi lý do trong thân commit, xem giấy phép. siem-go là MIT nên không nhận mã hay thư viện GPL, AGPL. Riêng nano: không mở mã nguồn của nó ([ADR-0011](adr/0011-dung-lai-nano-de-hoc-go.md)).
- Lỗ hổng báo theo [SECURITY.md](../SECURITY.md).

## 8. CI

`.github/workflows/ci.yml` có hai job: `make check`, và `make lab-up` rồi `make test-integration`. CI chỉ gọi lệnh Make, để "xanh ở máy" nghĩa là "xanh ở CI".
