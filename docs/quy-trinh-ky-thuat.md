# Quy trình kỹ thuật siem-go

**Trạng thái:** Đã duyệt (ddevtk, 23/12/2026).

**Thay đổi 27/12/2026:** ddevtk đồng ý sẵn với LLD do Claude viết, và muốn spec cùng ticket viết một lượt cho cả giai đoạn đã grill. Sửa mục 2.1, 2.4, 2.5 và 3.4.

Một người đọc và duyệt (ddevtk), một tác giả (Claude), hai mục đích: dựng một SIEM hoàn chỉnh chịu được mất một máy, và học Go qua từng phần của nó. Mục đích thứ hai không bao giờ là lý do làm mục đích thứ nhất yếu đi ([ADR-0020](adr/0020-san-pham-ha-mot-to-chuc.md)). Quy trình chỉ giữ phần tạo ra chất lượng hoặc dạy được điều gì đó.

Lấy lại vì sản phẩm cần: mức phục vụ và ngân sách lỗi (giai đoạn 2), runbook và diễn tập (giai đoạn 4), bản phát hành có chữ ký (giai đoạn 6). Vẫn bỏ: RFC có thời hạn góp ý, lịch trực, nhánh phát hành, LTS, ánh xạ SSDF, ASVS, SLSA.

Số mục 2.3, 2.5, 3.1 và 3.4 giữ như bản cũ vì mã và tài liệu khác trỏ tới.

[plan.md](plan.md) nói làm gì và theo thứ tự nào; [quy-tac-code.md](quy-tac-code.md) nói viết từng dòng mã thế nào.

## 1. Nguyên tắc

| # | Nguyên tắc | Vì sao |
|---|---|---|
| QT-1 | Quyết định kiến trúc được máy kiểm khi có thể: `depguard`, `forbidigo`, test, `F-xx` | Quy tắc chỉ nằm trong tài liệu sẽ trôi |
| QT-2 | Có ngưỡng rõ để **không** phải viết tài liệu | Không có ngưỡng thì quy trình thành thủ tục |
| QT-3 | Phần đáng giá nhất của một thiết kế là phương án đã loại và hành vi khi hỏng | Đó cũng là phần học được nhiều nhất |
| QT-4 | Đo trước khi tin | Mọi câu "nhanh hơn", "không mất" có benchmark hoặc test |
| QT-5 | Mã mà người đọc chưa hiểu thì chưa xong | Bài học là một phần của ticket |
| QT-6 | Chọn cách yếu hơn về HA, độ bền hay tính năng thì nói riêng ra, kèm cái mất, trước khi xin duyệt | Ngày 22/12/2026 việc bỏ Kafka nằm lẫn trong một lần "duyệt hết", và phải làm lại cả bộ thiết kế |
| QT-7 | Chỉ nói sản phẩm làm được điều đã thử, kèm ngày và mã commit | [ADR-0030](adr/0030-ba-mien-loi-hai-kieu-cai.md) có bảng câu được phép nói |

## 2. Thiết kế trước mã

### 2.1 Khi nào viết gì

| Thay đổi | Viết | ddevtk duyệt trước khi có mã |
|---|---|---|
| Sửa lỗi, refactor không đổi hành vi | Thân commit | Không |
| Đổi hành vi bên trong một gói | Sửa LLD trong cùng commit với mã | Không, trừ khi khác điều đã duyệt |
| Một giai đoạn mới của kế hoạch | Chốt các câu ở mục 9 của tệp trong `docs/ke-hoach/`, rồi spec và mọi ticket của giai đoạn trong một lượt; LLD viết ngay trước đợt dùng nó | Có, một lần, lúc grill. LLD thì đã đồng ý sẵn (mục 2.4) |
| Đổi hợp đồng (`quy-tac-code.md` mục 9), biên tin cậy, chiều phụ thuộc giữa các gói, thêm phần mềm hạ tầng | ADR, rồi sửa LLD | Có |

### 2.2 RFC

Không dùng nữa: với một người duyệt, ADR ở trạng thái Đề xuất làm đúng việc đó. [RFC-0001](rfc/README.md) giữ lại vì có số đo.

### 2.3 ADR

- Ở `docs/adr/NNNN-ten.md`, theo khuôn trong [adr/README.md](adr/README.md). Có mục **Xác nhận**: test, luật lint hay `F-xx` nào chứng minh quyết định đang được giữ. Không có cách kiểm bằng máy thì ghi vì sao.
- Trạng thái: Đề xuất, Chấp nhận (người duyệt, ngày), Từ chối, Bỏ, Bị thay bởi ADR-xxxx.
- ADR đã Chấp nhận không sửa nội dung. Muốn đổi thì viết ADR mới "Thay thế ADR-xxxx" và đổi dòng trạng thái của bản cũ thành "Bị thay bởi".

### 2.4 LLD

Một LLD cho mỗi giai đoạn, hoặc cho mỗi đợt khi giai đoạn dài (3A có bốn), ở `docs/thiet-ke/NN-ten.md`, theo [khuôn](mau/lld.md). Nó phải đủ để người khác viết mã mà không phải đoán: dạng của yêu cầu và phản hồi, lược đồ, interface, trần, thứ tự các bước, hành vi khi từng thứ hỏng. DDL và câu SQL trong LLD phải **đã chạy** trên phiên bản thật trước khi có mã.

ddevtk đồng ý sẵn với LLD do Claude viết (27/12/2026), nên trả lời đủ mười câu đầu ở mục 2.5 là bắt đầu viết mã. Hai trường hợp vẫn phải dừng và hỏi **riêng chỗ đó**, không hỏi lại cả tài liệu:

- LLD cần một ADR mới, hoặc trái một ADR đã Chấp nhận.
- LLD phải chọn cách yếu hơn điều đã chốt lúc grill (QT-6), hoặc một phép thử cho kết quả làm đổi điều đã chốt.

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
11. Không còn chỗ nào phải hỏi riêng ddevtk (mục 2.4); có thì đã hỏi và đã ghi câu trả lời.

## 3. Tổ chức codebase

### 3.1 Cây thư mục

```text
siem-go/
├── cmd/
│   ├── siem-go/          # binary server duy nhất; main.go chỉ gọi internal/app
│   ├── siemctl/          # CLI quản trị: migrate, nguồn, token, truy vấn
│   └── loggen/           # sinh log và kịch bản tấn công
├── internal/             # các gói: bảng ở docs/kien-truc.md mục 3.2
├── api/proto/            # hợp đồng protobuf giữa các target; mã sinh ở gen/
├── content/rules/        # tệp luật (từ giai đoạn 1)
├── migrations/
│   ├── clickhouse/       # NNNN_ten.{up,down}.sql, accounts.sql
│   └── postgres/         # bootstrap.sql, <schema>/NNNNN_ten.sql (khuôn goose)
├── Dockerfile            # image của siem-go và siemctl
├── config/               # dữ liệu nhúng: danh sách bí mật đã công khai
├── deploy/
│   ├── lab/              # Compose của lab
│   └── single/           # kiểu một máy: Compose, sinh cấu hình, đưa lên
├── hoc/                  # nhánh học (WAL, kho cột), go.mod riêng; chưa có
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
| `make chaos POINTS=20 SEED=7` | Giết tiến trình ở điểm ngẫu nhiên; `FROM=n POINTS=1` chạy lại một điểm |
| `make single-check` | Dựng kiểu một máy từ image thật trong dự án riêng, gửi, tắt, dựng lại, khai chỗ lưu ngoài máy, sao lưu, khôi phục thử, rồi xoá; 2 tới 4 phút, không cần lab |
| `make single-daily-check` | Như trên cho bản cài hằng ngày: journald thật của máy qua Vector, dừng siem-go rồi bật lại, lên bản mới, `migrate` hỏng; khoảng 5 phút, chỉ chạy tay |
| `make recovery-test` | Sao lưu, khôi phục PostgreSQL trên container thật; khoảng 2 phút, không cần lab |
| `make powercut ROUNDS=20 SEED=7` | Cắt điện kiểu một máy trong máy ảo QEMU, so từng dòng đã nhận 200 với kho. Cần `/dev/kvm`; mỗi vòng 2 tới 6 phút tuỳ máy bận; chạy tay, bắt buộc trước mỗi tag |
| `make vector-test` | Kiểm cấu hình Vector và phần đổi dòng của nó, vài giây |
| `make single-upgrade` | Đưa bản cài hằng ngày lên đúng `origin/main` |
| `make e2e` | Bốn bài đi qua cửa người dùng gọi, cắt đường tới từng kho; `E2E_DOWNTIME=10m` cắt 10 phút |

### 3.3 Ticket

Tệp markdown trong `.scratch/`, theo [agents/issue-tracker.md](agents/issue-tracker.md). Một ticket là một lát dọc chạy được, có tiêu chí kiểm được, `Blocked by`, và tên bài học.

### 3.4 Commit và duyệt

- Commit thẳng lên `main`, không nhánh, không PR. `make check` xanh trước mỗi commit; push ngay sau đó để CI chạy. CI đỏ thì sửa trước mọi việc khác.
- Conventional Commits. Thân commit nói **vì sao**; xong ticket thì có dòng `Issue: .scratch/…`, đổi `Status:` của ticket trong cùng commit. Không có dòng ghi công AI.
- Claude viết, ddevtk duyệt. Chỉ ghi "Chấp nhận (ddevtk, ngày)" ở ADR khi ddevtk đã nói vậy. LLD thì ghi "Đã duyệt theo uỷ quyền 27/12/2026".
- Có người thứ hai cùng viết mã thì quay lại nhánh ngắn và PR; sửa mục này trước.

## 4. Kiểm thử

| Kích cỡ | Được dùng | Chạy |
|---|---|---|
| Nhỏ | Một tiến trình, không mạng ngoài `httptest`, không ngủ thật | `make test`, mỗi lần push |
| Vừa | Kafka, ClickHouse, PostgreSQL thật trên lab | `make test-integration`, mỗi lần push |
| Lớn | Tiến trình siem-go thật, bị giết và bị cắt mạng, bản ngắn | Cùng `make test-integration` |
| Đêm | Giết ở 1.000 điểm (F-15), phá cả cụm (F-16) | Lịch đêm, từ giai đoạn 1 và 4 |
| Ba máy | Cắt điện, cắt mạng máy thật (F-19) | Thuê theo ngày, giai đoạn 7 (sau 1.0) |

| Kỹ thuật | Dùng khi |
|---|---|
| Test dạng bảng | Mặc định |
| `testing/synctest` | Mã có thời gian: lập lịch, gom lô, thử lại |
| Fuzz | Mọi hàm đọc byte do người lạ gửi: parser log, tách dòng, ngôn ngữ truy vấn. Bộ mẫu chạy mỗi lần push; chạy dài khi sửa hàm đó |
| Property | Có hai cách tính cùng một thứ (INV-08), hoặc một luật đúng với mọi đầu vào |
| Golden | Hợp đồng JSON, đầu ra của parser |
| Benchmark | Đường nóng, trước và sau khi tối ưu, so bằng `benchstat` |
| Tiêm lỗi | Mọi chỗ "đã ghi nhưng chưa xác nhận" |
| Điểm giết có hạt giống | Đi qua nhiều tiến trình; hỏng thì chạy lại đúng hạt giống đó |
| Kiểm lịch sử | Nhiều người ghi cùng lúc: ghi lại mọi thao tác và kết quả, rồi kiểm xem có thứ tự hợp lệ nào giải thích được không |

- Test bảo vệ bất biến hay mối đe doạ thì mang mã trong tên: `_INV03_T01`.
- Test quan trọng phải từng đỏ: cố ý làm sai mã một lần để chắc rằng nó bắt được.
- Test chập chờn thì sửa hoặc xoá ngay, không chạy lại cho xanh.
- `kill -9` không chứng minh đã fsync: nhân hệ điều hành vẫn ghi nốt. Muốn nói "chịu được mất điện" thì phải cắt điện máy ảo hoặc dùng hệ tệp bỏ phần chưa fsync.
- Không mock database hay Kafka. Interface kho được thay bằng bản trong bộ nhớ khi thứ cần test không phải là kho.

## 5. Bài học

Mỗi ticket có mã đi kèm một bài trong `docs/bai-hoc/`, cùng commit, theo [khuôn](bai-hoc/README.md). Bài viết cho người biết TypeScript và NestJS, đang học Go. Bài giải thích mã **thật** của ticket, không phải ví dụ rời.

## 6. Phiên bản và phát hành

Tag `vX.Y.0` theo SemVer khi một giai đoạn của kế hoạch đạt tiêu chí thoát: giai đoạn 1 là `v0.1.0`, …, giai đoạn 5 là `v0.5.0`, giai đoạn 6 là `v1.0.0`, giai đoạn 7 là `v1.1.0`. Giai đoạn 0 không có tag. Trước giai đoạn 3 không cam kết tương thích giữa các bản; thay đổi phá dữ liệu cũ thì ghi trong thân commit và ghi chú của tag. Từ giai đoạn 3, hai bản liền nhau phải chạy lẫn được: lược đồ và hợp đồng chỉ được thêm trước, bản sau mới xoá (F-17).

## 7. An ninh chuỗi cung ứng

Giữ những gì chạy tự động và rẻ (T-10, T-11):

- Mọi GitHub Action ghim SHA, quyền mặc định rỗng; `actionlint` và `zizmor` kiểm workflow.
- `gitleaks` và `govulncheck` mỗi lần push; `govulncheck` quét cả mã nguồn lẫn hai binary lấy ra từ image (`make image-vuln`). Image ghim digest; image của Kafka, ClickHouse, PostgreSQL thì chưa có gì quét.
- Phụ thuộc mới: ghi lý do trong thân commit, xem giấy phép. siem-go là MIT nên không nhận mã hay thư viện GPL, AGPL. Riêng nano: không mở mã nguồn của nó ([ADR-0020](adr/0020-san-pham-ha-mot-to-chuc.md)).
- Lỗ hổng báo theo [SECURITY.md](../SECURITY.md).

## 8. CI

`.github/workflows/ci.yml` có năm job: `make check`; `make lab-up` rồi `make test-integration`; `make lab-up` rồi `make e2e`; `make recovery-test`; `make image-vuln`, `make vector-test` rồi `make single-check`. Bốn job sau chạy song song, và không chạy khi lần push chỉ đổi tài liệu. CI chỉ gọi lệnh Make, để "xanh ở máy" nghĩa là "xanh ở CI".

`.github/workflows/nightly.yml` chạy mỗi đêm và khi bấm tay: 1.000 điểm giết ngẫu nhiên chia bốn job (hạt giống là ngày nối số phần, log giữ 14 ngày khi hỏng), và `make e2e` với mỗi kho bị cắt 10 phút.
