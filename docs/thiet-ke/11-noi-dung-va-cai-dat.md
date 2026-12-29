# LLD 11. Nội dung đi kèm và cài bằng một lệnh (đợt A)

**Trạng thái:** Bản nháp đang viết theo từng khối. Mục 3.1 tới 3.3 (bộ chạy parser, ticket 05 và 06) đủ tiêu chí và đã viết theo uỷ quyền ngày 27/12/2026. Các khối còn lại của đợt A (3B.1 phần bản chụp và sáu cổng, 3B.2, 3B.3, 3B.7, 3B.8, 3B.9, 3B.10) được thêm vào đây **trước** ticket đầu tiên của chúng.

**Thuộc giai đoạn:** [giai đoạn 3B](../ke-hoach/giai-doan-3b.md), đợt A. **Spec:** [.scratch/giai-doan-3b/spec.md](../../.scratch/giai-doan-3b/spec.md). **Ticket:** 01 tới 24.

**Thay đổi 30/12/2026:** bản đầu, phần bộ chạy parser.

Đọc [kế hoạch 3B](../ke-hoach/giai-doan-3b.md) mục 3B.1, [ADR-0032](../adr/0032-cai-xong-la-dung-duoc.md) và [ADR-0036](../adr/0036-nam-cho-vo-truoc-khi-co-ma.md) trước.

## Tiêu chí đủ thiết kế

Cho phần đã viết (mục 3.1 tới 3.3):

- [x] 1. Mục tiêu, không phải mục tiêu, `INV-xx` và `NFR-xx` (mục 1)
- [x] 2. Phương án đã loại (mục 10)
- [x] 3. Hợp đồng đã chạy thử: tệp `sshd.yaml` ra đúng golden cũ (mục 3.0)
- [x] 4. Trình tự có nhánh lỗi (mục 3.3, 6)
- [x] 5. Danh tính lấy từ đâu (mục 3.3): không đổi, parser không chạm được trường hệ thống (T-19)
- [x] 6. Mọi trần có số và hành vi khi chạm (mục 5)
- [x] 7. Metric và log (mục 7): không thêm
- [x] 8. Kế hoạch test (mục 9)
- [x] 9. Chuyển đổi từ mã hiện có (mục 8)
- [x] 10. Việc còn mở không chặn mã (mục 11)
- [x] 11. Không chỗ nào phải hỏi riêng: ADR cho TD-39 thuộc ticket 07, không chặn mục này

## 1. Phạm vi

**Mục tiêu của phần này:** thêm một loại log bằng một tệp YAML mà đường nóng không chậm đi (F-05), và chuyển `sshd` sang dạng đó làm bằng chứng. Giữ INV-04 (dòng không hiểu vẫn vào kho nguyên văn) và T-19 (parser không ghi được trường hệ thống).

**Không làm ở đây:** parser người dùng thêm và đổi khi đang chạy (ticket 08), sáu cổng (09), che bí mật và bốn bước xử lý (10), bộ đọc ngoài `syslog` (39).

## 2. Chạy thử khi xong

```sh
go test ./internal/normalize/...                                    # golden 23 dòng của sshd đi qua tệp YAML
go test -run XXX -bench BenchmarkParser -count 10 ./internal/normalize/decl/
```

## 3. Thiết kế

### 3.0 Đã thử trước (ngày 30/12/2026, i7-12700H, Go 1.27.5)

Phép thử 1 của kế hoạch: bản khai báo dựng thành closure, khung ô lấy từ `sync.Pool`, so với `sshd` viết bằng Go. Trung vị của 10 lượt trên cả `Normalizer.Process`:

| Dòng | Go | YAML | Cấp phát Go / YAML |
|---|---|---|---|
| Đăng nhập hỏng (khớp ca đầu) | 6.465 ns | 6.534 ns (+1%) | 45 / 42 |
| Mở phiên (không ca nào khớp) | 5.549 ns | 5.374 ns (−3%) | 37 / 38 |

Cả hai nằm trong biên nhiễu (min tới max cách nhau 15 tới 40%), nên F-05 đạt. Riêng phần parser, dòng khớp của bản YAML nhanh hơn khoảng 10% vì bản Go dựng sẵn phần header cho Base Event cả khi khớp; dòng không khớp chậm hơn khoảng 8%.

Golden 23 dòng của `sshd` ra không đổi một trường.

### 3.1 Tổ chức

| Chỗ | Việc |
|---|---|
| `content/parsers/*.yaml` | Parser đi kèm. Gói `content` ở gốc repo chỉ để `embed` chúng, vì `go:embed` không với được lên thư mục cha |
| `internal/normalize/decl` | Biên dịch và chạy. Không I/O |
| `internal/normalize` | `builtin()` biên dịch mọi tệp đi kèm một lần cho cả tiến trình (`sync.OnceValue`) |

`internal/content` trong bảng gói (đọc, kiểm, nhập, không đè bản sao) đến ở ticket 17 và 18; gói `content` ở gốc không chứa logic.

### 3.2 Tệp parser

```yaml
id: sshd                  # tên parser, khớp cấu hình nguồn
version: 1.1.0            # đổi đầu ra là tăng số
author: siem-go           # bắt buộc, như license (F-22)
license: MIT
read: [syslog]
cases:                    # thử theo thứ tự, ca đầu khớp thì dừng
  - name: xac-thuc
    when: {field: msg, regex: '^(?P<kq>Accepted|Failed) …'}
    class: 3002
    activity: 1
    set:
      status_id: {from: kq, map: {Accepted: 1, Failed: 2}}
      src_endpoint.ip: {from: ip, as: ip}
      user.name: {from: user, keep_empty: true}
      metadata.product.name: {const: OpenSSH}
core: [user.name, src_endpoint.ip]
```

- **Trường đọc được** của một ca: `host`, `app`, `msg` do bộ đọc `syslog` điền, cộng các nhóm có tên trong regex **của chính ca đó**. Đọc nhóm của ca khác là lỗi lúc biên dịch.
- **`when`:** đúng một trong `regex`, `eq`, `in`, `prefix`, `exists`, trên `host`, `app` hay `msg`.
- **`class`:** một trong 1001, 1007, 3002, 4001, 4002, 4003, 4004, 6003. Lớp 0 chỉ `Normalizer` tạo, 2004 là tín hiệu của luật. `category_uid` và `type_uid` tự tính.
- **`set`:** `{from: …}` hoặc `{const: …}`. `from` kèm được `map` (không kèm thứ khác), hay `as` và `split: {by, take}`, và `keep_empty` cho trường chữ. Giá trị rỗng thì không ghi trường, trừ khi `keep_empty`.
- **`as`:** `ip` (bắt buộc cho `*.ip`), `port` (bắt buộc cho `*.port`, chỉ nhận 0 tới 65.535), `int` (cho trường số còn lại), `time` (RFC 3339, cho `time`), `lower`, `basename`, `url_decode` cho trường chữ. Trường số, IP và giờ không có `map` thì bắt buộc khai `as`.
- **`id`** là chữ thường, số và gạch nối, tối đa 64; **`version`** có dạng `1.2.0`. Hai giá trị này đi vào cột `parser` và `parser_version`.
- **Trường đích** là danh sách đóng trong `targets.go`, cộng `unmapped.<tên>`. `metadata.uid`, `siem.*` và `unmapped.siem*` không có trong đó.
- Khoá lạ, khoá lặp, trường lạ, kiểu sai, alias: lỗi lúc biên dịch kèm số dòng.

### 3.3 Chạy một dòng

```text
<86>Dec 23 10:05:07 web-01 sshd[811]: Failed password for invalid user admin from 45.9.1.2 port 51234 ssh2
  đọc syslog      → time 10:05:07 (múi của nguồn), host=web-01, app=sshd, msg="Failed password …"
  ca xac-thuc     → regex khớp: kq=Failed, cach=password, user=admin, ip=45.9.1.2, port=51234, ban=ssh2
  set             → status_id 2, severity_id 2, user.name admin, src_endpoint 45.9.1.2:51234,
                    dst_endpoint.hostname web-01, service.name sshd, unmapped.ssh_version ssh2
  ca sai-ten-…    → không thử nữa
```

| Nhánh | Kết quả |
|---|---|
| Không có header syslog | Cả dòng là `msg`; không giờ, không máy |
| Có header mà hỏng | `ErrSyntax`, không đọc tiếp |
| Không ca nào khớp | `ErrSyntax` kèm phần header: Base Event còn máy và giờ |
| Ca khớp mà `as` hỏng (ví dụ `ip` không phải địa chỉ) | Như trên, **không** thử ca sau |
| `map` không có giá trị đó | Bỏ riêng trường đó |
| `url_decode` hỏng | Giữ nguyên chuỗi |

`Program` bất biến, nhiều goroutine dùng chung. Khung ô lấy từ `sync.Pool` và được xoá trước khi trả lại, để dòng sau không thấy chữ của dòng trước. Nguồn và mã sự kiện vẫn do `Normalizer` ghi đè từ envelope sau khi parser trả về (INV-03, T-19).

## 4. Dữ liệu

Không có bảng mới ở phần này.

## 5. Trần

| Trần | Giá trị | Chạm thì |
|---|---|---|
| Tệp parser | 64 KiB | Lỗi biên dịch |
| Số ca một tệp | 200 | Lỗi biên dịch |
| Bộ đọc nối nhau | 3 (hôm nay chỉ `syslog`) | Lỗi biên dịch |
| Alias YAML | Không cho | Lỗi biên dịch |
| Thời gian khớp một regex | Tuyến tính theo độ dài dòng (RE2); dòng đã bị cắt ở 256 KiB | T-09 |

## 6. Khi lỗi

| Tình huống | Người gọi thấy | Bên trong |
|---|---|---|
| Tệp đi kèm không biên dịch được | Tiến trình panic lúc dựng `Normalizer` | Lỗi của bản phát hành; bài thử biên dịch mọi tệp nên CI chặn trước |
| Parser panic | Bản ghi vào `ingest.raw.dlq`, như hiện nay | `recover` của `safeParse` |

## 7. Quan sát

Không thêm metric. `siem_parse_errors_total{parser="sshd"}` và cột `parser_version` giữ nguyên nghĩa.

## 8. Chuyển đổi từ mã hiện có

| Mã | Việc | Ticket |
|---|---|---|
| `internal/normalize/parsers/sshd` | Xoá, thay bằng `content/parsers/sshd.yaml`; `version` giữ 1.1.0 vì đầu ra không đổi (kế hoạch ghi 1.0.0 là sai: bản Go đang là 1.1.0) | 06 |
| `parsers.Input.Payload` | Đổi sang `logging.RawLine` (TD-34) | 06 |
| `.dockerignore` | Cho cả `content/` vào image, vì binary nhúng nó | 06 |

## 9. Test

| Kiểm | Tên hoặc cách | Ticket |
|---|---|---|
| Lỗi biên dịch kèm số dòng; trần ở đúng biên | `TestCompile_Rejects`, `TestCompile_Limits` | 05 |
| Từng thao tác và nhánh lỗi | `TestProgram_Operations` | 05 |
| Dùng chung giữa goroutine, khung không rò giữa các dòng | `TestProgram_Concurrent` (`-race`) | 05 |
| YAML bất kỳ không panic | `FuzzDeclCompile` | 05 |
| `sshd` ra đúng golden cũ | `TestDecl_SshdGolden` qua `Normalizer.Process`; `TestDecl_SshdEmptyUser` cho chỗ golden sót | 06 |
| Bản YAML giống bản Go trên byte bất kỳ | Bài fuzz tạm, chạy 120 giây (1,04 triệu lượt, không lệch) rồi xoá cùng gói Go | 06 |
| Dòng gốc không lọt ra qua log hay `fmt` | `TestInput_HidesLine_T17` | 06 |
| Dòng bất kỳ không panic | `FuzzDeclRun_T09` | 06 |
| Không chậm quá 10% | Mục 3.0; `BenchmarkParser` và `BenchmarkProcess_Sshd` còn lại làm số nền | 06 |

## 10. Phương án đã loại

- **Đọc lại cấu hình ở mỗi dòng** (cây thao tác duyệt lúc chạy): chậm hơn và mọi lỗi tên trường chỉ lộ khi có log.
- **Ngôn ngữ biểu thức** (Starlark, CEL, hay tự viết): G3B-5 đã chốt tập đóng.
- **Sinh mã Go từ YAML lúc build:** nhanh nhất, nhưng parser người dùng thêm khi đang chạy (ticket 08) không chạy được bằng đường đó, thành hai đường.

## 11. Nợ và việc còn mở

- Phép thử 6 (UDP ở mạng máy chủ) và 7 (GeoIP) làm trước mục 3B.10 và 3B.3.
- ADR cho giá trị "đọc được, chưa có lớp" (TD-39) viết ở ticket 07.
- Cỡ chương trình của một regex chưa có trần riêng. RE2 tuyến tính theo độ dài dòng nhưng nhân với cỡ biểu thức, nên một tệp 64 KiB đầy lặp `{1000}` làm mỗi dòng rất chậm. Tệp đi kèm do ta viết; trước khi nhận tệp của người dùng, ticket 09 đo và đặt trần.

## 12. Cần ddevtk xem

Người viết tự chọn: `map` thiếu giá trị thì bỏ riêng trường; `url_decode` hỏng thì giữ nguyên chuỗi; trường `*.ip` bắt buộc `as: ip`; hình của `id` và `version` như trên; `core` mới chỉ được lưu, ticket 36 mới dùng.
