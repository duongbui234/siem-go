# LLD 11. Nội dung đi kèm và cài bằng một lệnh (đợt A)

**Trạng thái:** Bản nháp đang viết theo từng khối. Mục 3.1 tới 3.8 (bộ chạy parser, parser người dùng, sáu cổng, che bí mật, bỏ dòng, lấy mẫu và che theo parser, ticket 05, 06, 08, 09 và một phần của 10) đủ tiêu chí và đã viết theo uỷ quyền ngày 27/12/2026. Các khối còn lại của đợt A (3B.2, 3B.3, 3B.7, 3B.8, 3B.9, 3B.10) được thêm vào đây **trước** ticket đầu tiên của chúng.

**Thuộc giai đoạn:** [giai đoạn 3B](../ke-hoach/giai-doan-3b.md), đợt A. **Spec:** [.scratch/giai-doan-3b/spec.md](../../.scratch/giai-doan-3b/spec.md). **Ticket:** 01 tới 24.

**Thay đổi 31/12/2026 (ADR-0064):** mục 3.2: dạng giờ `2006-01-02 15:04:05`, `as: time_utc`, `as: sha256`, `append`, đích băm tệp.
**Thay đổi 31/12/2026:** mục 3.5, 3.12, ca lớp 0 đặt `time` của thiết bị ([ADR-0065](../adr/0065-ca-chua-co-lop-duoc-dat-gio-thiet-bi.md), trả TD-106).
**Thay đổi 30/12/2026 (9):** mục 3.3, dòng không có `<PRI>` mà phần đầu không đọc được thì không có header (ticket 56).
**Thay đổi 30/12/2026 (8):** `core` được dùng và báo động lệch giờ đã có, ở [LLD 11e](11e-bao-doi-dinh-dang.md) (ticket 36).
**Thay đổi 30/12/2026 (7):** mục 3.12, dòng đọc được mà chưa có lớp OCSF (ticket 07, ADR-0050, trả TD-39).
**Thay đổi 30/12/2026:** mục 3.11, trang "Parser" trên web (ticket 35).
**Thay đổi 30/12/2026 (6):** mục 3.8, bước `mask`; `split_array` dời sang ticket 39 cùng bộ đọc `json`.
**Thay đổi 30/12/2026 (5):** mục 3.7, bước `drop` và `sample` (ticket 10).
**Thay đổi 30/12/2026 (4):** mục 3.6, che bí mật (ticket 10, phần đầu).
**Thay đổi 30/12/2026 (3):** mục 3.5, sáu cổng (ticket 09); trần cỡ regex.
**Thay đổi 30/12/2026 (2):** mục 3.4, parser người dùng (ticket 08).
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
- [x] 11. Không chỗ nào phải hỏi riêng: ADR cho TD-39 là [ADR-0050](../adr/0050-dong-doc-duoc-chua-co-lop-ocsf.md) (mục 3.12)

## 1. Phạm vi

**Mục tiêu của phần này:** thêm một loại log bằng một tệp YAML mà đường nóng không chậm đi (F-05), và chuyển `sshd` sang dạng đó làm bằng chứng. Giữ INV-04 (dòng không hiểu vẫn vào kho nguyên văn) và T-19 (parser không ghi được trường hệ thống).

**Không làm ở đây:** parser người dùng thêm và đổi khi đang chạy (ticket 08), sáu cổng (09), bộ đọc ngoài `syslog` và `split_array` (39). Che bí mật (10, phần đầu) ở mục 3.6 vì nó đứng ngay trước parser.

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

Tệp luật (ticket 17, 18) do `detect` đọc, kiểm và đưa vào bảng, không qua `internal/content`: phép kiểm cần trình biên dịch câu truy vấn mà gói đó không được import (F-01), và bảng luật vốn của `detect` ([LLD 11c](11c-tep-luat-va-git.md)). Gói `content` ở gốc vẫn không chứa logic.

### 3.2 Tệp parser

```yaml
id: sshd                  # tên parser, khớp cấu hình nguồn
version: 1.3.0            # đổi đầu ra là tăng số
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
- **`class`:** một trong 1001, 1007, 1008, 3002, 3007, 4001, 4002, 4003, 4004, 6003, 201002; 2004 là tín hiệu của luật. `category_uid` và `type_uid` tự tính. `class: 0` là "đọc được, chưa có lớp", một ca có hình riêng (mục 3.12).
- **`activity`:** một số, hoặc `{from: <trường>, as: http_method}` cho lớp 4002: GET là 3, POST là 6 và tiếp theo OCSF, phương thức khác là 99. Bảng nằm ở mã vì là định nghĩa của OCSF, giống nhau ở mọi máy chủ web.
- **`include`:** một mục `{include: <id>}` trong `cases` lấy mọi ca của parser **đi kèm** `<id>` vào đúng chỗ đó, cùng các regex `mask` của nó (lấy ca mà bỏ mask là lọt bí mật). Một tầng: tệp được lấy không được `include`. `core` của nó không đi theo. Parser người dùng không `include` được parser người dùng, để biên dịch một tệp không phụ thuộc bảng parser. Vì vậy `decl` import gói `content`.
- **`set`:** `{from: …}` hoặc `{const: …}`. `from` kèm được `map` (không kèm thứ khác), hay `as` và `split: {by, take}`, `keep_empty` và `append` cho trường chữ. Giá trị rỗng thì không ghi trường, trừ khi `keep_empty`.
- **`append: {from, sep}`** (ADR-0064): nối `sep` rồi giá trị của `from` vào sau, khi `from` không rỗng; giá trị chính rỗng thì không ghi trường nên cũng không nối. `as` và `split` chỉ đổi giá trị chính. Trường đã nối không nằm lại trong `unmapped`.
- **`as`:** `ip` (bắt buộc cho `*.ip`), `port` (bắt buộc cho `*.port`, chỉ nhận 0 tới 65.535), `int` (cho trường số còn lại), `time` và `time_utc` (cho `time`, bảng dưới), `lower`, `basename`, `url_decode` cho trường chữ, `sha256` cho trường chữ và trường băm (bắt buộc cho `*.hashes.sha256`). Trường số, IP, giờ và băm không có `map` thì bắt buộc khai `as`.
- **Dạng giờ**, một danh sách đóng: số epoch; RFC 3339; `02/Jan/2006:15:04:05 -0700` (nginx, Apache); `2006-01-02T15:04:05-0700` (Suricata); `Jan _2 2006 15:04:05` (CEF); `02-Jan-2006 15:04:05.000` (BIND); và, từ ADR-0064, `2006-01-02 15:04:05[.phần lẻ]` có thể kèm một dấu cách rồi `UTC`, `GMT`, `±hh`, `±hhmm`, `±hh:mm` hay tên viết tắt 2 tới 5 chữ hoa (PostgreSQL, IIS). Tên viết tắt **bị bỏ qua** vì một tên chỉ nhiều múi. Không múi hay chỉ có tên viết tắt: `as: time` tính theo múi của nguồn, `as: time_utc` theo UTC (IIS ghi UTC mà không viết).
- **`as: sha256`** lấy đúng 64 chữ hex, hay 64 chữ hex theo sau `SHA256=` (chuỗi `Hashes` của Sysmon), ra chữ thường. **Không thấy thì bỏ trường, không lỗi**: một thiết bị không tính SHA-256 không làm cả dòng thành Base Event. Trường đọc bằng phép này **vẫn ở `unmapped`** (chuỗi bộ đọc, `windows_event`), vì nó thường mang hơn một giá trị.
- **Đích băm:** `file.hashes.sha256`, `process.file.hashes.sha256`, vào `file.hashes[]` của OCSF (`algorithm` "SHA-256", `algorithm_id` 3). Tệp mẫu gọi chúng bằng tên đích. Chưa có cột và trường tìm kiếm (ADR-0061, ticket 54): tới lúc đó chỉ đọc được trong sự kiện.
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
| Dòng có `<PRI>` mà header hỏng | `ErrSyntax`, không đọc tiếp |
| Không có `<PRI>`, mở đầu bằng giờ hay tên tháng mà phần sau không phải header | Coi là không có header: cả dòng là `msg`. Log ứng dụng như của MySQL mở đầu bằng giờ ISO, và không có `<PRI>` thì "header" chỉ là đoán |
| Không ca nào khớp | `ErrSyntax` kèm phần header: Base Event còn máy và giờ |
| Ca khớp có `class: 0` | Base Event **không** có `parse_error`: cùng phần header đó, không trường nào của parser (mục 3.12) |
| Ca khớp mà `as` hỏng (ví dụ `ip` không phải địa chỉ) | Như trên, **không** thử ca sau |
| `map` không có giá trị đó | Bỏ riêng trường đó |
| `url_decode` hỏng | Giữ nguyên chuỗi |

`Program` bất biến, nhiều goroutine dùng chung. Khung ô lấy từ `sync.Pool` và được xoá trước khi trả lại, để dòng sau không thấy chữ của dòng trước. Nguồn và mã sự kiện vẫn do `Normalizer` ghi đè từ envelope sau khi parser trả về (INV-03, T-19).

### 3.4 Parser người dùng: thêm và đổi khi đang chạy

Parser đi kèm nằm trong binary. Parser do người vận hành thêm nằm ở PostgreSQL, và `normalizer` lấy chúng bằng đúng cơ chế bản chụp đang dùng cho bảng nguồn (ADR-0023).

```text
siemctl parser add web-app.yaml
  └─ biên dịch thử → tên không trùng parser đi kèm → một giao dịch: parsers, parser_versions,
     config_versions.version + 1, một dòng kiểm toán (T-13)
normalizer: snapshot.Holder hỏi version mỗi 5 giây → đọc trọn → ghi đĩa
Service.handle: đầu mỗi lô lấy tập parser một lần → cả lô dùng đúng tập đó
  └─ bảng đổi: chỉ biên dịch lại tệp có nội dung khác
```

- **Gói:** SQL nằm ở `internal/content`, gói chỉ biết PostgreSQL và `platform` (depguard, F-01). Trình biên dịch (`normalize.CheckParser`) và bản chụp do `app` và `siemctl` nối vào.
- **Tên** là `id` trong tệp. Trùng tên parser đi kèm thì bị từ chối: muốn sửa một parser đi kèm thì `siemctl parser show sshd`, đổi `id`, rồi `add`. Nhờ vậy nâng cấp không đè bản của người dùng và bản của người dùng không lặng lẽ che bản đi kèm. Nếu một bản siem-go **sau** mang thêm parser trùng tên bản người dùng đã có thì bản người dùng thắng, có một dòng WARN.
- **`update`** thêm một dòng `parser_versions` và trỏ `parsers.revision` tới nó. Nội dung y hệt thì không làm gì.
- **Đổi ở ranh giới lô:** tập parser là một map bất biến; `handle` cầm con trỏ tới nó suốt lô. Một lô đọc lại sau khi sập có thể chạy bằng tập mới hơn, nên bản trùng của một sự kiện có thể khác nhau ở trường; `event_id` không đổi nên vẫn đếm một (INV-11).
- **Tệp không biên dịch được** (bảng bị sửa tay, hay binary mới siết luật): riêng parser đó giữ bản đã biên dịch trước, không có thì nguồn của nó ra Base Event `no_parser`. `normalizer` log ERROR và đếm `siem_parser_compile_errors_total` (tệp hỏng được thử lại ở mỗi lần đọc trọn bảng, mỗi phút); việc `parser-check` của `jobs` mở một sự cố gấp.
- **Parser panic:** như cũ, dòng vào `ingest.raw.dlq`. Việc `raw-dlq-check` của `jobs` mở một sự cố khi topic đó nhận thêm bản ghi trong 24 giờ qua.
- **Khởi động:** `normalizer` chờ cả bản chụp nguồn lẫn bản chụp parser rồi mới đọc Kafka. Bảng parser rỗng vẫn là một bản chụp hợp lệ (`snapshot.Size.MayBeEmpty`). `/readyz` có phần riêng `parsers` cạnh `snapshot`, chỉ ở tiến trình chạy `normalizer`. **Cái mất:** lần khởi động đầu sau khi nâng cấp mà PostgreSQL chết thì `normalizer` chờ, vì đĩa chưa có `parsers.snapshot`; log nằm yên trong Kafka. Với `-target=all`, `/readyz` của cả tiến trình cũng 503 trong lúc đó, dù `ingest` vẫn nhận được bằng bản chụp nguồn trên đĩa.
- **Nguồn khai parser người dùng:** `source.Store` nhận tên đi kèm, hoặc tên có trong `siem.parsers` đọc trong cùng giao dịch. Ô chọn parser trên web gồm cả hai.

### 3.5 Sáu cổng

Một parser chỉ được chạy khi qua sáu cổng của ADR-0032. `internal/normalize/gate` là một hàm thuần nhận tệp parser, tệp mẫu và mẫu của bản đang chạy; CI, `siemctl parser test` và lúc thêm hay sửa gọi cùng hàm đó.

```text
gate.Run(tệp, mẫu, mẫu bản trước) → sáu kết quả, mỗi cổng một danh sách lỗi
  1 biên dịch được                       decl.Compile; hỏng thì năm cổng sau tính là hỏng
  2 chạy mẫu và rác trong trần           không panic, cả sáu cổng trong 10 giây
  3 mỗi mẫu ra đúng và đủ trường OCSF    class_uid, activity_id, severity_id khác 0; 3002 cần user.name; 4001 cần dst_endpoint
  4 giá trị lấy từ dòng                  đổi chỗ hay thay IP, tiến trình chạy và tiến trình cha trong dòng thì trường đi theo;
                                         ít nhất hai giờ khác nhau; mọi ca và mọi giá trị của map có mẫu; 50 dòng rác
                                         (có một sự kiện Windows giả ở kênh Application) không dòng nào đọc được
  5 không bỏ sót giá trị                 ít nhất 80% IP, người dùng, máy, tiến trình viết trong mẫu nằm ở một trường
  6 mẫu cũ vẫn ra trường cũ              chỉ khi sửa một parser đã có
```

**Tệp mẫu** là NDJSON, mỗi dòng một đối tượng: `line` là dòng thô, `event` là các trường phải ra, tên như trong tệp parser. `source`, `license` bắt buộc với parser đi kèm (F-22). `received_at` là giờ nhận giả; bỏ trống thì là cuối năm 2026, nên dòng RFC 3164 ra cùng kết quả dù kiểm ngày nào. Mẫu của parser đi kèm ở `content/parsers/samples/<id>.ndjson`, nằm trong binary để `parser list` chạy được cổng trên máy đã cài. Khoá lạ trong mẫu là lỗi.

**Mẫu phải nói chuyện gì đã xảy ra.** `event` bắt buộc có `class_uid` và `activity_id` (mẫu lớp 0 chỉ cần `class_uid`, mục 3.12), và `status_id` khi parser ghi nó. ADR-0032 đòi “loại hành động không phải hằng số”; máy không tự biết dòng nào là đăng nhập hỏng, nên người viết mẫu nói và cổng 3 so từng dòng. Đòi các mẫu ra ít nhất hai hành động thì loại log chỉ có một việc (log truy vấn DNS) không bao giờ qua. **Cái mất:** người viết sai cả parser lẫn mẫu theo cùng một kiểu thì cổng không thấy.

**Ghi vết nhánh.** `decl.Program.Branches` kể mọi ca và mọi giá trị của mọi `map`; `Program.Trace` chạy như `Parse` và báo nhánh đã đi qua. Cổng 4 đòi mẫu đi qua hết: nhánh không mẫu nào chạm là chỗ ánh xạ sai nằm yên.

**Lúc nào chạy:**

| Nơi | Chạy | Hỏng thì |
|---|---|---|
| CI (`TestContentParsers_F21`) | Mọi parser đi kèm; thiếu tệp mẫu cũng đỏ | Không phát hành |
| `siemctl parser test <tệp> [<mẫu>]` | Năm cổng đầu, không đụng bản cài | Mã thoát khác 0 |
| `parser add`, `parser update` | Trước giao dịch; cổng 6 chạy trong giao dịch, sau khi khoá, vì cần mẫu của đúng bản đang chạy | Không ghi gì, không có dòng kiểm toán |
| `parser list` | Chạy lại cho bản đang chạy bằng binary đang chạy | In `4/6`; `normalizer` vẫn chạy bản đó |

`normalizer` không chạy cổng: nó chỉ biên dịch (mục 3.4). Vì vậy một binary mới siết cổng không làm parser đang chạy ngừng đọc log.

`siemctl.sh` của bản cài chạy lệnh trong container, không thấy tệp trên máy chủ, nên gửi tệp parser, một byte NUL, rồi tệp mẫu qua stdin. Không nêu tệp mẫu thì lấy tệp cùng tên đuôi `.ndjson`.

### 3.6 Che bí mật

`Normalizer.process` che ngay sau khi biết nguồn, trước mọi thứ đọc nội dung dòng:

```text
app: login user=an password=kho-BAU-42
  Lookup(nguồn)           → NoMask = false (mặc định; nguồn chưa khai cũng vậy)
  maskRecord(&env)        → payload và thuộc tính HEC, OTLP: "password=***"; hidden = true
  unwrap, parser, build   → chỉ thấy bản đã che: raw_data, ocsf_json, unmapped_json, cột
  siem.masked = true
```

`event_id` đã tính ở `ingest` trên dòng gốc nên không đổi: gửi lại và đối soát vẫn đếm đúng (INV-11). Che trên cả dòng, không che từng trường sau parser: parser nào, ca nào, Base Event hay nguồn lạ đều qua cùng một chỗ, và parser người dùng không tắt được nó.

**Dạng được che** (`maskSecrets`, `secrets.go`), chỉ thay phần giá trị bằng `***` nên JSON và khoá=giá trị vẫn đọc được:

| Dạng | Ví dụ |
|---|---|
| Khoá kết thúc bằng `password`, `passwd`, `pwd`, `passphrase`, `secret`, `token`, `apikey`, `api_key`, `api-key`, `private_key`, `secret_key`, `access_key`, `authorization` (không phân biệt hoa thường), theo sau là `=`, `:` hay `=>` | `db_password=…`, `"clientSecret": "…"`, `\"token\":\"…\"` |
| `Authorization` kèm lược đồ: giữ lược đồ | `Authorization: Bearer ***` |
| `Bearer` đứng một mình, theo sau ít nhất 16 ký tự | `Bearer ***` |
| Mật khẩu trong URL | `postgres://an:***@db/x` |
| Cờ dòng lệnh viết cách | `--password ***` |
| Thuộc tính HEC, OTLP có tên khoá bí mật: che cả giá trị | `db_password` |

**Cố ý không che**, vì đây là dòng hay gặp mà che là hỏng log: `Failed password for root` của sshd, `passwd: password updated` (tên chương trình), `pam_unix(password:auth)`, `PWD=/home/an` của sudo, giá trị rỗng, `null`, `true`, đã là `***`.

**Sự kiện XML** (dòng mở bằng `<Event` hay `<?xml`) được che theo từng đoạn chữ giữa hai thẻ (mục 3.10). Riêng Sysmon 13: `Details` được che khi `TargetObject` là `…\Winlogon\DefaultPassword` hay `…\AltDefaultPassword`, chỗ chính Windows giữ mật khẩu tự đăng nhập. Danh sách đích danh, không xét theo đuôi "password": xét theo đuôi thì đặt tên giá trị ở khoá `Run` là `password` là giấu được đường dẫn mã độc khỏi luật. Mật khẩu phần mềm khác cất trong registry vẫn lọt.

**Che theo mẫu, không phải che hết.** Bí mật viết dạng lạ, đã mã hoá, hay đứng một mình không có khoá thì lọt. Trang nguồn nói đúng như vậy. Ngược lại, khoá như `next_token` bị che dù giá trị không phải bí mật: parser đọc trường đó sẽ thấy `***`.

**Tắt theo nguồn:** `siem.sources.mask_secrets` (mặc định `true`), đổi bằng `siemctl source create|update -mask=false`, `POST /v1/sources` (`"mask_secrets": false`) hay ô ở form nguồn. Đổi công tắc đi cùng đường với mọi cài đặt nguồn: tăng `config_versions.version`, một dòng kiểm toán, có hiệu lực ở lần đọc bản chụp kế tiếp. Trong bản chụp, trường là `no_mask` để zero value (bản chụp cũ trên đĩa không có trường này) nghĩa là che.

**Đường nóng:** viết tay, một lượt, không cấp phát khi không có gì để che (180 ns cho một dòng sshd trên i7-12700H, ngày 30/12/2026). Đoạn đã che được bỏ qua, nên dòng dựng để hại (`password=` lặp tới 256 KiB) không thành thời gian bình phương (T-09).

**Những chỗ còn giữ dòng gốc:** `ingest.raw` và `ingest.raw.dlq` trong Kafka. Đổi công tắc hay thêm mẫu **không** che lại sự kiện đã vào kho.

### 3.7 Bỏ dòng và lấy mẫu

```yaml
cases:
  - name: kiem-suc-khoe
    when: {field: msg, prefix: "GET /healthz"}
    drop: true                 # ca chỉ có name, when, drop
  - name: nhieu-tieng
    when: {field: msg, prefix: "debug"}
    class: 3002
    activity: 1
    sample: {one_in: 10}       # giữ một trong mười dòng khớp
    set: {…}
```

Ca vẫn được thử theo thứ tự; ca đầu khớp thì dừng. Ca `drop` khớp thì parser trả `parsers.ErrDropped`; ca có `sample` mà dòng không trúng thì trả `parsers.ErrSampled`. `Normalizer` không coi hai cái này là lỗi: `Result` không có sự kiện hay thư lỗi, và offset được commit cùng lô.

**Chọn mẫu:** giữ khi `Input.Sample % one_in == 0`, với `Sample` là 4 byte đầu của `event_id` (SHA-256, chia đều). Đọc lại Kafka giữ đúng những dòng cũ (INV-11). Parser chỉ thấy 32 bit đó, không thấy định danh (T-19).

**Đếm:** metric `siem_normalize_records_total{result="dropped"|"sampled"}`, và `siem.source_stats.dropped`, `.sampled` theo ngày cho trang nguồn và `GET /v1/sources`. `Service` chỉ cộng sau khi lô đã bền; `app` ghi vào PostgreSQL mỗi phút bằng một kết nối `siem_app` riêng. Đây là số để hiển thị: tiến trình chết thì mất phần chưa ghi, đọc lại một lô thì đếm hai lần.

**Sáu cổng:** mẫu của dòng bị bỏ là `{"line": "…", "dropped": true}`, không có `event`. Cổng 3 đòi parser bỏ đúng dòng đó. Cổng 4 đòi mỗi ca `drop` có mẫu, và không dòng rác nào bị bỏ, để một điều kiện quá rộng không nuốt log lạ. Cổng 6: dòng bản đang chạy đọc được mà bản mới bỏ thì hỏng; dòng bản đang chạy bỏ thì không xét.

**Cái mất:** dòng bỏ không vào kho, không tìm được, luật không thấy. Nó đã bền ở `ingest.raw` (trả 200 vẫn đúng) và mất hẳn khi Kafka dọn. INV-04 (“không hiểu thì giữ”) vẫn giữ: đây là dòng parser đã hiểu và người vận hành chọn không giữ.

### 3.8 Che theo parser (`mask`)

```yaml
mask:
  - 'card=(\d+)'                 # nhóm thứ nhất thành ***, phần còn lại của chỗ khớp giữ nguyên
  - 'cccd[=: ]+(\d{12})'
cases: …
```

`Program` cài `parsers.Masker`; `Normalizer` gọi nó trên dòng thô ngay trước `Parse`, sau việc che ở mục 3.6. Nhờ vậy `raw_data`, `unmapped`, cột và Base Event đều là bản đã che, và sự kiện có `siem.masked`. Bước này chạy cả khi nguồn tắt việc che mật khẩu: nó là ý của người viết parser.

Che trên dòng chứ không theo tên trường: che `user.name` mà `raw_data` còn nguyên thì không che gì. Với dòng đi qua HTTP, regex khớp trên cả vỏ JSON của bộ chuyển log. Thuộc tính HEC, OTLP không bị bước này che.

- Mỗi regex cần ít nhất một nhóm; tối đa 20 regex, cỡ tính chung vào trần 5.000 lệnh.
- Mỗi regex che từng chỗ tới 64 chỗ trên một dòng; hơn nữa thì che hết phần còn lại (mất chữ còn hơn lọt), để một regex ẩu không thành thời gian bình phương.
- **Cổng kiểm:** mẫu được che trước khi đọc, nên `event` nêu giá trị `***`. Mỗi regex là một nhánh mà mẫu phải chạm (cổng 4). Cổng 5 không đòi giá trị đã che. Cổng 6 không coi giá trị mẫu cũ ghi rõ mà bản mới che là đọc sai.

**`split_array`** cần một dòng mang mảng, tức bộ đọc `json`, mà đợt A chưa parser nào đọc JSON. Nó làm cùng bộ đọc đó ở ticket 39, mã sự kiện con đã có (`ids.SplitEventID`).

### 3.9 `linux-auth`, `nginx`, `apache`

| Parser | Ca | Lớp |
|---|---|---|
| `linux-auth` | `include: sshd` | 3002 |
| | Lệnh chạy qua sudo | 1007, `process.cmd_line` |
| | Sudo từ chối (sai mật khẩu, không trong sudoers, lệnh không được phép) | 3002, thất bại |
| | Dòng `pam_unix` của phiên, của `sudo`; phiên của `systemd-logind` | 0 (mục 3.12) |
| `nginx`, `apache` | Yêu cầu có phương thức và đường dẫn | 4002, hành động theo phương thức |
| | Dòng yêu cầu hỏng (máy quét gửi byte TLS) | 4002, hành động 99, giữ ở `unmapped.request` |

Chữ do người gửi đặt không được làm sự kiện nói sai (T-80):

- **Tên đăng nhập SSH có dấu cách** (`ssh 'a b'@máy`): trước đây dòng thành Base Event, nên dò mật khẩu với tên như vậy thoát mọi luật. `sshd` 1.2.0 thêm một ca chỉ nhận dòng `Failed password|none|keyboard-interactive/pam` kết thúc bằng phiên bản SSH: neo `$` buộc sau địa chỉ thật không còn chữ nào của người gửi, nên chỉ có một cách tách dù tên chứa cả ` from `. Dòng `publickey` còn đuôi chứa ID chứng chỉ do người gửi đặt, nên **không** nới: tên có dấu cách ở đó vẫn là Base Event.
- **Sudo:** thư mục, biến môi trường và tham số lệnh được ghi nguyên. Dòng có hai ` ; USER=` thì không biết cái nào thật: hai ca "mơ hồ" đứng trước, không ghi người chạy thay, giữ nguyên cả đoạn làm lệnh (luật so một phần chữ vẫn thấy) và đặt `unmapped.sudo_ambiguous`. Chỉ cấm dấu `;` trong `PWD` thì **không** đủ, vì chính dấu `;` giả bị đọc thành dấu ngăn.
- **Access log:** tên đăng nhập basic auth có dấu cách không được làm yêu cầu thành Base Event. Neo vào giờ đúng dạng theo sau là dấu nháy, thứ máy chủ luôn thoát trong tên.
- Dòng `pam_unix` không bao giờ thành đăng nhập: `sshd` và `sudo` đã ghi cùng việc đó bằng dòng riêng. Dòng phiên và dòng của `sshd`, `sudo` là lớp 0; dòng `auth` của `su`, `login` vẫn mang `syntax` vì không dòng nào khác ghi lần hỏng đó.

**Trường tìm được mới:** `http_request.url.url_string` và `http_response.code`, đọc hai cột `http_url`, `http_status` có sẵn. `process.cmd_line` nay có người ghi. Phương thức, user agent và referrer nằm trong `ocsf_json` nhưng chưa gọi tên được trong câu (TD-78).

**Danh sách trường parser khai** (`Program.Fields`): suy từ các khoá của `set`, không viết tay, nên không lệch được với tệp. CI đòi mỗi trường có ít nhất một mẫu cho ra nó.

### 3.10 Bộ đọc `windows_event` và `windows-security`

`read: [windows_event]` đọc một phần tử `<Event>` XML (EvtRenderEventXml), thứ Fluent Bit gửi khi bật `render_event_as_xml`. Mỗi tệp đúng một bộ đọc; `include` chỉ lấy được parser cùng bộ đọc.

```text
<Event><System>…EventID 4625, Channel Security, Provider …-Security-Auditing, Computer WIN-01…</System>
       <EventData><Data Name='TargetUserName'>administrator</Data> <Data Name='IpAddress'>192.0.2.44</Data> …
  winevent.Parse → Key "Security/Microsoft-Windows-Security-Auditing/4625", Time, Computer,
                   Fields [EventID, Channel, Provider_Name, Computer, TargetUserName, IpAddress, …]
  ca "dang-nhap-hong" (when: event_key eq …/4625) → set chép vào chỗ OCSF
  trường còn lại   → unmapped.<tên của Windows>
```

- **Đọc theo luồng** bằng `xml.Decoder.Token`, không `Unmarshal`: trần độ sâu và số trường xét trong lúc đọc. `EventData` là `Data@Name`; `UserData` (sự kiện 1102) là các phần tử con của phần tử bọc. `Data` không tên mang tên `Data`; tên lặp nối giá trị bằng xuống dòng.
- **Trường parser đọc được** là mọi tên trong sự kiện, `EventID`, `Channel`, `Provider_Name`, `Computer` và `event_key`. Tên lạ không phải lỗi biên dịch (không biết trước sự kiện có gì); gõ nhầm thì cổng 3 bắt vì mẫu thiếu trường.
- **`event_key` = `<kênh>/<bên phát>/<mã>`.** Ca chọn bằng một phép so, không cần thêm thao tác "và". Phải có kênh: tài khoản thường ghi được vào kênh `Application` với tên bên phát và mã bất kỳ (T-81).
- **`-` là rỗng:** Windows ghi vậy cho "không có". Cổng 0 cũng bỏ, để không có `src_endpoint` rỗng.
- **Không mất trường:** trường mà `set` của ca khớp không đọc thì vào `unmapped`. Loại sự kiện chưa có ca thành Base Event mà mọi trường vẫn ở `unmapped`, nên `unmapped.EventID=4672` tìm được. Loại chưa có ca của **đúng kênh** tệp nhận thì không có `parse_error` (ca lớp 0 cuối tệp, mục 3.12).
- **Ký tự XML cấm** (byte điều khiển, byte không phải UTF-8, `&#1;`) được thay bằng U+FFFD trước khi đọc: người chạy lệnh đặt được chúng vào dòng lệnh, và không thay thì cả sự kiện thành Base Event.
- **Che bí mật** trong XML làm theo từng đoạn chữ giữa hai thẻ (mục 3.6): che cả dòng thì một dấu nháy không đóng nuốt tới hết dòng và làm hỏng XML. Đoạn có thực thể hay tham chiếu ký tự (`&quot;`, `&#34;`, `&#x22;`) được giải rồi mới tìm bí mật, còn chỗ che được thay thẳng trên byte gốc, nên mọi byte khác của `raw_data` giữ nguyên (TD-100). `<Data Name='…password'>` che cả giá trị.

`windows-security` 1.1.0:

| Sự kiện | Lớp | Chép vào |
|---|---|---|
| 4624, 4625 | 3002, thành công hay hỏng | `user.name` = `TargetUserName`, `src_endpoint` = `IpAddress`/`IpPort`/`WorkstationName`, `dst_endpoint.hostname` = `Computer`, `auth_protocol` |
| 4688 | 1007 | `process.{pid,name,file.path,cmd_line}`, `process.parent_process.{pid,name,file.path}`, `user.name` = `SubjectUserName` |
| 4720 | 3007 (User Management; Account Change đã bị OCSF bỏ) | `user.name` = tài khoản mới |
| 1102 | 1008 (Event Log Activity) | `log_name` = `Security`, `user.name` = người xoá |

`sysmon` 1.2.0 (kênh `Microsoft-Windows-Sysmon/Operational`):

| Sự kiện | Lớp, hành động | Chép vào |
|---|---|---|
| 1, tạo tiến trình | 1007, Launch | `process.*`, `process.parent_process.*`; `process.file.hashes.sha256` từ `Hashes` khi Sysmon tính SHA-256 (từ 1.2.0, ADR-0064; `Hashes` vẫn ở `unmapped`) |
| 3, kết nối mạng | 4001, Open | `src_endpoint`, `dst_endpoint`, `connection_info.{protocol_name,direction_id}` (`Initiated`), `actor.process` |
| 11, tạo tệp | 1001, Create | `file.{name,path}`, `actor.process` |
| 13, đặt giá trị registry | 201002 (Registry Value Activity của phần mở rộng Windows), Set | `reg_value.{path,name,data}`, `actor.process` |
| 22, hỏi DNS | 4003, Traffic | `query.hostname` (chữ thường), `actor.process`, `src_endpoint.hostname` |

`category_uid` của lớp mở rộng là `class % 100000 / 1000`, không phải `class / 1000`. `user.name` lấy phần sau `\` của `User` (`CORP\an` → `an`) để khớp sự kiện Security của cùng người. `windows` gộp `sysmon` cùng ba tệp Windows kia bằng `include`, cho máy gửi nhiều kênh qua một kết nối. Loại Sysmon khác thành Base Event với mọi trường ở `unmapped`, không có `parse_error`.

Trường được chép vào chỗ OCSF mà câu tìm không đọc (`process.file.path`, `src_endpoint.hostname`, `auth_protocol`, `file.path`, `reg_value.path`) còn được chép thêm vào `unmapped` với tên Windows.

**Cột kho:** `process_name` lấy `process.name`, không có thì `actor.process.name` (tiến trình đã mở kết nối, ghi tệp); `dns_query` lấy `query.hostname`, để `ioc=` khớp; `dst_ip`, `dst_port` lấy `dst_endpoint`. Ba cột sau trước đó chỉ tín hiệu của luật điền, nên `dst_endpoint.ip` không khớp sự kiện nào của parser.

**Chưa thử trên Windows thật** (phép thử 4, TD-79). `deploy/collectors/fluent-bit-windows.yaml` gửi khoá `System` (tên gây hiểu lầm: đó là XML của cả sự kiện) làm thân OTLP; đã thử ngày 30/12/2026 bằng Fluent Bit 5.2.2 trên Linux với đầu vào giả. Tệp này không nằm trong trang nguồn.

### 3.11 Trang "Parser"

`/parsers` liệt kê mọi parser kèm số cổng đạt, chạy lại ở mỗi lần xem nên nói đúng về bản siem-go đang chạy. `/parsers/{id}` và `/new-parser` là một form: tệp, dòng mẫu, dòng log để thử, múi giờ. Hai nút:

```text
"Thử, không lưu"  → POST /parser-try  → api.ParserDesk.Try
                       gate.Run(tệp, mẫu)          → sáu cổng
                       normalize.Trial(tệp, dòng)  → đúng đường của normalizer: che, mask, bóc vỏ JSON, đọc, dựng sự kiện
"Thêm", "Lưu bản mới" → POST /parsers, /parsers/{id} → content.ParserStore.Add | Update + dòng kiểm toán, một giao dịch
```

- **Thử đi đúng đường thật.** `normalize.Trial` dựng một `Normalizer` với một nguồn giả và chạy `process`, không viết lại bước nào. Bản ghi giả đi như qua HTTP nên vỏ JSON của Fluent Bit được bóc. Cái không giống thật: bước `sample` không bao giờ loại dòng (mã sự kiện giả là 0), và thuộc tính HEC, OTLP không có.
- **Quyền** như ghi nguồn: `sources.write` và xem được mọi nguồn, cho cả xem, thử và lưu. Trần: tệp 64 KiB, mẫu 256 KiB, 20 dòng thử tổng 64 KiB, hạn 30 giây (cổng tự chặn ở 10 giây).
- **`siem_api` được ghi** `parsers` (thêm, đổi cột `revision`) và `parser_versions` (chỉ thêm), migration 00047. Cái mất: một `api` bị chiếm đổi được cách đọc log của mọi nguồn, kể cả thêm bước `drop` mà không qua cổng (mô hình đe doạ T-13).
- Parser đi kèm chỉ xem và thử; lưu nó là thêm một parser mang id khác. REST chưa có đường parser (TD-90).

### 3.12 Đọc được, chưa có lớp OCSF

Quyết định ở [ADR-0050](../adr/0050-dong-doc-duoc-chua-co-lop-ocsf.md) (ticket 07). Trước đó dòng `sshd` không phải đăng nhập (mở phiên, đóng kết nối) mang `parse_error = syntax` như một dòng hỏng (TD-39), nên trang nguồn của một máy Linux đỏ dù parser chạy đúng. Nay chúng là Base Event `class_uid = 0`, `parse_error` rỗng, `parser` có tên. Không cột mới, không giá trị mới.

**Trong tệp parser**, ca lớp 0 chỉ có `name`, `when`, `class: 0`, cùng `keeps` và, từ ADR-0065, `set` với đúng một đích `time`; `activity`, `sample` và mọi đích khác là lỗi biên dịch. Sự kiện giữ đúng phần bộ đọc đã đọc:

```text
<86>Dec  3 10:40:00 web-01 sshd[1100]: Connection closed by 10.0.1.5 port 51514
  đọc syslog      → time, host=web-01, app=sshd, msg="Connection closed by …"
  ba ca đăng nhập → không khớp
  ca ket-noi      → khớp, class 0: không set gì
  sự kiện         → class_uid 0, parse_error rỗng, parser sshd 1.3.0, time, device.hostname web-01,
                    unmapped.app_name sshd, unmapped.proc_id 1100, raw_data là cả dòng
```

| Parser | Ca lớp 0 | Vẫn mang `syntax` |
|---|---|---|
| `sshd` 1.3.0 | Năm ca đứng sau mọi ca đăng nhập: kết nối, đứt trước xác thực, phiên, dòng đi kèm một lần bị từ chối, dịch vụ. Mỗi ca liệt kê đúng đầu dòng, neo `^` | Dạng chưa liệt kê, gồm một dòng đăng nhập đổi dạng |
| `linux-auth` 1.1.0 | Ca của `sshd`; phiên `pam_unix`; `pam_unix(sudo:auth)`; phiên `systemd-logind` | `pam_unix(su:auth)`, `(login:auth)`; dòng của chương trình khác |
| `windows-security` 1.1.0 | Ca cuối: `event_key` bắt đầu bằng `Security/` | Sự kiện kênh khác |
| `sysmon` 1.1.0 | Ca cuối: đúng kênh và bên phát Sysmon | Như trên |
| `windows` 1.1.0 | Hai ca cuối ở trên, theo `include` | Như trên |
| `nginx`, `apache` | Không có | Mọi dòng error log |

**Ca cuối của Windows chỉ nhận kênh của mình**, dù ADR cho parser đọc cấu trúc một ca nhận hết. Một ca nhận mọi thứ ở `windows-security` đứng trước mọi ca của `sysmon` trong `windows` (vì `include` chèn tại chỗ), nên nuốt hết sự kiện Sysmon; và nó biến một sự kiện giả ở kênh `Application` (T-81) thành dòng "đọc được". **Cái mất:** kênh `System`, `Application`, PowerShell gửi tới các parser này vẫn đếm là hỏng. Bộ chuyển log đi kèm chỉ gửi `Security` và Sysmon.

**Giờ của thiết bị** (ADR-0065). Cảnh báo IDS, log UTM, bản ghi auditd và dòng CEF, LEEF không có `dst` giữ giờ ở một trường của dòng, không phải ở header. Ca lớp 0 đặt nó bằng `set`:

```yaml
- name: canh-bao-ids
  when: {field: event_type, eq: alert}
  class: 0
  set:
    time: {from: timestamp, as: time}   # chỉ from và as; split, map, const là lỗi biên dịch
```

| Trường giờ | Sự kiện |
|---|---|
| Đọc được | `time` là giờ đó, rồi qua hàng rào T-28 như mọi giờ trong log (+15 phút, −365 ngày) |
| Vắng hay rỗng | Giữ giờ header, không có thì giờ nhận |
| Có mà không đọc được | Base Event mang giờ header và `parse_error = syntax`, như ca có lớp. ADR-0065 viết `parse_error = value`; mã không có giá trị đó, và ca có lớp ra `syntax`, nên theo ca có lớp |

**Thêm `set.time` vào parser người dùng đang chạy:** nếu mẫu của bản đang chạy nêu `time` bằng giờ header cho ca đó thì cổng 6 chặn (mẫu cũ nằm trong kho, không sửa được). Đi hai bước: tải lại đúng parser cũ với mẫu bỏ `time` ở sự kiện lớp 0, rồi tải bản mới (TD-124). Parser đi kèm không qua cổng 6.

Trường đã đọc **vẫn ở `unmapped`**: ca lớp 0 không tiêu thụ trường nào. Dùng được với cả ba đường đọc (`syslog`, `windows_event`, chuỗi bộ đọc); ở parser chỉ đọc `syslog`, trường là nhóm regex của `when`.

**Đã thử trên log thật** (30/12/2026): `sshd` 1.3.0 chạy trên 15.430 dòng journal `sshd` của máy phát triển, chỉ đếm, không in hay ghi dòng nào: 12 đăng nhập, 15.418 lớp 0 (`ket-noi` 11.646, `truoc-xac-thuc` 3.763, `may-chu` 9), 0 `syntax`. Trước ticket này 15.418 dòng đó đều mang `syntax`. **Chưa gặp dòng thật** của ca `phien`, `kem-xac-thuc`, của `linux-auth`, và chưa có sự kiện Windows thật nào.

**Số ở trang nguồn** và ở `siemctl source health` là hai cột: hỏng (`parse_error != ''`) và chưa có lớp (`class_uid = 0 AND parse_error = ''`), cả hai trong 24 giờ. Cột thứ hai không in đậm: nó không phải lỗi. `siem_normalize_records_total` đếm dòng lớp 0 là `event`, không phải `base_event`, và `siem_normalize_parse_errors_total` không tăng.

**Tìm:** `class_uid=0 parse_error=""`. ADR-0050 viết `class_uid:0 AND parse_error:""`, cú pháp đó không biên dịch được (ngôn ngữ truy vấn so bằng `=`).

**Cổng** (mục 3.5) đổi bốn chỗ, nếu không thì không ca lớp 0 nào qua được:

| Cổng | Với lớp 0 |
|---|---|
| 3 | Mẫu khai `"class_uid": 0`, không cần `activity_id`; không đòi `activity_id` và `severity_id` khác 0. Ca đặt `time` thì mọi mẫu rơi vào nó phải nêu `time` |
| 4 | Ca đặt `time` thì ít nhất một mẫu của nó nêu giờ khác giờ nhận giả (và khác 0), để thấy giờ lấy từ dòng. Vẫn đòi mẫu đi qua mọi ca. Một dòng rác đọc thành lớp 0 chỉ được chấp nhận ở parser đọc cấu trúc; ca nhận hết của parser chữ vẫn trượt ở đây |
| 5 | Không tính mẫu lớp 0: ca đó không hứa ánh xạ gì |
| 6 | Mẫu cũ là lớp 0 mà bản mới xếp được lớp thì đạt; các trường khác của mẫu vẫn phải ra đúng |

Cổng không chặn được một ca quá rộng mà không khớp dòng rác nào (ADR-0050 đã ghi). Với `sshd`, `linux-auth` thứ giữ là thứ tự ca, `^` và `TestSshd_StrangeStaysBroken`. Cổng cũng không phân biệt giờ do `set.time` đọc với giờ của header: `set` trỏ nhầm trường mà mẫu chép giờ header làm giờ sự kiện thì vẫn đạt. Với parser đi kèm, `TestContent_ClasslessTimeFromLine` đòi mỗi ca đặt giờ có một mẫu mà hai giờ khác nhau.

**Chuyển đổi và cái mất:**

- Sự kiện đã vào kho giữ nguyên `parse_error = syntax`, không viết lại. Chúng còn nằm trong số "hỏng" tới khi ra khỏi cửa 24 giờ. Câu tìm nào dựa vào `parse_error` của các dòng này phải đổi.
- **Parser người dùng có `include: sshd`** lấy luôn năm ca lớp 0 vào đúng chỗ đó. Ca riêng đứng **sau** `include` mà khớp cùng dòng thì không còn được thử: dòng thành lớp 0 và luật dựa vào ca đó thôi thấy nó. Ca như vậy phải chuyển lên trước `include`. `parser list` báo bản đang chạy trượt cổng 4 (chưa có mẫu cho năm ca), còn `normalizer` vẫn chạy nó; lần `parser update` sau phải thêm mẫu.
- Regex của `sshd` nay chiếm 1.503 trong 5.000 lệnh (trước 124). Tệp người dùng nào `include: sshd` và đã dùng hơn 3.497 lệnh của riêng mình sẽ không biên dịch được sau khi nâng cấp: nguồn của nó ra `no_parser` và `parser-check` mở sự cố.

## 4. Dữ liệu

Migration `00042_parser.sql`:

```sql
CREATE TABLE siem.parsers (
    name       text PRIMARY KEY CHECK (name ~ '^[a-z0-9][a-z0-9-]{0,63}$'),
    revision   integer NOT NULL CHECK (revision >= 1),
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE siem.parser_versions (
    name       text NOT NULL REFERENCES siem.parsers,
    revision   integer NOT NULL CHECK (revision >= 1),
    version    text NOT NULL,                                     -- semver khai trong tệp
    source     text NOT NULL CHECK (octet_length(source) <= 65536),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (name, revision)
);
```

Migration `00043_parser_mau.sql` thêm cột `samples text NOT NULL DEFAULT ''` (tối đa 256 KiB) vào `parser_versions`: cổng 6 cần mẫu của bản đang chạy. Kết quả cổng **không** được lưu, khác dòng 3B.1 của kế hoạch: lúc ghi thì luôn là 6/6, còn binary sau siết cổng thì số đã lưu nói sai; `parser list` chạy lại.

`siem_app` chỉ đọc hai bảng. `siem_api` thêm được parser và bản mới từ ticket 35 (mục 3.11), không sửa hay xoá được bản cũ.

Migration `00044_che_bi_mat.sql` thêm `mask_secrets boolean NOT NULL DEFAULT true` vào `siem.sources`, và `GRANT UPDATE (mask_secrets)` cho `siem_api`: role này chỉ được sửa bảng nguồn theo từng cột.

Migration `00045_dem_dong_bo.sql` thêm `dropped`, `sampled` vào `siem.source_stats` và `GRANT UPDATE` hai cột đó cho `siem_app`.

## 5. Trần

| Trần | Giá trị | Chạm thì |
|---|---|---|
| Tệp parser | 64 KiB | Lỗi biên dịch |
| Số ca một tệp | 200 | Lỗi biên dịch |
| Bộ đọc nối nhau | 3 (hôm nay một: `syslog` hay `windows_event`) | Lỗi biên dịch |
| Sự kiện XML: độ sâu; số trường | 16; 256 | Base Event `syntax` |
| Alias YAML | Không cho | Lỗi biên dịch |
| Tổng cỡ mọi regex của một tệp | 5.000 lệnh sau biên dịch (`sshd` dùng 1.503, `linux-auth` 2.242; trước ticket 07 `sshd` dùng 124) | Lỗi biên dịch |
| Tệp mẫu | 256 KiB, 500 mẫu, mỗi dòng 16 KiB | Hỏng cổng 2 |
| Sáu cổng cho một parser | 10 giây, hỏi giữa các dòng | Hỏng cổng 2 |
| Số parser người dùng | 200 | Lệnh `add` bị từ chối; bản chụp vượt trần bị từ chối |
| `sample.one_in` | 2 tới 1.000.000 | Lỗi biên dịch |
| Regex của `mask`; số chỗ mỗi regex che trên một dòng | 20; 64 | Lỗi biên dịch; che hết phần còn lại |
| Che bí mật một dòng | Tuyến tính theo độ dài dòng; dòng đã bị cắt ở 256 KiB | T-09 |
| Thời gian khớp một regex | Tuyến tính theo độ dài dòng (RE2) nhân cỡ biểu thức; dòng đã bị cắt ở 256 KiB | T-09 |

## 6. Khi lỗi

| Tình huống | Người gọi thấy | Bên trong |
|---|---|---|
| Tệp đi kèm không biên dịch được | Tiến trình panic lúc dựng `Normalizer` | Lỗi của bản phát hành; bài thử biên dịch mọi tệp nên CI chặn trước |
| Parser panic | Bản ghi vào `ingest.raw.dlq`, sự cố ở `siemctl issues` | `recover` của `safeParse`; việc `raw-dlq-check` |
| Tệp hay mẫu không qua cổng | Lệnh in cổng nào và vì sao, mã thoát khác 0 | Không ghi gì. Lời báo có thể chép giá trị từ dòng mẫu: nó chỉ đi ra terminal của người đưa mẫu, không vào log hay nhật ký kiểm toán |
| PostgreSQL chết | `normalizer` chạy tiếp bằng `parsers.snapshot` | Báo động "bản chụp cũ" sau 15 phút, như bảng nguồn |

## 7. Quan sát

`siem_normalize_parse_errors_total` và cột `parser_version` giữ nguyên nghĩa; dòng "đọc được, chưa có lớp" không còn làm bộ đếm lỗi tăng (mục 3.12). Thêm `siem_parser_compile_errors_total{parser}` và các số đo `siem_snapshot_*{name="parsers"}`.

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
| Đổi 200 lần khi có tải, đủ số sự kiện | `TestDecl_SwapUnderLoad_INV11` | 08 |
| Tệp hỏng trong bảng giữ bản cũ | `TestParsers_BrokenKeepsPrevious` | 08 |
| Thêm, sửa, tên trùng, trần, quyền của `siem_app` | Bài tích hợp của `internal/content` | 08 |
| `normalizer` đang chạy nhận parser mới và bản sửa, không mất dòng | `TestNormalizer_PicksUpUserParser_INV11` | 08 |
| Báo động tệp hỏng và log vào topic lỗi | `TestParserCheck_Ticket08`, `TestRawDLQCheck_Ticket08`, kịch bản diễn tập `parser-hong`, `log-vao-topic-loi` | 08 |

| Mỗi cổng bắt đúng lỗi của nó; mẫu cũ | `TestGates_EachCatches`, `TestRun_OutOfTime` | 09 |
| Mọi parser đi kèm qua sáu cổng, có nguồn và giấy phép | `TestContentParsers_F21` | 09 |
| Từng dạng bí mật, và dòng trông giống mà không phải | `TestMaskSecrets_T39` | 10 |
| Không còn bí mật ở bề mặt nào; `event_id` và lớp không đổi; nguồn tắt che | `TestMask_AllSurfaces_T39` | 10 |
| Không cấp phát khi không che; dòng để hại không thành bình phương; byte bất kỳ | `TestMaskSecrets_NothingNoAlloc`, `TestMaskSecrets_Linear_T09`, `FuzzMaskSecrets_T39` | 10 |
| Công tắc qua kho, bản chụp, role `siem_api`, CLI, REST, web | `TestStore_MaskSwitch_T39`, `TestSourceMask_Flag_T39`, `TestSources_Create`, `TestWeb_Source_NoMask_T39` | 10 |
| `drop`, `sample`: biên dịch, chạy, chọn lại như cũ | `TestCompile_Rejects`, `TestProgram_DropAndSample`, `TestProcess_DropAndSample_INV11` | 10 |
| Dòng bỏ không ra `events.norm`, offset vẫn commit, số đếm | `TestService_DroppedLines_INV11`, `TestStore_Skips`, `TestWeb_Source_Skipped` | 10 |
| Cổng với dòng bỏ và `mask` | `TestGates_EachCatches` | 10 |
| `mask`: chạy, trần, `raw_data` và Base Event đã che | `TestProgram_Mask_T39`, `TestProcess_ParserMask_T39` | 10 |
| `include`, hành động theo HTTP, giờ access log, mã trả lời quá 16 bit | `TestProgram_Include`, `TestCompile_IncludeAndActivityRejects`, `TestProgram_AccessLog` | 11 |
| Không giả được người, địa chỉ hay lệnh bằng chữ người gửi đặt | `TestSshd_SpacedUser_T67`, `TestProgram_SudoSpoof_T80` | 11 |
| Dòng thô tới cột `http_url`, `http_status`, `process_cmd_line` | `TestProcess_HTTPAndProcessColumns` | 11 |
| Mỗi trường parser khai có mẫu cho ra | `TestContentParsers_F21` | 11 |
| Thử đi đúng đường của normalizer; trang thoát chữ độc, giữ chữ đã gõ, đòi quyền; `siem_api` thêm, sửa, không sửa bản cũ | `TestTrial_SamePath_T39`, `TestWeb_Parsers_ListAndPage_T04`, `TestWeb_Parsers_Try`, `TestWeb_Parsers_Save`, `TestParserAdmin_SiemAPI_T13`, `TestAPIRole_KeepsParserHistory_T13` | 35 |
| Đọc XML: trường, thực thể, ký tự cấm, trần; byte bất kỳ | `TestParse`, `TestParse_Rejects`, `FuzzWinEvent_T09` | 12 |
| Năm sự kiện Sysmon, lớp mở rộng, parser gộp; cột tiến trình, đích, DNS | `TestWinEvent_XML_Sysmon`, `TestProcess_SysmonColumns`, `TestProcess_SysmonRegistryPassword_T39` | 13 |
| Năm sự kiện Windows, giả kênh, loại chưa có ca, tiến trình | `TestWinEvent_XML`, `TestWinEvent_ForgedAndUnknown`, `TestWinEvent_Process`, `TestCompile_Windows` | 12 |
| Sự kiện XML tới cột kho; che bí mật không làm hỏng XML | `TestProcess_WindowsXML_T39_T81` | 12 |
| Tệp mẫu: trần, khoá lạ; tệp bất kỳ không panic | `TestParseSamples_Limits`, `FuzzRun` | 09 |
| Ca lớp 0: hình bị ép lúc biên dịch; sự kiện chỉ giữ phần đã đọc | `TestCompile_Rejects`, `TestProgram_ClasslessCase` | 07 |
| Mọi dạng đã liệt kê là lớp 0; dòng đăng nhập đổi dạng vẫn `syntax` | `TestSshd_ReadButNoClass`, `TestSshd_StrangeStaysBroken` | 07 |
| 2.000 dòng của bộ sinh tải không dòng nào mang `parse_error` | `TestShippedSSHD_ReadsLoggen_TD39` | 07 |
| Sự kiện `Security`, Sysmon lạ là lớp 0; kênh khác vẫn `syntax` | `TestWinEvent_ForgedAndUnknown`, `TestWinEvent_XML_Sysmon` | 07 |
| Cổng với lớp 0 | `TestGates_EachCatches` | 07 |
| Ca lớp 0 đặt `time`: ba đường đọc, trường vắng, rỗng, hỏng; đích khác là lỗi | `TestDecl_ClasslessTime`, `TestCompile_Rejects`, `TestProgram_CaseOf` | ADR-0065 |
| Giờ đó qua hàng rào T-28 | `TestNormalize_WrongClock_ClassZero_T28` | ADR-0065 |
| Parser đi kèm lấy giờ từ dòng | `TestContent_ClasslessTimeFromLine` | ADR-0065 |
| Hai số tách nhau ở kho, API, web, CLI | `TestLastReceived`, `TestSources_List_Counts`, `TestWeb_Sources_List`, `TestSourceHealth` | 07 |
| Lệnh `parser test`, `add`, `update` với mẫu, và dòng kiểm toán | Bài tích hợp của `internal/siemctl` | 09 |

## 10. Phương án đã loại

- **Đọc lại cấu hình ở mỗi dòng** (cây thao tác duyệt lúc chạy): chậm hơn và mọi lỗi tên trường chỉ lộ khi có log.
- **Ngôn ngữ biểu thức** (Starlark, CEL, hay tự viết): G3B-5 đã chốt tập đóng.
- **Lưu kết quả cổng cạnh bản parser:** xem mục 4.
- **Mẫu nằm trong tệp parser** (khoá `samples`): tệp chạy và tệp thử đổi vì lý do khác nhau, và 64 KiB không đủ cho cả hai.
- **Đo thời gian mỗi dòng thay vì trần cỡ regex:** `normalizer` không có chỗ nào dừng một lần khớp đang chạy.
- **Che bằng danh sách regex:** ngắn hơn, nhưng regex không phân biệt hoa thường chạy trên mọi dòng đắt hơn cả parser, và loại trừ các ca ở trên cần nhìn lui mà RE2 không có.
- **Che sau parser, từng trường:** phải nhớ che ở `raw_data`, `unmapped` và mỗi trường; sót một chỗ là lộ.
- **Che ở `ingest`, trước Kafka:** Kafka cũng sạch, nhưng `event_id` và bản gốc để điều tra hay chạy lại parser mất theo, và `ingest` phải biết công tắc của từng nguồn.
- **Sinh mã Go từ YAML lúc build:** nhanh nhất, nhưng parser người dùng thêm khi đang chạy (ticket 08) không chạy được bằng đường đó, thành hai đường.
- **Giá trị `parse_error` mới hay cột mới cho "chưa có lớp":** ADR-0050.
- **Một ca nhận hết cho `sshd`:** không phải giữ danh sách dạng dòng, nhưng một bản OpenSSH đổi dạng dòng đăng nhập sẽ im lặng thành lớp 0, và con số "hỏng" không còn báo được gì.
- **Một ca nhận mọi sự kiện Windows:** mục 3.12.

## 11. Nợ và việc còn mở

- Phép thử 6 (UDP ở mạng máy chủ), làm được nửa một máy ngày 30/12/2026: tiến trình nghe UDP ở mạng máy chủ, gói gửi từ một container ở mạng bridge, địa chỉ nguồn đọc được là địa chỉ của container (`172.17.0.4`), không qua NAT. **Chưa thử:** gói từ máy thứ hai, và `ufw` có chặn được cổng nhận không.
- Phép thử 7 (GeoIP): số đo ở [LLD 11d](11d-geoip.md).
- Khác kế hoạch mục 3B.1, dời sang ticket sau:
  - `split_array` và `TestDecl_DottedKeyConflict` (ca nano 3) sang ticket 39, vì cần bộ đọc `json` mà đợt A không parser nào dùng. Cái mất tới khi đó: một dòng gói nhiều sự kiện trong một mảng vẫn là một sự kiện.
  - Báo động khi giờ không kèm múi lệch giờ nhận từ 30 phút (nửa sau của `TestDecl_NaiveTime`, ca nano 23) sang ticket 36. Đã làm ở [LLD 11e](11e-bao-doi-dinh-dang.md): sự cố `source-clock:`.
- Còn mang `syntax` dù đọc được (mục 3.12): error log của `nginx`, `apache`; kênh Windows ngoài `Security` và Sysmon; dòng `sshd` hay `pam_unix` chưa liệt kê. Danh sách dạng dòng viết từ hiểu biết về OpenSSH và PAM; phần đã đối chiếu với log thật ở mục 3.12.
- Không đếm số dòng bị che theo nguồn: `siem.masked` nằm trong từng sự kiện nên tìm được.
- Trần 5.000 lệnh đo ngày 30/12/2026: một regex 1.000 lệnh mất 2,4 s trên dòng 256 KiB, 2.000 lệnh mất 4,4 s. Ở trần, một dòng 256 KiB được dựng riêng để hại vẫn tốn hàng chục giây. Người thêm được parser là người vận hành máy, nên trần nhằm chặn lỗi vô ý.
- Phép thử 4 (máy Windows thật): byte mà Fluent Bit gửi, quyền kênh `Security`, chuỗi UTF-16 hỏng (TD-79).

## 12. Cần ddevtk xem

Người viết tự chọn: parser người dùng không được trùng tên parser đi kèm (sửa bản đi kèm là thêm một bản tên khác); `normalizer` chờ bản chụp parser trước khi đọc; `map` thiếu giá trị thì bỏ riêng trường; `url_decode` hỏng thì giữ nguyên chuỗi; trường `*.ip` bắt buộc `as: ip`; hình của `id` và `version` như trên; `core` được ticket 36 dùng ([LLD 11e](11e-bao-doi-dinh-dang.md) mục 3.1); cổng 4 kiểm “hành động không phải hằng số” bằng cách bắt mẫu khai hành động (mục 3.5), yếu hơn một phép thử tự động; danh sách khoá được che và danh sách cố ý không che ở mục 3.6; không che lại sự kiện đã vào kho.
