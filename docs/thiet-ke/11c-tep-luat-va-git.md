# LLD 11c. Tệp luật kiểm trên máy và luật giữ trong Git (ticket 17, 18)

**Trạng thái:** Đã duyệt theo uỷ quyền 27/12/2026 (đủ mười câu đầu của tiêu chí).

**Thuộc giai đoạn:** [giai đoạn 3B](../ke-hoach/giai-doan-3b.md), đợt A, khối 3B.7. **Ticket:** 17, 18. Phần này là một mảnh của [LLD 11](11-noi-dung-va-cai-dat.md), để riêng vì nhiều khối đợt A đang viết song song.

**Thay đổi 30/12/2026 (ticket 18, khớp mã):** `api` tự đọc danh sách luật đi kèm, không nhận từ `app`; `rule diff` chỉ in dòng khác nhau cho luật đang có; sửa tên test.
**Thay đổi 30/12/2026:** bản đầu.

Đọc [ADR-0034](../adr/0034-luat-che-do-tin-hieu-tran-tep-trong-git.md) mục "Tệp luật và Git", [ADR-0032](../adr/0032-cai-xong-la-dung-duoc.md) mục "Bốn loại nội dung" và [LLD 09](09-vong-doi-luat.md) mục 3.1 trước.

## Tiêu chí đủ thiết kế

- [x] 1. Mục tiêu, không phải mục tiêu, `INV-xx` và `T-xx` (mục 1)
- [x] 2. Phương án đã loại (mục 10)
- [x] 3. Hợp đồng đã chạy thử: phép đổi `version` và `mode` tại chỗ là `rewrite` đang chạy thật (LLD 09), giữ nguyên chú thích và cách viết
- [x] 4. Trình tự có nhánh lỗi (mục 3.5, 6)
- [x] 5. Danh tính lấy từ đâu (mục 3.5): DSN quản trị trên máy chủ; `T-13` cập nhật
- [x] 6. Mọi trần có số và hành vi khi chạm (mục 5)
- [x] 7. Metric và log (mục 7): không thêm
- [x] 8. Kế hoạch test (mục 9)
- [x] 9. Chuyển đổi từ mã hiện có (mục 8)
- [x] 10. Việc còn mở không chặn mã (mục 11)

## 1. Phạm vi

**Mục tiêu.** Luật xem lại được trong Git như mã: kiểm được trên máy không cần siem-go, đẩy lên không nhân đôi việc, và không lệnh nào lặng lẽ làm mất độ phủ. Giữ `INV-10` (không gì phình mà không có trần), `INV-06` (mất độ phủ thì phải thấy), `T-13` (nội dung bị sửa: mỗi lần ghi một dòng kiểm toán).

**Không làm ở đây:** mẫu là dòng log thô đi qua parser thật (ticket 19), khoá `requires`, `ignore_when`, `suspicious_when` (ticket 20, cùng lúc có chỗ dùng chúng), `kind: realtime` chạy được (ticket 26, 27), `siemctl content import` (ticket 45), bản nâng cấp cập nhật luật đi kèm (TD-73).

## 2. Chạy thử khi xong

```sh
siemctl rule validate ./luat/          # không cần biến môi trường hay kho nào
siemctl rule test ./luat/              # số mẫu khớp và không khớp của từng luật
siemctl rule diff ./luat/              # cần SIEM_POSTGRES_ADMIN_DSN, không ghi gì
siemctl rule sync ./luat/              # lần hai in "no changes"
siemctl rule release <id>              # trả một luật về cho trang web
```

## 3. Thiết kế

### 3.1 Khoá mới của tệp luật

| Khoá | Bắt buộc | Giá trị |
|---|---|---|
| `kind` | Không, mặc định `scheduled` | `scheduled`. `realtime` bị từ chối "not supported yet" cho tới khi có `matcher`: nhận nó hôm nay là một luật người viết tưởng đang chạy |
| `license` | Không ở luật của người dùng; bắt buộc trong `content/` (F-22) | Mã SPDX, `^[A-Za-z0-9][A-Za-z0-9.+-]{0,63}$` |
| `author` | Đã có từ trước | |
| `tests` | Theo mức kiểm ở mục 3.2 | Đã có từ trước: danh sách `{match: {trường: giá trị}}` hay `{no_match: {…}}` |

Ví dụ:

```yaml
author: siem-go
license: MIT
tests:
  - match: {class_uid: 3002, status_id: 2, src_endpoint.ip: 45.9.1.2}
  - no_match: {class_uid: 3002, status_id: 1, src_endpoint.ip: 45.9.1.2}
```

### 3.2 Hai mức kiểm

| Mức | Ai dùng | Đòi gì |
|---|---|---|
| `detect.Parse` | REST, trang luật, gieo của `migrate up` | Như trước, thêm hai khoá mới. Mẫu có thì phải đúng; không đòi có |
| `detect.Check` | `rule validate`, `test`, `diff`, `sync` | `Parse`, và luật **không phải nháp** phải có ít nhất một mẫu `match` và một mẫu `no_match`. Bộ lọc là `*` thì chỉ đòi `match` |

Vì sao hai mức: đòi mẫu ngay ở `Parse` là làm hỏng `migrate up` của bản cài đang chạy (thư mục luật của người vận hành chưa có mẫu) và chặn sửa luật cũ trên web. Nháp được miễn vì ADR-0034: luật chỉ rời nháp khi có mẫu thật khớp. `Check` chặt hơn `Parse`, nên tệp qua `validate` thì `jobs` đọc được.

`detect.ScanDir` đọc từng tệp của thư mục và trả kết quả **của từng tệp** (luật hay mọi chỗ sai). `Load` và ba lệnh cùng dựng trên nó, nên quy tắc thư mục (chỉ `*.yaml`, không thư mục con, `id` không trùng) chỉ có một chỗ.

### 3.3 `rule validate` và `rule test`

- `validate [dir]`: đúng thì mỗi luật một dòng `id, bản, chế độ` rồi `valid rules: N`. Sai thì mọi dòng `tệp:dòng: khoá: sai gì`, thêm `checked N files, M invalid`, mã thoát 2.
- `test [dir]`: mỗi luật một dòng `id  match 2/2  no_match 1/2`, mẫu trượt in kèm dòng của nó. Có mẫu trượt thì mã thoát 1; tệp không đọc được thì mã 2. `test` không dừng ở mẫu trượt đầu tiên, khác `validate`.
- Chỉ chạy mẫu trong tệp. Thử trên log thật trong kho là nút "Thử" của trang luật (TD-72).

### 3.4 Thư mục `content/` và giấy phép (F-22)

`content.Rules` nhúng `content/rules/*.yaml`, ở tệp riêng cạnh `content.Parsers`. `dashboards/` và `lookups/` được nhúng bởi ticket tạo ra tệp đầu tiên của chúng, vì `go:embed` không nhận mẫu không khớp tệp nào.

`TestContent_License_F22` đi mọi tệp trong `content/` trên đĩa, không chỉ phần đã nhúng:

| Tệp | Đòi |
|---|---|
| `*.yaml` | Khoá `license` ở mức ngoài, trong danh sách `MIT`, `Apache-2.0`, `BSD-2-Clause`, `BSD-3-Clause`, `CC0-1.0`, `CC-BY-4.0`, `DRL-1.1` |
| `parsers/samples/<id>.ndjson` | Có `parsers/<id>.yaml`: dòng mẫu chung giấy phép với parser |
| `*.go`, `*.md` | Không phải nội dung |
| Tệp khác | Đỏ: loại mới thì phải nói trước giấy phép của nó khai ở đâu |

### 3.5 Luật do Git quản

Migration thêm hai cột vào `siem.rules`:

```sql
managed    boolean NOT NULL DEFAULT false  -- luật do Git quản: web và REST chỉ cho xem
removed_at timestamptz                     -- sync --prune đã gỡ: không chạy, không hiện
```

`siem_api` không có quyền `UPDATE` hai cột này, nên chỉ tài khoản quản trị (tức `siemctl` trên máy) đổi được. `detect.Save` và `detect.SetMode`, hai đường ghi của web và REST, từ chối luật `managed` (409).

**`rule sync <dir> [-prune]`** làm trong **một** giao dịch: đọc và kiểm mọi tệp, khoá `siem.rules`, so với bảng, rồi hoặc ghi tất cả hoặc không ghi gì và liệt kê mọi chỗ vướng. Khớp theo `id`, không theo tên.

| Tệp so với bảng | Làm gì |
|---|---|
| Chưa có `id` | Thêm, `managed`. `mode` trong tệp phải là `record` hay `draft`: luật mới không kêu trước khi ai thấy nó ghi nhận gì |
| Có, chưa `managed` (lần đầu Git nhận) | `mode` trong tệp phải bằng chế độ đang chạy. Nội dung khác thì thêm phiên bản. Đánh dấu `managed` |
| Có, `managed` | Nội dung, `mode` hay `version` khác thì thêm phiên bản; chế độ đổi theo bảng chuyển của LLD 09. Không khác thì không làm gì |
| Đã gỡ (`removed_at`) | Sống lại với phiên bản kế, `record` hay `draft`, không chạy bù |
| `managed` mà không còn tệp | Không `-prune`: giữ, và nói ra. Có `-prune`: gỡ; luật đi kèm thì trả về cho web thay vì gỡ |
| Chưa `managed` mà không có tệp | Không đụng, kể cả có `-prune` |

"Nội dung khác" là so hai tệp sau khi đổi `version` và `mode` của cả hai về cùng một giá trị, `CRLF` đổi thành `LF`. Phiên bản mới là `max(bản đang chạy + 1, version trong tệp)`, ghi vào đúng dòng `version` của tệp bằng `rewrite`, mọi byte khác giữ nguyên. Vì vậy người viết **không phải** tự tăng số mỗi lần sửa, mà vẫn tăng được để bật lại một luật đang bị ngắt; và hai bản cài dùng chung một thư mục không đòi hai số khác nhau.

Lần chạy thứ hai không đổi gì: nội dung bằng nhau, `version` trong tệp không lớn hơn bảng, `mode` bằng nhau, đã `managed`.

**Gỡ là đánh dấu, không xoá.** `rule_versions` chỉ thêm (LLD 09) và `exceptions` trỏ vào `rules`. Luật đã gỡ không vào danh sách, `jobs` không nạp, `rule status` không in; cảnh báo cũ vẫn mang câu truy vấn của nó. Trang web không tạo lại được `id` đó.

**Kiểm toán.** Mỗi luật đổi một dòng, cùng giao dịch: `rule.create`, `rule.update`, `rule.mode`, `rule.manage`, `rule.remove`, `rule.release`, kèm số bản, chế độ và SHA-256 của tệp. Người làm là `cli:<tên>` như mọi lệnh `siemctl`.

**`rule diff <dir>`** tính đúng phép so đó (một câu đọc, không khoá, không ghi) rồi in: một dòng mỗi luật khác (`+` thêm, `~` sửa, `-` sẽ gỡ nếu `-prune`); dưới mỗi luật **đang có** mà nội dung đổi là các dòng khác nhau của tệp. Luật thêm hay gỡ không in cả tệp: tệp đó nằm sẵn trong Git của người chạy. Có chỗ mà `sync` sẽ từ chối thì in ra và mã thoát 1.

**`rule release <id>`** bỏ `managed`. Cần nó vì trang web chỉ cho xem: kho Git ở chỗ khác mà luật đang báo nhầm liên tục thì người trực phải tạm dừng được. Lần `sync` sau lại nhận nó, và đòi chế độ trong tệp bằng chế độ đang chạy, nên không âm thầm bật lại.

### 3.6 Luật đi kèm: sửa thì thành bản sao

ADR-0032: sửa một mục đi kèm thì thành bản sao mang tên mới. Luật "đi kèm" là luật có `id` trong `content.Rules`. `api.New` đọc danh sách đó một lần lúc khởi động và đưa cho `RuleDesk` của cả REST lẫn web; không đi qua `app` hay cấu hình, vì nó là thuộc tính của binary.

| Đường | Sửa nội dung luật đi kèm |
|---|---|
| Trang luật | Nút "Lưu thành bản sao": `id` thêm `-ban-sao` (người viết tự đặt `id` khác thì giữ), tên thêm "(bản sao)", `version: 1`, `mode: record` (người chỉ có `rules.draft`: `draft`). Đi qua đúng đường tạo luật, nên có dòng kiểm toán |
| REST `PUT` | 409, nói rõ phải `POST` một luật mới |
| `rule sync` | Từ chối, trừ khi nội dung tệp bằng bản đang chạy hay bằng tệp đi kèm |

Đổi chế độ luật đi kèm vẫn làm được ở mọi đường: bật, tắt luật là việc chính. Bản sao **không** tự tạm dừng luật gốc: làm vậy là có một quãng không ai canh cho tới khi bản sao được bật.

`RuleInfo` của REST thêm hai trường, chỉ có khi đúng: `shipped`, `managed`.

## 4. Gói

| Chỗ | Việc |
|---|---|
| `internal/detect` | `Check`, `ScanDir`, `RunSamples`; `sync.go`: phép so và ghi; mọi câu SQL của `siem.rules` vẫn chỉ ở gói này |
| `internal/siemctl` | Bốn lệnh |
| `internal/platform/textdiff` | So hai văn bản theo dòng, chuyển từ `web` để `siemctl` dùng chung |
| `internal/api`, `internal/web` | Luật đi kèm và luật do Git quản |

`internal/content` không giữ việc này: nó không được import `detect` (depguard), mà phép kiểm và bảng luật là của `detect`.

## 5. Trần

| Thứ | Số | Chạm thì |
|---|---|---|
| Luật trong bảng, không kể luật đã gỡ | 200 | `sync` không ghi gì, lỗi nêu số |
| Tệp trong một thư mục | 200 | Lỗi, không đọc tiếp |
| Một tệp | 64 KiB | Lỗi của riêng tệp đó |
| Mẫu trong một tệp | 20 | Lỗi của tệp |

## 6. Hỏng thì sao

| Chuyện | Kết quả |
|---|---|
| Một tệp sai, hay một luật bị từ chối | Không ghi gì; mọi chỗ sai in một lượt |
| Thư mục rỗng hay sai đường dẫn | Lỗi. Nhờ vậy `-prune` trỏ nhầm chỗ không gỡ hết luật |
| PostgreSQL chết giữa chừng | Giao dịch không commit, chạy lại |
| Người khác sửa luật trên web lúc đang `sync` | Hàng đã khoá, họ chờ; sau đó nhận 409 |
| `COMMIT` không rõ kết quả | Chạy lại: đã ghi thì "no changes" |

## 7. Đo và log

Không thêm metric. Dấu vết là nhật ký kiểm toán và đầu ra của lệnh.

## 8. Chuyển đổi

Cột mới có mặc định, nên bản cũ đọc bảng vẫn chạy, và không luật nào thành `managed` hay `shipped` chỉ vì nâng cấp. Hai điều đổi với bản cài đang có:

- Luật đi kèm không sửa nội dung tại chỗ được nữa, kể cả luật đã từng sửa.
- `migrate up` in "differs from version N in the database" cho ba luật đi kèm, vì tệp nay có thêm khoá và mẫu. Bảng vẫn là sự thật, không gì đổi.

Quay lui về bản trước: cột thừa bị bỏ qua, luật `managed` sửa được trên web, và **luật đã gỡ chạy lại**, vì bản cũ không biết `removed_at`.

## 9. Test

| Test | Kiểm |
|---|---|
| `TestRuleValidate_UnknownField` | Trường lạ, thiếu lịch, sai mã ATT&CK, thiếu mẫu (ca nano 11) |
| `TestRule_StoredSourceStillRuns` | Tệp đã lưu không có khoá mới vẫn biên dịch |
| `TestRuleTest_Counts` | Số mẫu khớp và không khớp, mã thoát |
| `TestContent_License_F22` | Mục 3.4 |
| `TestRuleSync_Idempotent` | Lần hai không đổi bảng, không thêm dòng kiểm toán |
| `TestRuleSync_Refusals` | Từng dòng từ chối của mục 3.5, và không gì được ghi |
| `TestRuleSync_Prune` | Gỡ, trả luật đi kèm về web, sống lại, luật web không bị đụng |
| `TestRuleSync_AuditFailure` | Không ghi được kiểm toán thì cả lần `sync` không xảy ra |
| `TestRuleSync_WebSide_T13` | `Save`, `SetMode` từ chối luật `managed`; luật đã gỡ không còn ở đường đọc nào |
| `TestPlanSync` | Bảng trường hợp của phép so, không cần database |
| `TestRuleDesk_Shipped_T13` | `PUT` bị từ chối, bản sao được tạo và có dòng kiểm toán |
| `TestWeb_Rule_Managed_T13`, `TestWeb_Rule_Shipped_T13` | Luật do Git quản không có nút ghi và `POST` nhận 409; luật đi kèm chỉ lưu được thành bản sao |

## 10. Phương án đã loại

| Phương án | Vì sao loại |
|---|---|
| `sync` đòi người viết tăng `version` | Phải biết số của máy chủ; hai bản cài thì hai số. GitOps mà vẫn phải hỏi máy chủ trước khi sửa |
| `sync` không bao giờ đổi `mode` | ADR-0034: luật do Git quản thì web chỉ cho xem, vậy không còn đường nào bật cảnh báo |
| Luật mới ghi `mode: alert` thì lặng lẽ hạ xuống `record` | Lần `sync` thứ hai lại bật nó: "hai lần không đổi gì" sai, và người viết không biết |
| `--prune` gỡ mọi luật không có tệp | Gỡ luôn luật viết trên web mà người chạy lệnh không biết có |
| Xoá hẳn dòng khi gỡ | Mất lịch sử phiên bản mà cảnh báo cũ trỏ tới |
| `sync` qua REST bằng khoá API | Cần API mới cho đánh dấu `managed`; `siemctl` trên máy chủ đã có DSN quản trị như `parser add` |
| Sửa luật đi kèm trên web thì tự tạo bản sao và tạm dừng luật gốc | Đổi nghĩa của `PUT`, và hở một quãng không ai canh |

## 11. Còn mở

- Mẫu dòng log thô (ticket 19) đổi hình dạng `tests`: `RunSamples` là chỗ duy nhất đọc mẫu.
- Trang luật chưa hiện "bản gốc đã đổi" cho bản sao (TD-73).
