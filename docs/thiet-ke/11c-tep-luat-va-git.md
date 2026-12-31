# LLD 11c. Tệp luật kiểm trên máy, luật giữ trong Git và luật đi kèm (ticket 17–20)

**Trạng thái:** Đã duyệt theo uỷ quyền 27/12/2026 (đủ mười câu đầu của tiêu chí).

**Thuộc giai đoạn:** [giai đoạn 3B](../ke-hoach/giai-doan-3b.md), đợt A, khối 3B.7. **Ticket:** 17–20. Phần này là một mảnh của [LLD 11](11-noi-dung-va-cai-dat.md), để riêng vì nhiều khối đợt A đang viết song song.

**Thay đổi 31/12/2026 (ticket 53):** thêm `ket-noi-toi-ip-xau`, bộ đi kèm có 32 luật phát hiện (mục 3.8).
**Thay đổi 30/12/2026 (ticket 62):** thêm `quet-cong`, bộ đi kèm có 31 luật phát hiện (mục 3.8).
**Thay đổi 30/12/2026 (ticket 33):** bộ đi kèm lên 30 luật phát hiện (mục 3.8).
**Thay đổi 30/12/2026 ([ADR-0060](../adr/0060-mau-cua-luat-tra-bang.md)):** khoá `test_tables` cho mẫu của luật tra bảng (mục 3.1, 3.2, 3.7); luật tra bảng không phải nháp nay bị đòi mẫu.

**Thay đổi 30/12/2026 (ticket 20):** khoá `ignore_when`, `suspicious_when` (mục 3.1) hiện trên trang cảnh báo, 12 luật đi kèm mới (mục 3.8); parser ghi `parse_error` mà vẫn đọc ra trường thì mẫu không tính là trượt, và đổi định nghĩa mẫu gần giống (mục 3.7).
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

**Không làm ở đây:** `kind: realtime` chạy được (ticket 26, 27), `siemctl content import` (ticket 45), bản nâng cấp cập nhật luật đi kèm (TD-73).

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
| `tests` | Theo mức kiểm ở mục 3.2 | Danh sách `{match: …}` hay `{no_match: …}`; trong ngoặc là bảng trường hoặc dòng thô (mục 3.7) |
| `test_tables` | Ở luật tra bảng có `tests` (ADR-0060) | Tên bảng → CSV, cho mẫu chạy trên đó (mục 3.7). Luật không tra bảng, hay không có `tests`, khai khoá này là lỗi |
| `requires` | Không | Tối đa 10 tên trường (cả `unmapped.<khoá>`), không lặp: trường luật cần mà câu truy vấn không tự nói ra |
| `ignore_when`, `suspicious_when` | Không; bắt buộc ở luật đi kèm có phát hiện | Một dòng, tối đa 500 ký tự, không có ký tự điều khiển. Lời dặn người trực: khi nào đóng được, khi nào phải lo. Không ảnh hưởng gì tới việc khớp |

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
| `detect.Parse` | REST, trang luật, gieo của `migrate up` | Như trước, thêm hai khoá mới. Mẫu bảng trường của luật không tra bảng thì phải đúng; mẫu dòng thô và mẫu của luật tra bảng chỉ kiểm dạng (cả `test_tables`: đủ bảng, không thừa). Không đòi có mẫu |
| `detect.Check` | `rule validate`, `diff`, `sync` (`test` dùng `ParseUntested` + `RunSamples`) | `Parse`, mọi mẫu chạy đúng (kể cả dòng thô và luật tra bảng), và luật **không phải nháp** phải có ít nhất một mẫu `match` và một mẫu `no_match`. Bộ lọc là `*` thì chỉ đòi `match`, trừ luật tra bảng có `where` |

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

### 3.7 Mẫu là dòng log thô (F-21)

Một mẫu viết theo một trong hai cách:

```yaml
tests:
  - match: {class_uid: 3002, status_id: 2, src_endpoint.ip: 45.9.1.2}           # bảng trường: sự kiện đã chuẩn hoá
  - match: {parser: sshd, raw: "<86>Dec  3 10:11:12 web-01 sshd[1022]: Failed password for root from 45.9.1.2 port 51234 ssh2"}
  - no_match: {parser: siem-go-audit, raw: '{"seq":43,"at":"2026-12-30T03:00:09Z","actor":"admin","action":"auth.login","result":"ok"}'}
```

Có khoá `raw` là dòng thô; `raw` không phải tên trường nào nên hai cách không lẫn được. Dòng thô chỉ nhận thêm `parser` (bắt buộc) và `source_id` (mặc định `sample`).

Đường một dòng thô đi:

| Bước | Ai làm |
|---|---|
| Đọc mục của `tests`, gọi `RunRaw` | `detect` (`samples.go`), không biết normalizer |
| Đóng thành bản ghi giả, che bí mật, parser đi kèm, dựng sự kiện | `normalize.TrialShipped`, cùng đường `normalizer` chạy |
| `siem-go-audit`: đọc dòng của bản sao, dựng sự kiện | `audit.ParseCopy`, `normalize.BuildAudit`; `jobs` chép bản sao cũng qua `rulesample.AuditFields` |
| Đổi sự kiện thành dòng như kho đưa lên | `match.EventRow`, cùng hàm `matcher` dùng |
| Xét bộ lọc | `query.Plan.MatchRow` |

Ba gói đầu nối với nhau ở `internal/rulesample`; `siemctl` và `app` đưa `rulesample.Runner()` (dòng thô và bảng) vào chỗ `detect` khai `Runner`.

**Luật tra bảng (ADR-0060).** Mẫu là một sự kiện đứng một mình, nên tệp phải nói bảng chứa gì:

```yaml
test_tables:
  ip_xau: |                      # bảng đi kèm: loại khoá và tên cột khoá đã biết
    dia_chi,nguon,ngay_them
    45.9.1.0/24,spamhaus_drop,2026-12-30
  may_quan_trong:                # bảng của người dùng: khai kèm loại khoá
    kind: domain
    csv: |
      ten_may,muc
      db-01,cao
tests:
  - match: {parser: sshd, raw: "… from 45.9.1.2 port 51234 ssh2"}
  - no_match: {parser: sshd, raw: "… from 10.0.1.5 port 51514 ssh2"}
```

CSV đúng dạng `siemctl lookup load` và đi qua đúng `lookup.ReadCSV`; loại khoá quyết cách khớp như bảng thật (`rulesample.BoundTable`, `app` dùng chung). Bảng đi kèm khai `kind` khác, hay đổi tên cột khoá, là lỗi. Mọi bảng câu tra phải có một mục và không mục nào thừa; CSV thiếu cột câu gọi cũng là lỗi. Mọi chỗ sai mang dòng trong tệp và không chép nội dung bảng. Nội dung này không bao giờ được nạp vào bảng thật, và mẫu đạt không nói gì về bảng đang chạy.

Một mẫu dòng thô trượt khi: không có parser đó, parser bỏ dòng, parser ghi `parse_error` mà không đọc ra trường nào (mẫu `no_match` không đọc được thì đạt dù bộ lọc thế nào, nên không chứng minh gì), bộ lọc trả lời ngược với mẫu, hoặc mẫu `match` cho ra sự kiện thiếu khoá gom, trường được đếm, thực thể hay trường của `requires`.

Vì sao không trượt mọi dòng có `parse_error`: dòng parser không nhận (một sự kiện kênh `Application` gửi cho `windows-security`) mang `parse_error=syntax` mà `unmapped` vẫn đầy đủ, và luật đọc những trường đó chạy được trên kho. Dòng đọc được mà chưa có lớp của kênh parser nhận (sự kiện Windows 4732 chẳng hạn) thì không còn mang `parse_error` từ ticket 07 ([LLD 11](11-noi-dung-va-cai-dat.md) mục 3.12).

**Ai chạy dòng thô.** `rule validate`, `test`, `diff`, `sync` và lúc lưu luật qua REST hay trang (`api.RuleDesk`). `detect.Parse` chỉ kiểm dạng, nên `migrate up` và `jobs` không phụ thuộc parser: một bản parser mới làm mẫu cũ trượt không được làm tắt một luật đang canh.

**Phá parser trong CI.** `make rules-check` in bảng số mẫu, chạy hai bài trong `internal/rulesample`, rồi in ba số của từng luật (cuối mục):

- `TestRules_RawSamples_F21`: mỗi luật đi kèm có ít nhất hai mẫu `match` và hai `no_match`, đều là dòng thô, trong đó một `no_match` cùng parser và cùng `class_uid` (khác 0) hay cùng mã sự kiện Windows `unmapped.EventID` với một mẫu `match` (mẫu gần giống; dòng không có cả hai thì cùng là "base").
- `TestRules_BrokenParserMustFail`: với mỗi trường luật cần (`Rule.ParserFields`: câu đọc gì kể cả điều kiện trong `count(eval(…))`, thực thể, `requires`; trừ trường do đường ống ghi), bỏ trường đó khỏi dòng của mọi mẫu rồi đòi ít nhất một mẫu đỏ. Trường mà bỏ đi vẫn xanh là trường không mẫu nào kiểm.

Phép phá làm ở dòng của kho chứ không sửa mã parser: kết quả như nhau (parser không đọc ra trường đó) mà không phải giữ một bản parser hỏng.

**Ba số (mục 3B.9).** `TestScenarios_Report` chạy mọi luật đi kèm trên chín kịch bản của `loggen` (mỗi kịch bản 20 hạt giống) và trên nhiễu nền, in cho từng luật bắt đúng, bỏ sót, kêu nhầm và cỡ mẫu; luật không kịch bản nào chạm ghi “chưa đo”. Đáp án nằm cạnh kịch bản (`loggen.Scenario.Answer`): cặp (luật, thực thể bỏ `source_id`). Bỏ sót hay cảnh báo ngoài đáp án làm bài đỏ. Bài đếm trong bộ nhớ; việc gộp nhiều cửa sổ thành một cảnh báo được thử bằng `TestScenarios_OneAlertRightIP_NFR13` cùng gói, trên ClickHouse và PostgreSQL. Số trên log giả, không nói gì về tỉ lệ báo sai thật.

Vì sao giữ danh sách `{match: …}` thay vì dạng `match: […]` trong ví dụ của kế hoạch 3B.7: danh sách đã chạy từ ticket 17 và nằm trong tệp của người dùng; thêm một cách viết mục thì không tệp nào phải sửa.

### 3.8 Luật đi kèm và lời dặn người trực

33 tệp trong `content/rules`: 32 luật phát hiện và luật thử `thu-duong-di`. Ba tệp có từ trước ở chế độ `alert` (`do-mat-khau`, `do-mat-khau-siem-go`, `thu-duong-di`); mọi luật thêm sau đều `record`, vì chưa luật nào được đo trên log thật của người cài (ADR-0032). `TestShippedRules` giữ hai điều đó, và đòi `technique`, `ignore_when`, `suspicious_when` ở mọi luật trừ luật thử của `siemctl smoke`.

| Nhóm | `id` | Kêu khi (theo `entity`) |
|---|---|---|
| Đăng nhập | `do-nhieu-tai-khoan` | Một địa chỉ hỏng với từ 6 tên khác nhau trong 10 phút |
| | `dang-nhap-duoc-sau-nhieu-lan-hong` | Một địa chỉ hỏng từ 5 lần và được ít nhất 1 lần trong 10 phút |
| Linux | `sudo-khong-duoc-phep` | `sudo` ghi người gọi không được phép |
| | `linux-them-tai-khoan` | Lệnh tạo tài khoản hay thêm vào nhóm `sudo`, `wheel`, `docker` |
| Web | `web-quet-duong-dan` | Một địa chỉ nhận 404 ở từ 30 đường dẫn khác nhau trong 5 phút |
| | `web-do-mat-khau` | Một địa chỉ nhận 401 hay 403 từ 20 lần trong 5 phút |
| | `web-lo-tep-bi-mat` | Tệp bí mật hay bản sao lưu được trả 200 |
| | `web-chen-ma` | Một địa chỉ gửi từ 3 URL mang mẫu chèn mã trong 5 phút |
| Windows | `windows-xoa-nhat-ky`, `windows-tao-tai-khoan` | Sự kiện 1102, 4720 |
| | `windows-them-quan-tri` | Thêm vào nhóm quản trị, nhận theo SID |
| | `windows-powershell-ma-hoa` | PowerShell chạy lệnh mã hoá hay tải mã về |

Thêm ở ticket 32 và 33. Trừ luật DNS, tất cả là luật tức thời (`kind: realtime`): một sự kiện đã đủ để kết luận. Luật DNS phải đếm nên theo lịch.

| Nhóm | `id` | Kêu khi (theo `entity`) |
|---|---|---|
| Danh sách xấu | `ket-noi-ip-xau` | Sự kiện từ địa chỉ có trong `ip_xau` |
| | `ket-noi-toi-ip-xau` | Kết nối đi tới địa chỉ có trong `ip_xau` (`src_endpoint.ip` là máy gọi đi) |
| Lấy bí mật | `windows-doc-lsass` | Sysmon 10: tiến trình lạ mở `lsass.exe` với quyền đọc |
| | `windows-lenh-dump-lsass` | Lệnh `comsvcs MiniDump`, `procdump … lsass`, `sekurlsa::` |
| Phá phòng vệ | `windows-tat-phong-ve` | Lệnh tắt Defender, thêm ngoại lệ, tắt tường lửa |
| | `windows-xoa-ban-sao-luu` | `vssadmin delete shadows` và họ hàng (mức `critical`) |
| | `linux-xoa-nhat-ky` | Lệnh `sudo` xoá `/var/log` hay lịch sử lệnh |
| Giữ chân, chạy mã | `windows-cai-dich-vu-la` | Sự kiện 4697 với đường dẫn hay lệnh đáng ngờ |
| | `windows-tu-chay-registry` | Sysmon 13: khoá `Run` trỏ vào thư mục người dùng hay trình thông dịch |
| | `windows-cong-cu-tai-tep` | `certutil`, `bitsadmin`, `mshta`, `regsvr32` tải hay chạy mã từ mạng |
| | `windows-office-de-tien-trinh` | Word, Excel, Outlook… sinh ra trình thông dịch |
| Truy cập | `windows-rdp-tu-internet` | 4624 loại 10 từ địa chỉ công khai |
| | `ssh-root-tu-internet` | root đăng nhập được từ địa chỉ công khai |
| Leo quyền | `linux-sudo-shell` | `sudo` mở shell root, đặt setuid, sửa sudoers |
| Web | `web-shell` | Tệp mã trong thư mục tải lên trả 200 |
| | `web-khai-thac-log4shell` | Chuỗi tra cứu JNDI trong dòng access log |
| Đưa dữ liệu ra | `dns-du-lieu-qua-ten-mien` | Từ 20 lượt hỏi tên có nhãn từ 40 ký tự trong 10 phút |

Thêm ở ticket 62: `quet-cong` (nhóm Mạng), luật theo lịch. Một địa chỉ mở kết nối tới từ 20 cổng đích **khác nhau** của cùng một máy trong cửa sổ 5 phút, trượt mỗi phút; thực thể là cặp địa chỉ nguồn, địa chỉ đích. Câu đọc mọi sự kiện lớp 4001 (CEF, LEEF, FortiGate, pfSense, Suricata flow, Sysmon mã 3), kể cả lần bị chặn. Không thấy: quét chậm hơn ngưỡng, và quét một cổng trên nhiều máy (cần thêm một luật khác, gom theo nguồn). Cảnh báo sai đã biết: máy quét của tổ chức, dịch vụ dùng cổng động, và gói trả lời đến muộn mà tường lửa chặn; câu `ignore_when` nói cả ba. `TestScenarios_PortScanThreshold` giữ ranh giới 19 và 20 cổng.

**Nguồn và giấy phép:** mọi luật do dự án tự viết (`author: siem-go`, MIT), từ mô tả kỹ thuật công khai của MITRE ATT&CK và tên trường trong tài liệu của Microsoft, OpenSSH, sudo. Không chép luật của nano hay của SigmaHQ. Mã ATT&CK theo bản hiện hành (tra ngày 30/12/2026): `T1685`, `T1685.005`, `T1685.006`, `T1686` thay cho `T1562.001`, `T1070.001`, `T1070.002`, `T1562.004` đã thu hồi; `windows-xoa-nhat-ky` lên bản 2 vì vậy.

**Trang cảnh báo** hiện hai câu `ignore_when`, `suspicious_when` dưới "Vì sao", cho người có quyền `rules.read`; vai trò chỉ xem không có quyền đó nên không thấy. Hai câu đọc từ bản luật **đang lưu**, không phải bản đã dựng cảnh báo: sửa lời dặn là để mọi cảnh báo đang mở được hưởng. Hai số bản khác nhau thì trang nói ra. Không đọc được luật thì trang vẫn mở, kèm một câu. Hai câu không nằm trong JSON của REST (`json:"-"`): ai cần thì đọc trong `source` của luật, nên hợp đồng API không đổi.

## 4. Gói

| Chỗ | Việc |
|---|---|
| `internal/detect` | `Check`, `ScanDir`, `RunSamples`, khoá `test_tables` (`testtables.go`); `sync.go`: phép so và ghi; mọi câu SQL của `siem.rules` vẫn chỉ ở gói này |
| `internal/rulesample` | `Runner()`: dòng thô qua parser, `test_tables` qua `lookup` |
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
| `ignore_when`, `suspicious_when` | 500 ký tự mỗi khoá | Lỗi của tệp |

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
- `migrate up` in "differs from version N in the database" cho ba luật đi kèm, vì tệp nay có thêm khoá và mẫu. Bảng vẫn là sự thật, không gì đổi. Hệ quả ở ticket 20: bản cài cũ **không** thấy hai câu lời dặn ở `do-mat-khau` và `do-mat-khau-siem-go` (TD-73).
- `migrate up` thêm 12 luật mới ở chế độ `record`. Người dùng đã có luật riêng trùng một trong các `id` đó thì luật của họ giữ nguyên nội dung, nhưng từ nay bị coi là luật đi kèm: sửa trên web thành bản sao.

Quay lui về bản trước: cột thừa bị bỏ qua, luật `managed` sửa được trên web, và **luật đã gỡ chạy lại**, vì bản cũ không biết `removed_at`.

## 9. Test

| Test | Kiểm |
|---|---|
| `TestRuleValidate_UnknownField` | Trường lạ, thiếu lịch, sai mã ATT&CK, thiếu mẫu (ca nano 11) |
| `TestRule_StoredSourceStillRuns` | Tệp đã lưu không có khoá mới vẫn biên dịch |
| `TestRuleTest_Counts` | Số mẫu khớp và không khớp, mã thoát |
| `TestContent_License_F22` | Mục 3.4 |
| `TestCheck_RawSamples`, `TestRule_ParserFields`, `TestParse_Requires` | dạng và phép chạy của mẫu dòng thô, mục 3.7 |
| `TestRun`, `TestRules_RawSamples_F21`, `TestRules_BrokenParserMustFail`, `TestUnnoticed_FindsAWeakSample` | Mục 3.7 |
| `TestRules_RawSampleRefused` | REST từ chối lưu luật có mẫu dòng thô trượt |
| `TestRuleFile_TestTables_ADR0060`, `TestReadTable_ADR0060`, `TestCheck_BindColumns_ADR0060` | `test_tables`: thiếu, thừa, sai dạng, sai loại, sai cột; dòng của chỗ sai |
| `TestRules_TableSamples_ADR0060` | REST chạy mẫu của luật tra bảng lúc lưu; mẫu trượt hay không có bộ đọc bảng thì không gì được ghi |
| `TestShippedRules` | Mục 3.8: chế độ, mã ATT&CK, hai câu lời dặn |
| `TestWeb_AlertGuide` | Trang cảnh báo: cùng bản, luật đã đổi, người chỉ xem, luật không khai, chữ được escape |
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
| Chạy mẫu dòng thô ngay trong `detect.Parse` | `detect` phải import `normalize`, và một parser đổi đầu ra làm `jobs` không đọc được luật đang canh |
| `sync` đòi người viết tăng `version` | Phải biết số của máy chủ; hai bản cài thì hai số. GitOps mà vẫn phải hỏi máy chủ trước khi sửa |
| `sync` không bao giờ đổi `mode` | ADR-0034: luật do Git quản thì web chỉ cho xem, vậy không còn đường nào bật cảnh báo |
| Luật mới ghi `mode: alert` thì lặng lẽ hạ xuống `record` | Lần `sync` thứ hai lại bật nó: "hai lần không đổi gì" sai, và người viết không biết |
| `--prune` gỡ mọi luật không có tệp | Gỡ luôn luật viết trên web mà người chạy lệnh không biết có |
| Xoá hẳn dòng khi gỡ | Mất lịch sử phiên bản mà cảnh báo cũ trỏ tới |
| `sync` qua REST bằng khoá API | Cần API mới cho đánh dấu `managed`; `siemctl` trên máy chủ đã có DSN quản trị như `parser add` |
| Sửa luật đi kèm trên web thì tự tạo bản sao và tạm dừng luật gốc | Đổi nghĩa của `PUT`, và hở một quãng không ai canh |

## 11. Còn mở

- Trang luật chưa hiện "bản gốc đã đổi" cho bản sao (TD-73).
- Mẫu dòng thô chỉ gọi được parser đi kèm; parser người dùng thêm thì chưa (TD-92).
- Mẫu chỉ thử bộ lọc; ngưỡng và cửa sổ không được mẫu nào kiểm (TD-93).
- `test_tables` là chung cho mọi mẫu của một tệp: hai mẫu không chạy được trên hai nội dung bảng khác nhau (ADR-0060).
