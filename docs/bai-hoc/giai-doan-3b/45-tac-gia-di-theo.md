# Bài 45: Một trường đi suốt từ tệp tới cảnh báo

## Ticket này làm gì

Kho của [bài 44](44-build-khong-can-mang.md) nằm trong binary nhưng chưa ai dùng được. Ticket này thêm ba thứ:

- trang `/library` và hai đường REST để xem kho và thêm **từng** luật vào dưới dạng nháp;
- cảnh báo mang tên tác giả và liên kết bản gốc của luật (giấy phép DRL 1.1 bắt buộc);
- `siemctl content import <thư mục>` để nhập luật, parser, bảng tra của chính bạn.

```bash
siemctl content import ./noi-dung      # rules/*.yaml, parsers/, lookups/*.csv
```

Đọc [`librarydesk.go`](../../../internal/api/librarydesk.go) từ `LibraryAdd` và `unprovenSigma`, rồi [`contentimport.go`](../../../internal/siemctl/contentimport.go) từ `importContent`.

## Đi theo một đầu vào

Một luật lấy từ kho, đã rời nháp. Theo `author` từ tệp tới người trực:

```yaml
id: sigma-19b08b1c-861d-4e75-a1ef-ea0c1baf202b
author: Florian Roth (Nextron Systems), Jonhnathan Ribeiro, oscd.community, Nasreddine Bencherchali (Nextron Systems)
reference: https://github.com/SigmaHQ/sigma/blob/552f3fee…/proc_creation_win_certutil_download.yml
```

```go
// detect: đọc tệp
r.Author = s                                   // "Florian Roth (…), …", dài 109 ký tự → dưới trần 200, không ký tự điều khiển
r.Reference = s                                // validReference: https, không khoảng trắng, ≤ 500 → nhận

// detect: một sự kiện khớp, đường tức thời (instant và lịch chép y hệt)
alert.Firing{ …, RuleAuthor: r.Author, RuleReference: r.Reference, … }

// alert: Store.Record, trong giao dịch của jobs
INSERT INTO siem.alerts AS a (…, rule_author, rule_reference) VALUES (…, $20, $21)
ON CONFLICT (alert_id) DO UPDATE SET event_count = …   // KHÔNG có rule_author: cảnh báo gộp giữ giá trị lúc tạo

// app: TellAlerts xếp tin vào outbox, cùng giao dịch
notify.Alert{ …, Author: a.RuleAuthor, Reference: a.RuleReference }
// payload: {…,"rule_author":"Florian Roth (…)","rule_reference":"https://…",…}
// webhook gửi nguyên payload; email, chat thêm hai dòng "Tác giả luật: …", "Bản gốc của luật: …"
```

REST và trang cảnh báo đọc hai cột ấy. Vì giá trị được **chép** vào cảnh báo, sửa hay gỡ luật về sau không đổi gì. Nếu chỉ tra lại luật lúc hiển thị, luật đã gỡ sẽ làm cảnh báo mất ghi công.

Đường thứ hai, cổng rời nháp. Luật `sigma-…` chưa từng kêu trên mẫu thật (không có trong `verified.yaml`), người dùng bấm "Ghi nhận":

```go
// SetMode("sigma-2222…", "record")
strings.HasPrefix(id, "sigma-") && draft.CanBecome(record)   // đúng → vào cổng
current, _, err := d.rules.Get(ctx, id)                      // bản đang lưu, version 1, mode draft
d.unprovenSigma(id+".yaml", current.Rule())
//   c.Verified(id)  == false                                 → đi tiếp
//   RunSamples(rule): tệp không có tests.match dạng dòng thô → không mẫu nào đạt → true
return refused(unproven("The mode was not changed"))         // 409, trang nói cách làm
```

Người dùng thêm một mẫu `tests:` có dòng log thô khớp luật, lưu, rồi bấm lại: mẫu chạy qua parser thật, khớp, cổng mở. Cổng đóng khi **không biết**: không đọc được kho, hay không có bộ chạy mẫu, đều coi là chưa được.

## Khái niệm Go mới

### `os.Root`: mở tệp mà không ra khỏi một thư mục

`content import` đọc một thư mục có thể do người khác gửi. Trong đó có thể có `rules/a.yaml` là liên kết trỏ tới `/etc/passwd`. `os.ReadFile(filepath.Join(dir, name))` cứ đi theo. Từ Go 1.24 có:

```go
root, err := os.OpenRoot(dir)   // giữ một mô tả tệp của chính thư mục
defer root.Close()
fsys := root.FS()               // một fs.FS chỉ nhìn thấy bên trong dir
info, err := fs.Stat(fsys, "rules/a.yaml")
// lỗi: openat rules/a.yaml: path escapes from parent
```

Việc kiểm nằm ở từng bước đi của nhân (`openat`), không phải ở việc so chuỗi đường dẫn, nên không có khe hở giữa lúc kiểm và lúc mở. Trong Node bạn thường phải `realpath` rồi so tiền tố, và giữa hai lệnh đó liên kết vẫn đổi được.

Kèm hai phép nữa trước khi đọc, cùng ý "dữ liệu lạ":

- hỏi loại tệp **trước** khi mở: mở một FIFO là đứng chờ mãi người ghi;
- `io.LimitReader(f, trần+1)`: cỡ do hệ tệp báo có thể đổi, nên đếm byte đọc được ([bài 3A/54](../giai-doan-3a/54-tran-cong-mot.md)).

### Chuỗi của người lạ trong một tin nhiều dòng

`author` do tệp luật khai, rồi đứng trên một dòng của email. Tệp luật đã cấm ký tự điều khiển trong `author`, nhưng không cấm ký tự **vô hình** như `U+202E` (đảo chiều chữ), thứ làm một dòng đọc ra khác với byte của nó. Gói `notify` cũng không dựa vào phép kiểm của gói khác: một tên như `"Florian Roth\nMã cảnh báo: giả"` mà lọt tới đó sẽ tạo một dòng giả. `inline` đổi cả hai loại thành dấu cách nhưng **không cắt**, vì giấy phép đòi giữ đủ tên; `oneLine` (dùng cho tiêu đề) thì vừa gộp vừa cắt.

```go
func inline(s string) string {
	return strings.Map(func(r rune) rune {   // trả rune mới cho từng rune
		if unsafe(r) {
			return ' '
		}
		return r
	}, s)
}
```

`strings.Map` giống `[...s].map(...).join("")` của TypeScript, nhưng đi theo rune (ký tự Unicode), không theo đơn vị UTF-16.

## Vì sao không làm cách khác

- **Tra luật lúc hiển thị** thay vì chép hai cột. Không cần migration. Đổi lại cảnh báo của luật đã gỡ mất tên tác giả, và webhook gửi đi không mang gì.
- **Một nút "bật cả kho".** Nhanh cho người dùng, nhưng 2.886 luật chưa ai đọc sẽ kêu cùng lúc và người trực tắt hết. ADR-0058 cấm.
- **Cổng xét theo nội dung** (so câu truy vấn với kho) thay vì theo mã. Chặn được việc chép luật sang mã khác. Đổi lại phải định nghĩa "giống nhau", mà người muốn lách chỉ cần thêm một dấu cách. Cổng này chặn nhầm lẫn, không chặn người cố ý.
- **`content import` ghi từng tệp một**, tệp sai thì bỏ qua. Người viết tưởng 20 luật đã vào khi chỉ có 19. Ở đây kiểm hết rồi mới ghi.

## Thử phá

Bốn phép đã chạy thật, rồi khôi phục.

1. Trong `matchedFirings` (`internal/detect/realtime.go`) bỏ dòng chép `RuleAuthor`. Mọi thứ biên dịch được, vì trường bỏ trống là chuỗi rỗng. `TestSigma_AuthorOnAlert` đỏ. Đó là lý do bài thử đi trọn đường tới cảnh báo, tin và REST, không chỉ kiểm từng hàm.
2. Trong `readImportDir` thay `os.OpenRoot` bằng `os.DirFS(dir)`. `TestContentImport_Layout_T85/liên_kết_ra_ngoài` đỏ: liên kết được đi theo, lệnh chạy tiếp tới bước đòi mật khẩu quản trị. `os.DirFS` trông như một cái lồng nhưng không phải.
3. Trong `SetMode` đổi điều kiện của cổng thành `if false`. `TestRuleDesk_SigmaLeavesDraftNeedsSample` đỏ: luật chưa kêu vẫn sang `record` (200 thay vì 409).
4. Trong `alertText` in thẳng `a.Author`, bỏ `inline`. `TestCompose_RuleCredit` đỏ, và thân tin in ra một dòng `Mã cảnh báo: giả` đứng riêng.

## Tự kiểm

1. Cảnh báo được gộp thêm sự kiện sau khi bạn sửa `author` trong luật. Cột `rule_author` mang tên nào?
2. Vì sao cổng nằm ở cả `Create` lẫn `SetMode`, mà không ở `Update`?
3. `content import` nạp xong luật, rồi bảng tra thứ hai hỏng. Cái gì đã vào, và chạy lại lệnh thì sao?
4. `json:"rule_author,omitempty"` khác gì `json:"rule_author"` đối với người đã nối webhook từ trước?

<details>
<summary>Đáp án</summary>

1. Tên lúc cảnh báo được tạo. `ON CONFLICT … DO UPDATE` không đụng hai cột đó.
2. `Create` nhận tệp ghi sẵn `mode: record` thì luật rời nháp ngay. `SetMode` đổi chế độ. `Update` không đổi được chế độ (`detect.Save` từ chối).
3. Luật, parser và bảng thứ nhất đã vào; lời báo kể tên bảng chưa vào. Chạy lại: phần đã vào không đổi nên không có dòng kiểm toán mới, chỉ phần còn thiếu được ghi.
4. Với luật không khai tác giả, `omitempty` giữ thân webhook y như cũ từng byte. Người kiểm chữ ký hay so lược đồ chặt không bị vỡ.

</details>
