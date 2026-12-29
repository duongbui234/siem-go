# Bài 60: Đọc theo mốc, và so một chuỗi với bản sao của nó

## 1. Ticket này làm gì

Nhật ký kiểm toán là một chuỗi băm trong PostgreSQL (bài 02). Chuỗi đó chống được người sửa **một** dòng, không chống được người có quyền quản trị: họ tính lại băm của mọi dòng sau chỗ sửa là chuỗi lại liền. Ticket này chép từng dòng ra ngoài PostgreSQL (qua Kafka vào kho sự kiện, rồi vào bản lưu), và `siemctl audit verify` so hai bên.

```bash
go test -count=1 -tags integration -run 'TestAudit_(Export|TamperedRowWithCopy|DeclaredRestore|Rejoin)' ./internal/audit/
go test -count=1 -tags integration -run 'TestAudit_VerifyAfterRestore|TestRule_GuessingSiemGoPasswords' ./internal/e2e/
```

Trên một bản cài đang chạy:

```console
$ siemctl audit verify
8 dòng, chuỗi liền; bản sao ngoài khớp tới dòng 8, 0 dòng đang chờ xuất
```

Việc thứ hai của ticket: bản sao là log như mọi log, nên **luật chạy được trên nó**. Dò mật khẩu của chính siem-go ra cảnh báo `do-mat-khau-siem-go`.

## 2. Đi theo một đầu vào

Năm dòng kiểm toán đã chép ra ngoài. Mốc là `(5, h5)`. Kẻ tấn công đổi người làm ở dòng 3 rồi tính lại băm của dòng 3, 4, 5.

```text
bảng:    1:h1  2:h2  3:h3'  4:h4'  5:h5'      ← chuỗi liền, `audit.Verify` thấy bình thường
bản sao: 1:h1  2:h2  3:h3   4:h4   5:h5
mốc:     (5, h5)
```

### Việc chép thấy gì

```go
// internal/audit/export.go, Step
rows, err := e.cfg.DB.Query(ctx, selectMark) // mốc 5/h5, băm đang nằm ở dòng 5 = h5', head = 5
// …
if at.Seq > 0 { // 5 > 0 → vào
	at.Hash = storedHash(markHash)                              // h5
	if storedHere == nil || storedHash(storedHere) != at.Hash { // h5' != h5 → vào
		rep.Stopped = true
		return ExportStep{Report: rep, Problems: []ExportProblem{{Key: issueRewritten, Urgent: true, …}}}, nil
	}
}
// readAfter và Write không chạy: mốc đứng ở 5, không dòng giả nào bị chép đè lên chuyện cũ
```

Nếu mốc chỉ giữ số 5, không giữ `h5`, thì câu hỏi "dòng 5 còn không" trả "còn", và không ai biết gì.

### `audit verify` thấy gì

```go
// internal/audit/copy.go, Compare. copies đã được nạp từ kho: {1/h1, 2/h2, 3/h3, 4/h4, 5/h5}
out.Report, err = walk(ctx, db, func(r Record) { // đi từng dòng của bảng, kiểm chuỗi luôn
	// …
	if c := copies.rows[Mark{r.Seq, r.Hash}]; c != nil { // 1/h1 có, 2/h2 có; 3/h3' không, 4/h4' không, 5/h5' không
		c.inLog, out.Matched = true, r.Seq               // Matched: 1 rồi 2
		return
	}
	// …
})
out.gone(copies) // còn lại chưa khớp: 3/h3, 4/h4, 5/h5 → Gone = [3 4 5]
```

`Gone` khác rỗng nên `OK()` là `false`, `siemctl` in ba dòng gốc và thoát mã khác 0.

### Khi chính bạn khôi phục PostgreSQL

Khôi phục từ bản sao lưu cũng làm bảng lùi lại, và trông **giống hệt** bị cắt đuôi. Không máy nào phân biệt được, nên người vận hành khai. Số dưới đây lấy từ `TestAudit_VerifyAfterRestore`: chép tới dòng 8, khôi phục về dòng 6, rồi ghi tiếp một dòng.

```console
$ siemctl audit verify
7 dòng, chuỗi liền; bản sao ngoài khớp tới dòng 6, 1 dòng đang chờ xuất
BỊ SỬA HAY BỊ XOÁ khỏi PostgreSQL, chỉ còn ở bản sao ngoài:
7    …  source.create  mat-1
8    …  source.create  mat-2

$ siemctl audit restored
Đã khai: nhật ký kiểm toán lùi về dòng 6, và 2 dòng chỉ còn ở bản sao ngoài:
…
```

Dòng được ghi vào nhật ký:

```json
{"after_seq":6,"lost":[{"seq":8,"hash":"bd2e3314…"}]}
```

`lost` chỉ có **một** phần tử dù mất hai dòng. Đó là **đầu nhánh**: dòng 8 cũ mang `prev_hash` là băm của dòng 7 cũ, nên biết `8/bd2e…` là biết cả nhánh. `Compare` đi ngược từ đầu nhánh về chỗ bảng còn giữ, và chỉ những dòng trên đường đó được tha. Dòng nào bị viết lại **sau** lời khai thì không nằm trên nhánh nào, nên vẫn đỏ.

### Chết giữa chừng

```text
Write(dòng 1..3)   Kafka xác nhận
──── tiến trình chết ────
move(mốc → 3)      không chạy
lượt sau:          đọc mốc 0 → Write(dòng 1..3) lần nữa
```

Bản sao có sáu dòng vật lý mà chỉ ba mã sự kiện, vì mã tính từ `(bản cài, số thứ tự, băm)` (ADR-0049). Đây là "ít nhất một lần cộng ghi lặp không hại" của bài 18, áp vào một bảng.

## 3. Khái niệm Go mới

### Truyền một phương thức đã gắn đối tượng (method value) làm tham số

Gói `audit` cần dời mốc trong một giao dịch mà **chỉ commit khi bên gọi còn quyền làm việc**. Quyền đó là của gói `lease`, mà `audit` không được import nó: `siemctl`, `api`, `auth` đều đứng trên `audit`. Nên `Step` nhận một hàm:

```go
// internal/audit/export.go
func (e Exporter) Step(ctx context.Context, inTx func(context.Context, func(pgx.Tx) error) error) (ExportStep, error)
```

và `app` đưa vào đúng phương thức của `lease.Held`:

```go
// internal/app/auditcopy.go, auditExportJob
Run: func(ctx context.Context, h *lease.Held) (lease.Outcome, error) {
	step, err := x.Step(ctx, h.Tx) // h.Tx là một giá trị hàm, đã gắn sẵn h
	// …
```

`h.Tx` (không có ngoặc) là **method value**: một hàm thường, nhớ sẵn `h`. Trong TypeScript bạn phải viết `h.tx.bind(h)`, quên `bind` thì `this` là `undefined` lúc chạy. Go gắn sẵn, không có bẫy đó. Bẫy của Go là chỗ khác: đối tượng nhận được **chốt lúc viết `h.Tx`**, nên đổi biến `h` sau đó không đổi hàm đã lấy ra.

Bài test của `audit` không cần dựng việc nền nào; nó đưa vào một giao dịch thường:

```go
step, err := x.Step(ctx, func(ctx context.Context, f func(pgx.Tx) error) error { return pgx.BeginFunc(ctx, b.app, f) })
```

So với NestJS: đây là chỗ bạn sẽ tạo một token và một interface `TransactionRunner`. Khi chỉ cần **một** phương thức, truyền thẳng hàm là đủ, không phải đặt tên interface nào.

### Đổi kiểu giữa hai struct giống hệt nhau

`audit` có kiểu sự cố riêng, vì cùng lý do trên:

```go
type ExportProblem struct {
	Key    string
	Urgent bool
	Text   string
}
```

`app` đổi nó sang `lease.Problem` bằng một phép đổi kiểu:

```go
out.Problems = append(out.Problems, lease.Problem(p))
```

Được vì hai struct có cùng tên trường, cùng kiểu, cùng thứ tự; thẻ `json` không tính. TypeScript sẽ tự nhận (kiểu theo hình dạng), còn Go bắt bạn viết ra. Cái được: thêm một trường vào một bên thì dòng này **không biên dịch được**, chứ không âm thầm bỏ mất dữ liệu.

Cái giá, và đã trả thật: `TestAlarms_EveryOneCanFire` đọc mã tìm `lease.Problem{…}` để đòi mỗi báo động có dòng tài liệu và kịch bản diễn tập. Ba khoá `audit-*` chuyển sang `ExportProblem` thì bài đó không thấy chúng nữa, và đỏ. Nó phải được dạy kiểu mới.

### Khoá map là một struct chứa mảng

```go
type Mark struct {
	Seq  int64
	Hash Hash // [32]byte
}
rows map[Mark]*copied
```

Mảng `[32]byte` so sánh được (bài 16), nên struct chứa nó cũng làm khoá được. Một số thứ tự có hai nội dung là hai khoá khác nhau, đúng thứ cần. Trong TypeScript bạn phải ghép chuỗi `` `${seq}/${hex}` ``.

## 4. Vì sao không làm cách khác

- **Lời khai chỉ ghi "sau dòng 6".** Gọn hơn, nhưng mọi lần viết lại về sau ở dòng lớn hơn 6 cũng được tha. Kẻ chiếm PostgreSQL chỉ cần đợi một lần khôi phục thật.
- **Kafka không nhận thì trả lỗi.** Khi đó lượt chạy là "hỏng", báo cáo và sự cố đứng ở lượt tốt cuối: trang sức khoẻ nói "không trễ" đúng lúc đang trễ. Nên đó vẫn là lượt tốt, với số dòng đang chờ.
- **`jobs` ghi thẳng vào ClickHouse.** Bớt một chặng, nhưng mất luôn đường vào bản lưu, mất luật chạy trên dòng, và `jobs` phải giữ quyền ghi vào kho.
- **So bằng cách đọc bảng trước, bản sao sau.** Dòng vừa ghi và vừa chép trong lúc so sẽ có ở bản sao mà không có trong phần đã đọc của bảng, thành "bị xoá". Bản sao phải được đọc trước.
- **Cho luật nào cũng đọc nguồn `audit`.** Cảnh báo mang nguồn `audit` chỉ người có `audit.read` thấy. Kẻ dò SSH chỉ cần gõ sai trang đăng nhập siem-go một lần từ cùng địa chỉ là cảnh báo SSH của họ biến khỏi màn hình người trực. Nên chỉ luật nêu đích danh `source_id=audit` mới đọc nó (`detect.readable`).

## 5. Thử phá

Cả ba đã chạy với `go test -count=1 -tags integration ./internal/audit/`.

1. Trong `Step`, chuyển khối `inTx(… e.move …)` lên **trước** `e.cfg.Write`.
   Đỏ `TestAudit_ExportKilled_INV11` ("lượt bị giết trả <nil>") và `TestAudit_ExportStuck_INV06`: Kafka chết mà mốc vẫn đi, nên dòng không bao giờ được chép.
2. Trong `Step`, đổi điều kiện thành `if storedHere == nil {` (mốc chỉ kiểm dòng còn đó).
   Đỏ `TestAudit_TamperedRowWithCopy_T07`, hai bài con "sửa một dòng rồi tính lại cả chuỗi" và "cắt hai dòng cuối rồi ghi tiếp".
3. Trong `Compare`, thay vòng đi ngược nhánh bằng "tha mọi dòng có số lớn hơn `after_seq`".
   Đỏ `TestAudit_DeclaredRestore_T66`: viết lại sau lời khai mà `Gone` rỗng.

## 6. Tự kiểm

1. `verify` báo "chuỗi liền" mà vẫn thoát mã khác 0. Có thể không?
2. Vì sao mốc giữ cả băm, không chỉ số thứ tự?
3. Tiến trình chết sau `Write`, trước khi dời mốc. Ô tìm kiếm hiện mỗi dòng mấy lần?
4. `TRUNCATE siem.audit_log`: ai phát hiện, và phát hiện bằng gì?
5. Vì sao `audit` nhận `inTx` chứ không nhận `*lease.Held`?

<details><summary>Đáp án</summary>

1. Có. Chuỗi liền chỉ nói bảng tự nhất quán. Khác bản sao (`Gone`, `Missing`, `Altered`) hay mốc trỏ vào dòng không còn (`Stale`) đều là lỗi.
2. Cắt đuôi rồi ghi tiếp thì số thứ tự vẫn lớn dần và dòng số đó vẫn "còn". Chỉ băm nói được nó đã là dòng khác.
3. Một. Hai bản vật lý mang cùng `event_id`, đường tìm bỏ trùng theo mã.
4. Việc chép: dòng ở mốc không còn → `audit-rewritten`. `verify`: mọi dòng của bản sao thành `Gone`.
5. `audit` chỉ được biết `platform`. Nhận `*lease.Held` là import `lease`, tức đổi chiều phụ thuộc giữa các gói, việc đó cần ADR.

</details>
