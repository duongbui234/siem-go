# Bài 18. Danh sách dài giấu sau `iter.Seq2`

## 1. Ticket này làm gì

Mỗi ngày `jobs` so bản lưu trên kho đối tượng với thứ nó đã ghi. Ai đè, ẩn hay xoá một tệp thì có sự cố gấp, và bản gốc vẫn tải về được. Kiểm nội dung thì có lệnh riêng:

```sh
bin/siemctl archive verify -config deploy/lab/siem.yaml -all
```

```text
Đã kiểm 19 trên 19 tệp, 0 lệch.
```

## 2. Đi theo một đầu vào

Đầu vào: ba tệp trong bản lưu, và ai đó cầm khoá của `jobs` vừa xoá tệp ở giữa. Kho không xoá thật, nó đặt một dấu xoá lên trên. `Versions` đưa ra từng dòng, tên theo thứ tự chữ, cùng tên thì mới trước:

```text
…-0-10.json          v1
…-0-10.parquet.age   v2
…-10-20.json         v3
…-10-20.parquet.age  v9  (dấu xoá)
…-10-20.parquet.age  v4
…-20-30.json         v5
…-20-30.parquet.age  v6
```

`byKey` gom chúng thành từng nhóm cùng tên, và `audit` xét từng nhóm:

```go
for versions, err := range byKey(a.cfg.Store.Versions(lctx, Prefix)) {
	key := versions[0].Key            // "…-10-20.parquet.age", nhóm này có 2 phần tử: v9, v4
	f := known[key]                   // PostgreSQL ghi: phiên bản v4
	at := indexOf(versions, f.version) // 1, không phải 0
	if at < 0 { … }                   // không vào: v4 vẫn còn
	rep.Orphans += len(versions) - 1 - at // += 0
	if at > 0 {                       // vào: có thứ mới hơn đè lên
		rep.Tampered++                // 0 → 1
		if versions[0].Deleted { why = "bị ẩn bằng một dấu xoá" } // vào
	}
}
```

Ra một sự cố gấp `archive-tampered`, nêu tên tệp. `archive verify` cho tệp đó vẫn đạt, vì nó tải đúng `v4`.

## 3. Khái niệm Go mới

**Phân trang biến mất khỏi mã gọi.** S3 trả 1.000 dòng mỗi lần, kèm một mã để hỏi trang sau. Trong `Versions`, việc đó nằm hết sau một `iter.Seq2[Version, error]`; người gọi chỉ thấy một vòng `for`. Trang kế chỉ được hỏi khi vòng lặp đọc tới, và `break` là thôi hỏi. TypeScript có thứ gần giống: `async function*` với `for await`.

**Lỗi đi trong vòng lặp.** Hàm trả `[]Version, error` thì lỗi có một chỗ để đứng. Vòng lặp thì không, nên nó là giá trị thứ hai của `Seq2`:

```go
for v, err := range store.Versions(ctx, prefix) {
	if err != nil { return err } // có thể tới sau dòng thứ 400.000
```

Quên kiểm `err` là lỗi nặng nhất ở đây. Kho đứt sau hai dòng, vòng lặp dừng, và mọi tệp chưa thấy trông như đã mất. `TestArchive_AuditOfPartialList` canh đúng chỗ đó.

**Hàm nhận `Seq2` và trả `Seq2`.** `byKey` là một bộ chuyển: vào từng dòng, ra từng nhóm. Nó chỉ giữ một nhóm trong bộ nhớ, dù danh sách dài bao nhiêu. Ba điều phải nhớ khi viết một hàm như vậy:

| Phải làm | Quên thì |
|---|---|
| `yield` trả `false` thì `return` ngay | người gọi đã `break` mà vẫn bị gọi tiếp: Go `panic` |
| Hết vòng thì đưa ra nhóm cuối | mất đúng tên cuối cùng |
| Gặp lỗi thì đưa lỗi ra và bỏ nhóm dở | một nhóm thiếu phiên bản bị xét như nhóm đủ |

Nó cũng dùng lại mảng bên dưới slice cho nhóm sau (`group = group[:0]`), nên người gọi không được giữ `versions` qua vòng kế. Comment của hàm nói điều đó, vì kiểu không nói được.

## 4. Vì sao không làm cách khác

- **Chặn, thay vì soát.** Khoá có quyền ghi của S3 thì cũng đè và ẩn được. Không nhà nào tách hai quyền đó ra. Thứ chặn được là xoá đúng phiên bản, và khoá chống xoá đang làm việc đó.
- **Tải mọi tệp mỗi ngày để băm.** Nội dung của một phiên bản không đổi được, chỉ có thêm phiên bản mới, nên nhìn danh sách là đủ để thấy kẻ phá. Ổ đĩa của nhà cho thuê hỏng thì danh sách không thấy; `archive verify` và bài khôi phục hằng tuần thấy.
- **Coi phiên bản mồ côi là sự cố.** Mỗi lần `jobs` chết giữa hai bước là có một cái. Báo động kêu vì chuyện vô hại thì vài tuần sau không ai nhìn nữa.
- **Đọc kho trước, PostgreSQL sau.** Tệp được xuất đúng giữa hai lần đọc sẽ có trong PostgreSQL mà không có trong danh sách, và thành "đã mất".

## 5. Thử phá

Đã tự thử ngày 25/12/2026.

| Đổi | Thấy gì |
|---|---|
| Gặp lỗi liệt kê thì dừng vòng thay vì trả lỗi | `AuditOfPartialList`: "Missing:3" trong khi không tệp nào mất |
| `byKey` quên nhóm cuối | `OriginalSurvives`: "trước khi phá: … Missing:1" |
| Chỉ hỏi "phiên bản đã ghi còn không" | Đè tệp và xoá tệp không ai thấy: "Tampered:0" |
| Không soát bản kê | Đè bản kê và xoá bản kê không ai thấy |
| Đếm mồ côi vào loại bị phá | `OrphansAreCounted`: hai sự cố giả |
| Bỏ bước băm lại sau khi gửi | `FlipOneByte`: "đã ghi bản kê cho một tệp hỏng" |

## 6. Tự kiểm

1. Kẻ phá đè một tệp bằng đúng nội dung cũ. Soát nói gì?
   <details><summary>Đáp</summary>Vẫn là "bị đè": có một phiên bản mới hơn cái đã ghi. Đúng, vì chỉ kẻ có khoá mới làm được việc đó, và nội dung thì soát không nhìn.</details>
2. Vì sao chỉ soát tệp của 364 ngày gần nhất?
   <details><summary>Đáp</summary>Từ ngày 365 khoá hết hạn và bucket tự xoá. Soát cả phần đó thì ngày nào cũng có "tệp đã mất".</details>
3. `archive verify` cần những khoá nào?
   <details><summary>Đáp</summary>Khoá truy cập kho của <code>jobs</code> và tài khoản quản trị PostgreSQL. Không cần khoá đọc <code>age</code>, vì nó băm bản mã.</details>
4. Kho đối tượng chết giữa lúc `verify -all`. Vì sao mã thoát là 1 dù chưa thấy tệp nào lệch?
   <details><summary>Đáp</summary>"Chưa kiểm được" không phải "đạt". Script chạy lệnh này mỗi tuần chỉ nhìn mã thoát.</details>
