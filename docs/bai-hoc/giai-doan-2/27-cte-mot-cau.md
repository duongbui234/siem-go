# Bài 27. Một câu SQL đưa bảng về đúng danh sách

## 1. Ticket này làm gì

Nửa đầu giai đoạn 2, mỗi việc nền đã biết nói "đang sai gì": bản lưu trễ, WAL kẹt, hạn giữ lệch. Nhưng mỗi việc nói ở một chỗ, và nói lại từ đầu ở mỗi lượt. Ticket gom tất cả vào một bảng, biết cái nào mới, cái nào vẫn vậy, cái nào đã hết:

```text
$ siemctl issues
Đang mở 2 sự cố, 1 gấp
GẤP      archive-full  từ 2026-12-26T03:10:00Z, đã 3h0m0s  (việc archive thấy)
         bản lưu đã chạm trần: đã dùng 8993 trên 9000 MB …
nhẹ      wal-late  từ 2026-12-26T05:50:00Z, đã 20m0s  (việc wal-check thấy)
         WAL của PostgreSQL chưa ra khỏi máy từ 20m0s …
```

## 2. Đi theo một đầu vào

Đầu vào: bảng đang mở `archive-late` (nhẹ) và `archive-full` (gấp), đều của việc `archive`. Lượt mới của `archive` trả:

```json
[{"key":"archive-late","urgent":true,"text":"trễ 25h"}, {"key":"archive-unprotected","urgent":true,"text":"…"}]
```

`syncIssues` đi qua ba bước trong một câu:

```sql
seen   -- 2 dòng: archive-late gấp, archive-unprotected gấp
closed -- archive-full còn mở mà không có trong seen → closed_at = now()          → ('archive-full', 'closed')
raised -- archive-late đã có: DO UPDATE, nhẹ → gấp                               → ('archive-late', 'urgent')
       -- archive-unprotected chưa có: INSERT                                    → ('archive-unprotected', 'opened')
```

Lượt kế trả y hệt: `closed` rỗng, `raised` chạm hai dòng nhưng `change` đều NULL, nên không có gì để log. `change` chỉ dùng cho log: tin thì suy từ trạng thái của bảng (bài 31).

## 3. Khái niệm mới

**`jsonb_to_recordset` biến một tham số thành một bảng.** Danh sách dài bao nhiêu cũng là một câu, một lần đi về:

```sql
SELECT key, urgent, text FROM jsonb_to_recordset($2::text::jsonb) AS p(key text, urgent boolean, text text)
```

**`WITH` chứa được câu ghi.** `closed` và `raised` là `UPDATE` và `INSERT` nằm trong CTE, và `RETURNING` của chúng là dữ liệu cho câu `SELECT` cuối. Cả hai nhìn cùng một ảnh chụp của bảng: `raised` không thấy dòng mà `closed` vừa đóng. Ở đây không sao, vì hai bên không bao giờ chạm cùng một khoá.

**`old` trong `RETURNING`** (PostgreSQL 18): dòng trước khi sửa. Với `INSERT … ON CONFLICT DO UPDATE`, `old.id IS NULL` nghĩa là vừa thêm mới. Trước bản 18 phải mẹo bằng `xmax = 0`.

**Slice `nil` thành `null` trong JSON, slice rỗng thành `[]`.** Trong Go hai thứ gần như một: `len` đều bằng 0, `range` đều chạy được. Qua `json.Marshal` thì khác, và `jsonb_to_recordset('null')` là lỗi:

```go
if problems == nil {
	problems = []lease.Problem{}
}
```

TypeScript không có chỗ này: `[]` luôn là `[]`.

## 4. Vì sao không làm cách khác

- **So hai danh sách bằng Go** rồi gửi từng câu `INSERT`, `UPDATE`. Đọc rồi mới ghi thì phải khoá, và mười sự cố là mười lần đi về trong lúc giữ quyền.
- **Mỗi việc tự mở, tự đóng.** "Một sự cố, một tin" khi đó phải đúng ở mười chỗ. Và việc đã chết thì không ai nói hộ.
- **Xoá hết rồi ghi lại mỗi lượt.** Mất giờ mở, và mọi sự cố thành sự cố mới sau 30 giây.
- **Việc hỏng thì coi như danh sách rỗng.** Kho đối tượng chết thì `archive` không chạy được, và "bản lưu trễ" tự đóng đúng lúc nó đang trễ thêm. Vì vậy `known` hỏi trước: danh sách này có nói về hiện tại không?

## 5. Thử phá

Đã tự thử ngày 26/12/2026.

| Đổi | Thấy gì |
|---|---|
| `known` chỉ hỏi "đã chạy lần nào chưa" | `TestIssues_FailedJobClosesNothing_INV06`: sự cố gấp tự đóng khi việc hỏng |
| Bỏ `GROUP BY key` | `TestIssues_BadListHurtsOnlyItself`: PostgreSQL từ chối cả câu vì một dòng bị chạm hai lần |
| Bỏ `WHERE i.origin = excluded.origin` | `TestIssues_OriginOwnsItsIssues`: đối soát làm sự cố của bản lưu thành gấp |
| `urgent = excluded.urgent` | `TestIssues_Lifecycle`: gấp tự hạ xuống nhẹ |
| Bỏ phần dọn việc đã gỡ | `TestIssues_OriginOwnsItsIssues`: tắt bản lưu rồi mà "bản lưu trễ" còn mở mãi |

## 6. Tự kiểm

1. Vì sao mỗi việc nền một giao dịch, thay vì cả lượt một giao dịch?
   <details><summary>Đáp</summary>Một khoá sai dạng làm hỏng cả giao dịch. Chung một cái thì lỗi của một việc giữ sự cố của mọi việc khác lại.</details>
2. <code>siemctl issues</code> in "không có sự cố nào", rồi thoát 1. Có thể xảy ra không?
   <details><summary>Đáp</summary>Không. Câu đó chỉ được in khi việc canh còn chạy; khi nó đã dừng thì in "CHƯA BIẾT" và thoát 1.</details>
3. Chiếm được tài khoản <code>siem_app</code> thì giấu được một sự cố tới đâu?
   <details><summary>Đáp</summary>Đóng sớm được, và sửa được câu mô tả. Không xoá được dòng, không đổi được khoá hay giờ mở, nên <code>siemctl issues -all</code> vẫn thấy nó.</details>
