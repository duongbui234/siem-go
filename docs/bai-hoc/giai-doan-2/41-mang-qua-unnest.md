# Bài 41. Cả danh sách trong một câu

## 1. Ticket này làm gì

Có người đè một tệp của bản lưu. Sự cố mở ra, nhưng phiên bản đè lên bị khoá 12 tháng nên không bao giờ hết lệch: sự cố đứng mở, và lần phá sau không có tin. Ticket thêm cách nói "tôi đã xem đúng những chỗ này":

```text
$ siemctl archive ack
2 chỗ lệch chưa ai xác nhận:
  events/f001: bị đè
  events/f002: bị đè
Gõ lại số chỗ lệch để xác nhận: 2
Đã xác nhận 2 chỗ.
Đang nhờ jobs soát lại…
Soát xong: không có chỗ lệch nào mới.
```

## 2. Đi theo một đầu vào

Đầu vào: tệp `A` đã bị đè bằng phiên bản `v2` và đã được xác nhận. Hôm nay kẻ phá đè lần nữa, thành `v3`.

Lượt soát so kho với những gì đã ghi nhận (`Compare`):

```go
at := indexOf(versions, f.version) // versions = [v3 v2 v1], f.version = v1 → at = 2
if at < 0 { /* … */ }              // không vào: bản gốc vẫn còn
if at > 0 {                        // vào: có thứ mới hơn che nó
	why := "bị đè bằng một phiên bản mới hơn"
	if versions[0].Deleted { /* … */ } // không vào: v3 là một phiên bản, không phải dấu xoá
	found(key, Tampered, versions[0].ID, why+"; …") // Finding{A, tampered, v3}
}
```

Rồi `saveFindings` làm cho bảng khớp với danh sách đó, trong một giao dịch:

```go
tx.Exec(ctx, dropFindings, keys, kinds, versions)  // danh sách chỉ có (A, tampered, v3) → dòng (…, v2) đã xác nhận bị xoá
tx.Query(ctx, addFindings, keys, kinds, versions, whys) // chưa có (…, v3) → chèn, acked_at = NULL → added = 1 dòng
tx.QueryRow(ctx, countUnacked)                     // left = {missing: 0, tampered: 1} → sự cố mở lại
```

Nếu hôm nay không ai phá gì thì danh sách vẫn là `v2`: không xoá, `ON CONFLICT DO NOTHING` không chèn, `left` là 0, không có sự cố. Lời xác nhận sống được là vì dòng cũ không bị đụng tới.

## 3. Khái niệm Go mới

**`unnest`: một câu cho cả danh sách.** Phá cả năm bản lưu là khoảng 420.000 dòng. Mỗi dòng một câu `INSERT` là 420.000 câu. pgx gửi được `[]string` thành `text[]`, và PostgreSQL trải các mảng thành bảng:

```sql
INSERT INTO siem.archive_findings (file_key, kind, version_id, why)
SELECT * FROM unnest($1::text[], $2::text[], $3::text[], $4::text[])
ON CONFLICT DO NOTHING RETURNING file_key, kind, version_id, why
```

`RETURNING` chỉ trả dòng **vừa chèn**, không trả dòng đã có. Nhờ vậy log chỉ có chỗ mới, mà không cần đọc bảng trước để so.

**Slice song song.** Mỗi cột là một slice, và phần tử thứ `i` của các slice là một dòng. Hàm `columns` tạo chúng bằng `make([]string, len(fs))` rồi gán theo `i`. Bẫy: quên gán một cột thì không có lỗi nào, chỉ có chuỗi rỗng. Trong TypeScript bạn sẽ `fs.map(f => f.key)` bốn lần; ở đây một vòng `for` cho cả bốn, để chúng không thể lệch độ dài.

**Kiểu riêng đi thẳng vào `Scan`.** `Kind` là `type Kind string`. `r.Scan(&f.Kind)` chạy được vì pgx nhìn vào kiểu bên dưới. Chiều gửi đi thì phải tự đổi: `string(f.Kind)`, vì `[]Kind` không phải `[]string`.

## 4. Vì sao không làm cách khác

- **`UPDATE … WHERE acked_at IS NULL`, không nêu danh sách.** Ngắn hơn, và sai: một chỗ phá được ghi trong lúc bạn đang đọc màn hình cũng bị đóng, mà chưa ai thấy nó. `Ack` nhận đúng danh sách đã in.
- **Cho `jobs` quyền `UPDATE` rồi dặn nó đừng sửa `acked_at`.** Ai chiếm được `jobs` thì không nghe lời dặn. Quyền được cấp theo **cột**: `GRANT INSERT (file_key, kind, version_id, why)`, nên chèn kèm `acked_at` bị PostgreSQL từ chối.
- **Cấm `jobs` xoá dòng.** Nghe an toàn hơn, nhưng khi đó tệp đã hết lệch vẫn đứng trong danh sách mãi. Xoá không giấu được gì: dòng đã xác nhận mà bị xoá thì lượt sau ghi lại nó là chưa ai xem.

## 5. Thử phá

Đã tự thử ngày 27/12/2026.

| Đổi | Thấy gì |
|---|---|
| Trong `Compare`, thay `versions[0].ID` của tệp bị đè bằng `""` | `TestArchiveAck_NewDamageReopens_T34`: đè lần nữa đúng tệp đó thì im lặng |
| Bản kê mất được ghi dưới tên tệp, như mã cũ | Cùng bài: xoá bản kê của tệp đã mất thì im lặng |
| `ackFindings` bỏ phần so khoá | `TestArchiveAck_OnlyWhatWasShown`: xác nhận 1 chỗ mà đóng 2 |
| `dropFindings` không xoá gì | `TestArchiveAck_SettledDamageCloses`: gỡ phiên bản đè lên rồi mà sự cố vẫn mở |

## 6. Tự kiểm

1. Vì sao xác nhận xong phải soát lại ngay, thay vì chờ lượt ngày mai?
   <details><summary>Đáp</summary>Sự cố chỉ đóng ở lượt soát kế. Trong lúc còn mở, một chỗ phá mới nối vào sự cố cũ và không có tin.</details>
2. <code>siemctl archive ack</code> trong một script, có ống dẫn đưa sẵn con số đúng, thì sao?
   <details><summary>Đáp</summary>Mã 2, không ghi gì. Xác nhận nghĩa là có một người đã đọc danh sách.</details>
3. Vì sao tên tệp phải đi qua <code>visible</code> trước khi in?
   <details><summary>Đáp</summary><code>jobs</code> ghi tên đó. Chiếm được <code>jobs</code> thì chèn được ký tự điều khiển, và xoá được dòng tố cáo mình khỏi màn hình của người đang điều tra.</details>
