# Bài 13. Giao dịch với pgx, `ON CONFLICT` và ràng buộc hoãn

> **Từ ticket 20 của giai đoạn 1:** gói `alertcase` và target `alert-case` đã gỡ. Bài này mô tả mã cũ: đọc bằng `git show bd56294:internal/alertcase/store/store.go`; lệnh trong bài không còn chạy được. Phần giao dịch `pgx` vẫn đúng. Cách ghi cảnh báo hiện tại ở [bài 20](../giai-doan-1/20-giao-dich-va-upsert.md).

## 1. Ticket này làm gì

`alertcase` bỏ tenant: khoá cảnh báo là mã cảnh báo, khoá bản ghi trong topic `alert` cũng là mã đó, API không còn `api_tenant` hay trường `tenant_id`. Phần đáng học là cách kho đếm **lần phát khác nhau**, kể cả khi cùng một lần phát tới hai lần.

Thử trên lab (bảng đang trống):

```bash
docker compose -p siem-go-lab -f deploy/lab/compose.yaml exec -T postgres psql -U siem_lab -d siem <<'EOF'
BEGIN;
INSERT INTO siem.alert_signals (alert_id, signal_id) VALUES (repeat('a', 64), '\x01020304050607080900010203040506') ON CONFLICT DO NOTHING;
INSERT INTO siem.alert_signals (alert_id, signal_id) VALUES (repeat('a', 64), '\x01020304050607080900010203040506') ON CONFLICT DO NOTHING;
COMMIT;
EOF
```

```text
BEGIN
INSERT 0 1
INSERT 0 0
ERROR:  insert or update on table "alert_signals" violates foreign key constraint "alert_signals_alert_id_fkey"
DETAIL:  Key (alert_id)=(aaaa…) is not present in table "alerts".
```

Ba điều nhìn thấy được: lần chèn đầu ghi 1 dòng; lần lặp ghi 0 dòng mà **không** lỗi; khoá ngoại chỉ bị kiểm lúc `COMMIT`.

## 2. Đi theo một đầu vào

Đầu vào: cảnh báo `A` chưa có trong kho, lần phát `S`. Trong `Store.Record` (`internal/alertcase/store/store.go`):

```go
err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {        // BEGIN
	tag, err := tx.Exec(ctx, insertSignal, a.AlertID, signalID[:])
	// INSERT … VALUES (A, S) ON CONFLICT DO NOTHING → 1 dòng (cảnh báo A chưa có, chưa bị kiểm)
	if tag.RowsAffected() == 0 {                                   // 1 → không vào
		out = Duplicate
		return nil
	}
	var hits int32
	err = tx.QueryRow(ctx, upsertAlert, /* … */).Scan(&hits)        // chưa có A → chèn, hit_count = 1
	out = Merged
	if hits == 1 {                                                  // vào
		out = Created
	}
	return nil                                                      // COMMIT: khoá ngoại được kiểm, A đã có
})
```

Kết quả: `Created`. Giờ tiến trình sập trước khi commit offset Kafka, khởi động lại và đọc đúng bản ghi đó:

```go
tag, err := tx.Exec(ctx, insertSignal, A, S)  // khoá chính (A, S) đã có → 0 dòng, không lỗi
if tag.RowsAffected() == 0 {                  // vào: out = Duplicate, trả về
```

`hit_count` vẫn là 1. Một lần phát **khác** `S2` của cùng cảnh báo thì chèn được dòng tín hiệu, rồi `upsertAlert` rơi vào nhánh `ON CONFLICT (alert_id) DO UPDATE` và trả `hit_count = 2` → `Merged`.

## 3. Khái niệm Go mới

### `pgx.BeginFunc`: giao dịch gắn với một hàm

Hàm truyền vào trả `nil` thì `COMMIT`, trả lỗi (hay panic) thì `ROLLBACK`. Không có đường nào quên đóng giao dịch.

So với TypeORM: đúng như `dataSource.transaction(async (manager) => { … })`. Bẫy giống nhau: trong hàm phải dùng `tx`, không dùng `s.pool`; dùng nhầm thì câu lệnh chạy **ngoài** giao dịch, trên một kết nối khác.

### `ON CONFLICT` và đọc kết quả

`Exec` trả `CommandTag`; `RowsAffected()` cho biết `ON CONFLICT DO NOTHING` đã chèn hay bỏ. `QueryRow(…).Scan(&hits)` đọc cột mà `RETURNING` trả về, nên không cần câu `SELECT` thứ hai.

### Hai phiên cùng lúc

Rebalance giữa một lô có thể làm hai tiến trình cùng ghi `(A, S)`. Phiên sau **chờ** ở khoá chính tới khi phiên trước commit, rồi nhận 0 dòng. Không cần khoá trong Go: `TestRecord_ConcurrentSameSignal` chạy 8 goroutine và đúng 1 cái thấy `Created`.

### `DEFERRABLE INITIALLY DEFERRED`

Khoá ngoại thường bị kiểm ngay sau từng câu. Bản hoãn chỉ kiểm lúc `COMMIT`, nên được chèn dòng con trước dòng cha trong cùng giao dịch. Ta cần thứ tự đó: phải biết lần phát này mới hay cũ **trước** khi đụng tới bảng `alerts`.

## 4. Vì sao không làm cách khác

**`SELECT` xem tín hiệu đã có chưa, rồi mới `INSERT`.** Giữa hai câu, phiên khác chèn được cùng dòng: cả hai thấy "chưa có", cả hai tăng `hit_count`. Để khoá chính quyết định thì không có khe hở.

**Chèn `alerts` trước, tín hiệu sau.** Không cần khoá ngoại hoãn, nhưng khi tín hiệu hoá ra trùng thì `hit_count` đã tăng rồi, phải `ROLLBACK` cả giao dịch và phân biệt trường hợp đó với lỗi thật.

## 5. Thử phá

Đã chạy thử, rồi trả mã về như cũ. Chạy `go test -tags integration ./internal/alertcase/store/`.

1. Bỏ `DEFERRABLE INITIALLY DEFERRED` trong `00002_canh_bao.sql`. Lần chèn tín hiệu đầu tiên đỏ: `violates foreign key constraint … (SQLSTATE 23503)`.
2. Bỏ nhánh `if tag.RowsAffected() == 0`. `TestRecord_HitCount_KT09_INV05` đỏ: phát lại được tính là `Merged`.
3. Bỏ `ON CONFLICT DO NOTHING` ở `insertSignal`. Phát lại thành lỗi `duplicate key value … (SQLSTATE 23505)`, và trong sản phẩm nó sẽ bị bỏ như bản ghi hỏng.

## 6. Tự kiểm

1. Giao dịch commit xong nhưng mất mạng trước khi client nhận câu trả lời. Thử lại thì sao?

<details><summary>Đáp án</summary>Lần thử lại thấy <code>(A, S)</code> đã có nên trả <code>Duplicate</code>, không đổi gì. Vì vậy <code>Record</code> được thử lại thoải mái.</details>

2. Vì sao khoá bản ghi Kafka là mã cảnh báo?

<details><summary>Đáp án</summary>Cùng khoá thì cùng partition, nên mọi lần phát của một cảnh báo được một consumer xử lý theo đúng thứ tự. <code>Decode</code> từ chối bản ghi có khoá khác <code>alert_id</code>.</details>

3. Vì sao bỏ tenant mà không cần sửa dữ liệu cũ bằng migration mới?

<details><summary>Đáp án</summary>Chưa có bản phát hành nào, nên migration được sửa tại chỗ và lab dựng lại. Sau 1.0 thì không được: phải thêm tệp migration mới.</details>
