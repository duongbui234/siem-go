# Bài 3A-02. Một dòng không sửa lén được

## 1. Ticket này làm gì

Mỗi lệnh `siemctl` đổi dữ liệu giờ ghi một dòng vào `siem.audit_log`, trong **cùng giao dịch** với thay đổi. Mỗi dòng mang mã băm của dòng trước, nên sửa một dòng ở giữa thì `audit verify` thấy. `api` (ticket 04 trở đi) dùng cùng cửa đó. Thử trên bản đã `migrate up`:

```text
$ siemctl source create thu -parser sshd
source thu created
$ siemctl audit list -last 1
SEQ  AT                    ACTOR    ACTION         OBJECT  RESULT  FROM  DETAIL
2    2026-12-27T17:14:54Z  cli:ban  source.create  thu     ok      -     {"parser":"sshd","silent_after":"8m0s","storage_class":0,"timezone":"UTC"}
$ siemctl audit verify
the audit log is intact: 2 rows
This only compares the rows with each other. …
```

Dòng 1 là của chính `migrate up`.

## 2. Đi theo một đầu vào

Đầu vào: `siemctl source create thu -parser sshd`, với `SIEM_OPERATOR=ban`, trên database mới chỉ có dòng 1.

`runSource` (`internal/siemctl/source.go`) phân tích dòng lệnh, nối PostgreSQL, rồi:

```go
src := cmd.newSource() // {ID: "thu", Parser: "sshd", Timezone: "UTC", SilentAfter: 8 phút}
err := audited(ctx, conn, env, "source.create", src.ID, func(tx pgx.Tx, e *audit.Entry) error {
	e.Detail = map[string]any{"parser": src.Parser, /* … */} // chưa đổi thành chữ, mới giữ lại
	return sourceStore(tx).CreateSource(ctx, src)             // Store nhận tx, không nhận conn
})
```

`audited` (`internal/siemctl/audit.go`) điền phần chung rồi gọi `audit.Do`:

```go
actor := operator(env) // SIEM_OPERATOR="ban" → "cli:ban"
return audit.Do(ctx, db, func(tx pgx.Tx) (audit.Entry, error) {
	e := audit.Entry{Actor: actor, Action: action, Object: object, Result: audit.OK}
	err := change(tx, &e) // chạy hàm ở trên
	return e, err
})
```

`audit.Do` gọi `pgdb.Transact`, tức `BEGIN`. Trong `change`, `Store.CreateSource` đi tới `Store.write`, và nó tưởng mình mở giao dịch riêng:

```go
return s.transact(ctx, func(tx pgx.Tx) error { // s.db là một pgx.Tx → Begin là SAVEPOINT, không phải BEGIN
	tag, err := tx.Exec(ctx, "UPDATE siem.config_versions SET version = version + 1 WHERE kind = 'sources'")
	// …
	return fn(tx) // đếm nguồn, rồi INSERT INTO siem.sources
}) // trả nil → RELEASE SAVEPOINT: chưa gì bền cả
```

Nguồn đã có thì `INSERT` lỗi, savepoint bị cuộn lại, lỗi đi lên tới `Transact` ngoài cùng và cả giao dịch bị huỷ: nhánh `Append` **không chạy**.

Ở đây không lỗi, nên `audit.Do` gọi `Append(ctx, tx, e)`:

```go
batch.Queue("SET LOCAL idle_in_transaction_session_timeout = '10s'")
batch.Queue("SELECT pg_advisory_xact_lock($1)", int64(lockKey)) // chờ nếu người khác đang ghi
batch.Queue(selectHead).QueryRow(/* … */)                       // row.Seq = 1, prev = 7102fde4…, row.At = 17:14:54.192013
// ba câu đi trong một lượt mạng
row.Seq++                                                        // 1 → 2
if prev == nil { /* không vào: đã có dòng 1 */ }
hash := rowHash(row, prev)                                       // a6acd84c…
_, err := tx.Exec(ctx, insertRow, row.Seq, row.At, /* … */ prev, hash[:])
```

Trong `rowHash` (`internal/audit/chain.go`), thứ được băm là một dãy byte:

```text
"siem-audit-v1" | 2 | giờ tính bằng micro giây | 7 "cli:ban" | 13 "source.create" | 3 "thu" | 2 "ok" | 0 "" | 0 "" | <độ dài> {"parser":…} | 7102fde4…
                 └ mọi số là 8 byte big-endian
```

Cuối cùng `Transact` gọi `COMMIT`. Nguồn `thu`, số phiên bản mới và dòng 2 cùng có, hoặc cùng không.

Sửa lén bằng tài khoản quản trị rồi kiểm:

```text
UPDATE siem.audit_log SET object = 'khac' WHERE seq = 2;
$ siemctl audit verify
siemctl: the audit log is broken at row 2: its content no longer matches its hash (intact rows before it: 1)
```

## 3. Khái niệm Go mới

**`crypto/sha256` và `hash.Hash`.** `sha256.New()` trả một `io.Writer`: ghi dần từng mảnh, `Sum` lấy kết quả. Không cần ghép cả dòng thành một chuỗi trước. Giống `createHash('sha256').update(a).update(b).digest()` của Node. Khác: kết quả là mảng `[32]byte` có độ dài nằm trong kiểu, không phải `Buffer`.

```go
h := sha256.New()
writeInt(h, int64(len(field))) // độ dài trước…
_, _ = io.WriteString(h, field) // …rồi mới tới chữ
h.Sum(out[:0])                   // nối 32 byte vào slice rỗng trỏ vào out, không cấp phát thêm
```

**Vì sao phải ghi độ dài.** Băm chỉ thấy một dãy byte. Không có độ dài thì `actor="ab", action="c"` và `actor="a", action="bc"` là cùng một dãy, cùng một mã.

**Khoá advisory theo giao dịch.** `pg_advisory_xact_lock(7381239)` là một khoá tên tự đặt, không gắn với dòng hay bảng nào, tự nhả khi giao dịch kết thúc. Nó làm việc của một `Mutex`, nhưng cho **mọi tiến trình** cùng database. NestJS hay dùng Redlock cho việc này; ở đây database đã có sẵn.

**Khoá và đọc phải là hai câu.** Ở `READ COMMITTED`, mỗi câu thấy dữ liệu tại lúc nó **bắt đầu**. Gộp `lock` với `SELECT max` thành một câu thì câu đó chụp dữ liệu trước khi chờ khoá, đọc ra dòng cuối cũ, và `INSERT` trùng số. `pgx.Batch` gửi ba câu trong một lượt mạng mà vẫn là ba câu.

**`Begin` trên một `pgx.Tx` là savepoint.** pgx cho `Conn`, `Pool` và `Tx` cùng method `Begin`. Nhờ đó `source.Store` không cần biết nó đang đứng trong giao dịch của ai. TypeORM làm được điều tương tự với `manager.transaction` lồng nhau. Bẫy: "commit" của savepoint không bền gì cả, nên `pgdb.Transact` không bao giờ gọi lỗi ở đó là "không biết đã ghi chưa".

**Lỗi canh gác để nói "không có gì để làm".** `audit.ErrNoChange` không phải hỏng hóc: `change` trả nó, `Do` huỷ giao dịch và trả `nil`. Thư viện chuẩn làm y vậy với `fs.SkipDir`.

## 4. Vì sao không làm cách khác

- **Trigger của PostgreSQL ghi kiểm toán.** Không lệnh nào quên được, nhưng trigger không biết ai đang gõ, ở địa chỉ nào, và "đóng một cảnh báo" thành "UPDATE 6 cột". Người đọc kiểm toán cần thao tác, không cần cột. Đổi lại ta phải giữ bằng test: `TestSiemctl_EveryMutationAudited` đọc danh sách lệnh từ chính dòng `usage`, lệnh mới chưa xếp loại là đỏ.
- **Ghi kiểm toán sau khi `COMMIT`.** Đơn giản hơn, không khoá chung. Nhưng tiến trình chết giữa hai bước là có thay đổi không dấu vết, đúng thứ bảng này sinh ra để loại. Đổi lại mọi thao tác ghi của cả cụm xếp hàng ở một khoá, giữ trong một lượt mạng cộng `COMMIT`.
- **`BIGSERIAL` cho số thứ tự.** Sequence không cuộn lại khi giao dịch huỷ, nên sẽ có lỗ, và lỗ thì không phân biệt được với một dòng bị xoá.

## 5. Thử phá

1. Trong `rowHash`, bỏ dòng `writeInt(h, int64(len(field)))`. `TestAudit_HashGolden_T07` đỏ cả bốn ca, và hai ca "ab rồi c", "a rồi bc" ra cùng một mã `86f890b4…`.
2. Trong `Append`, bỏ dòng `pg_advisory_xact_lock`. `TestAudit_ConcurrentAppend` đỏ: `duplicate key value violates unique constraint "audit_log_pkey"`.
3. Trong `Verify`, đổi `case !bytes.Equal(stored, prev):` thành `case false && …`. Chỉ ca "sửa một dòng rồi tính lại mã của nó" đỏ. Các ca sửa, xoá, đổi chỗ vẫn bắt được nhờ phần khác, nên thiếu ca này thì cả cái "chuỗi" không có test nào giữ.

## 6. Tự kiểm

1. `verify` báo liền. Có chắc chưa ai xoá gì không?
2. Vì sao `Append` phải được gọi cuối cùng, ngay trước `COMMIT`?
3. `siemctl reconcile run` chờ `jobs` làm xong. Vì sao không chờ ngay trong giao dịch?
4. `token create` mất mạng đúng lúc `COMMIT`. Vì sao vẫn in token?

<details>
<summary>Đáp án</summary>

1. Không. Xoá các dòng **cuối** thì phần còn lại vẫn liền; người có tài khoản quản trị còn tính lại được cả chuỗi. Chỉ bản sao ở ngoài mới bắt được (3A.3b).
2. Từ lúc lấy khoá tới `COMMIT`, mọi giao dịch kiểm toán khác phải đứng chờ. Gọi sớm là giữ khoá lâu, và nếu `change` còn khoá dòng khác sau đó thì có thể khoá chéo.
3. `jobs` chỉ thấy yêu cầu sau `COMMIT`, nên chờ trong giao dịch là chờ mãi. `lease.Submit` đặt yêu cầu, `Pending.Wait` chờ sau.
4. Có thể PostgreSQL đã ghi. Ghi rồi mà không in thì không ai lấy lại được token; in mà chưa ghi thì token chỉ là chuỗi không dùng được. `TestTokenCreate_CommitUnknown` cắt đường bằng `testkit.Proxy` để tạo cả hai ca.

</details>
