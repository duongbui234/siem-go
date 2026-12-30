# Bài 31: Phát hành một bản theo thứ tự để ba nơi không lệch

## 1. Ticket này làm gì

Trước ticket này, `lookup` luôn tra bằng Go: đọc sự kiện từ ClickHouse lên rồi mới tra. Câu gom sau `lookup` vì vậy bị chặn ở một triệu dòng đọc. Giờ mỗi bản của mỗi bảng được chép xuống ClickHouse thành một **dictionary** (bảng băm hay cây tiền tố nằm trong bộ nhớ của ClickHouse), và câu SQL tra thẳng ở đó.

Cái khó không phải là chép. Cái khó là có **ba nơi** cùng đọc một bảng:

| Nơi | Đọc từ đâu |
|---|---|
| `matcher` (luật tức thời) | bản chụp của PostgreSQL trong bộ nhớ |
| Đường Go của câu tìm | PostgreSQL |
| Câu SQL của câu tìm và luật theo lịch | dictionary trong ClickHouse |

Nếu một nơi đã sang bản mới còn nơi khác chưa, cùng một sự kiện vừa "nằm trong danh sách miễn" vừa không. Lời giải là: **không nơi nào được dùng bản mới trước khi ClickHouse đã có nó**.

## 2. Đi theo một đầu vào

Bảng `ip_xau` đang chạy bản 2. Người vận hành nạp bản mới:

```bash
siemctl lookup load ip_xau ds.csv -kind ip     # 45.9.1.0/24,thu
```

**Bước 1: ghi vào PostgreSQL, chưa cho chạy.**

```text
lookup_versions: (ip_xau, 3, state='loading', sha256=20b4…)
lookups:         (ip_xau, version=2)          ← chưa đổi: mọi nơi vẫn đọc bản 2
```

**Bước 2: `jobs` thấy bản chờ** (`lookup.Publisher.Step`, 5 giây một lượt).

```go
wanted, err := store.wanted(ctx)                       // [bản 2: đang chạy, bản 3: loading]
usable, failed, err := p.warehouse.Dictionaries(ctx)   // usable = [lk_ip_xau_v2_9f01…]
// bản 3 loading → publish():
name := c.dictionary()                                 // "lk_ip_xau_v3_20b4…" (tên mang 12 ký tự đầu của sha256)
table, err := store.version(ctx, c.name, c.version)    // tải bản 3 từ PostgreSQL, kiểm băm
p.warehouse.Write(ctx, name, table)                    // xem bước 3
```

**Bước 3: chép xuống ClickHouse** (`storage.Lookups.Create`).

```go
l.copyRows(ctx, name, count, row)   // INSERT vào lookup_rows theo khối; chạy lại chỉ ghi khối còn thiếu
l.Drop(ctx, name)                   // phòng lượt trước tạo dở
l.writer.Exec(ctx, l.createSQL(…))  // CREATE DICTIONARY … LAYOUT(IP_TRIE()) LIFETIME(0)
l.verify(ctx, …)                    // tra một lần để nạp thật, rồi element_count == 1?
```

`CREATE DICTIONARY` thành công **không** có nghĩa là dictionary dùng được: ClickHouse chỉ nạp dữ liệu ở lần tra đầu. Vì vậy `verify` phải tra thử.

**Bước 4: chỉ khi `Write` trả `nil` mới cho chạy.**

```go
err := commit(ctx, func(tx pgx.Tx) error {                    // giao dịch của quyền chạy (INV-14)
	ready, err = NewStore(tx, p.shipped).Ready(ctx, c.name, c.version)  // SELECT siem.lookup_ready('ip_xau', 3)
	return err
})
```

Một giao dịch: bản 3 thành `ready`, `lookups.version = 3`, bản 2 ghi `superseded_at = now()`, phiên bản cấu hình tăng. `matcher`, `jobs`, `api` thấy phiên bản đổi và nạp bản 3.

**Bước 4b: dọn (ADR-0054).** Cùng lượt, mọi tên không còn bản nào cần bị xoá dictionary rồi xoá dòng. Ví dụ một giờ sau khi bản 3 thay bản 2:

```go
held, _ := p.warehouse.Copies(ctx)   // [lk_ip_xau_v2_9f01…, lk_ip_xau_v3_20b4…]  ← đọc TRƯỚC
wanted, _ := store.wanted(ctx)       // [bản 3]                                      ← đọc SAU
p.warehouse.Drop(ctx, "lk_ip_xau_v2_9f01…")                 // dictionary trước
p.warehouse.DeleteRows(ctx, []string{"lk_ip_xau_v2_9f01…"}) // rồi dòng nó đọc
```

Thứ tự hai câu đọc là chỗ dễ sai nhất. Một bản khác (do `jobs` vừa nhận quyền) có thể được ghi **giữa** hai câu. Đọc `held` trước thì bản đó không nằm trong `held`, nên không thể bị xoá. Đọc `wanted` trước thì nó nằm trong `held` mà không nằm trong `wanted`: bị coi là rác.

**Token khử trùng và xoá.** Câu `INSERT` mang token; ClickHouse nhớ token đã thấy một giờ và bỏ lần ghi trùng. Xoá dòng **không** quên token, nên nếu token tính từ tên bản thì bản đã xoá rồi cần lại sẽ "ghi xong" mà không có dòng nào. Đã đo đúng như vậy trên lab. Vì thế token giờ là ngẫu nhiên (`crypto/rand.Text()`), còn chuyện không nhân đôi do một phép hỏi đảm nhiệm: khối này đã có khoá đầu trong bảng chưa?

```go
if held > 0 {                        // bảng đã có một phần bản này
	present, _ := l.number(ctx, "SELECT count() FROM lookup_rows WHERE dictionary = {d} AND key = {k}", …)
	if present > 0 { continue }      // một INSERT là một khối: có khoá đầu thì có đủ khối
}
```

**Bước 5: câu tìm sau đó** gắn bản 3, nên SQL ghi thẳng tên dictionary của bản 3:

```sql
-- class_uid=3002 | lookup ip_xau src_endpoint.ip as x | where x.nguon=*
… if(src_ip != toIPv6('::'), dictGetOrDefault('lk_ip_xau_v3_20b4…', 'nguon', tuple(src_ip), ''), '') != '' …
```

Một câu đặt **trước** khi đổi vẫn mang tên `…_v2_…` và vẫn chạy: dictionary bản 2 được giữ một giờ kể từ `superseded_at`. Sau đó nó bị xoá; câu nào còn cầm nó gặp lỗi "không có dictionary", `storage` bắt đúng lỗi này và tính bằng Go.

## 3. Khái niệm Go mới

**Interface do bên dùng khai.** `lookup` cần ghi xuống ClickHouse nhưng không được import `storage` (chiều phụ thuộc của `docs/kien-truc.md`). Nên `lookup` tự khai thứ nó cần:

```go
type Warehouse interface {
	Dictionaries(ctx context.Context) (usable, failed []string, err error)
	Write(ctx context.Context, name string, t *Table) error
	Drop(ctx context.Context, name string) error
	Copies(ctx context.Context) ([]string, error)            // tên còn dòng
	DeleteRows(ctx context.Context, names []string) error    // ADR-0054
}
```

`storage` không biết interface này tồn tại. Trong NestJS bạn thường khai token và `implements` ở lớp hạ tầng; Go không có `implements`: đủ hàm là khớp.

**Nhúng struct để mượn hàm.** `storage.Lookups` có sẵn `Dictionaries`, `Drop`, `Copies` và `DeleteRows`, chỉ thiếu `Write` nhận `*lookup.Table`. `app` bọc nó:

```go
type lookupWarehouse struct{ *storage.Lookups }   // nhúng: bốn hàm của Lookups dùng được luôn

func (w lookupWarehouse) Write(ctx context.Context, name string, t *lookup.Table) error {
	return w.Create(ctx, name, t.Kind() == lookup.KindIP, t.Columns(), t.Len(), t.Row)
}
```

Nó giống `extends` ở chỗ gọi được hàm của "cha", khác ở chỗ không có đa hình: hàm của `storage.Lookups` không bao giờ gọi ngược vào `lookupWarehouse`. Bài test dùng cùng cách để giả một kho chết giữa chừng: `deadWrites` nhúng kho thật, chỉ viết lại `Write`.

**`t.Row` là giá trị hàm.** `t.Row` (không có ngoặc) là phương thức đã gắn sẵn với `t`, truyền được như mọi hàm. `storage` nhận `row func(int) []string` nên không cần biết `lookup.Table`. Khác JavaScript, không có chuyện mất `this` khi truyền phương thức đi.

**Truyền giao dịch vào bằng một kiểu hàm.** `Step` cần ghi trong giao dịch có kiểm quyền chạy, mà `lookup` không biết `lease`:

```go
type Commit func(ctx context.Context, f func(pgx.Tx) error) error
```

`app` đưa `h.Tx` của quyền chạy vào; test đưa một `pgx.BeginFunc` thường.

## 4. Vì sao không làm cách khác

- **Đổi `lookups.version` ngay lúc nạp, rồi chép sau.** Giữa hai lúc, `matcher` dùng bản mới còn SQL dùng bản cũ hay không có gì. Đúng cái lỗi phải tránh.
- **Một dictionary cho mỗi bảng, nạp lại tại chỗ.** Câu đang chạy đổi dữ liệu giữa chừng, và tín hiệu ghi "đã tra bản 2" mà thực ra tra bản 3.
- **Tên dictionary chỉ có số bản.** Khôi phục PostgreSQL từ bản lưu thì số bản đếm lại, dictionary cũ cùng tên trả dữ liệu cũ mà không ai biết. Băm trong tên chặn việc đó.
- **`CREATE OR REPLACE DICTIONARY`.** Cần thêm quyền; `DROP` rồi `CREATE` là đủ, vì bản đang tạo chưa ai dùng.
- **Gửi cả danh sách trong câu SQL.** Một triệu địa chỉ không lọt vào một câu. `TestLookup_OneMillion` kiểm câu SQL dưới 8 KiB.
- **`DELETE FROM` thay `ALTER TABLE ... DELETE`.** Nhanh hơn (0,1 giây so với 0,45 giây cho hai triệu dòng) nhưng chỉ đánh dấu: đĩa vẫn giữ 47 MB, còn `ALTER` trả lại còn 24 MB. Mục đích của việc xoá là đĩa.
- **Cho `jobs` quyền `UPDATE` hai bảng PostgreSQL.** `jobs` bị chiếm sẽ quay được về bản cũ hay sửa nội dung. Một hàm `SECURITY DEFINER` chỉ đi tới thì không (T-13).

**Cái mất.** Bản nạp xong phải chờ `jobs` (vài giây), và `jobs` chết thì bản mới không bao giờ chạy. `jobs` giờ xoá được dòng ([ADR-0054](../../adr/0054-jobs-xoa-dong-bang-tra-da-bo.md)), nên một lỗi trong phép dọn làm mất được danh sách đang chạy.

## 5. Thử làm hỏng

Đã làm thật, mỗi lần sửa một chỗ rồi chạy `go test -tags integration -run TestLookup_ ./internal/app/`:

| Sửa | Bài đỏ, thấy gì |
|---|---|
| Bỏ `if(src_ip != toIPv6('::'), …)` | `ThreePlaces`: địa chỉ thiếu khớp khoá `::` trong ClickHouse, Go thì không |
| Tên miền: không bỏ dấu chấm cuối trong SQL | `ThreePlaces`: ClickHouse 30 dòng, Go 45 dòng |
| Chữ: `lowerUTF8` thay `lower` | `ThreePlaces`: `Đặng` khớp `đặng` trong ClickHouse, Go thì không |
| Bỏ qua lỗi của `Write` rồi vẫn gọi `Ready` | `PublishFails`: lượt không báo lỗi |
| Bỏ `verify` | `PublishFails`: mật khẩu nguồn sai mà bản vẫn lên `ready` |
| Chỉ giữ dictionary của bản đang chạy và bản chờ | `SwapDuringQuery`: bản cũ bị xoá ngay, câu cầm nó phải tính bằng Go |

Dòng cuối ban đầu **không** đỏ. Trong đúng lượt phát hành bản mới, danh sách cần giữ được đọc **trước** khi đổi, nên bản cũ vẫn còn tên trong đó; chỉ lượt **sau** mới xoá. Bài thử thiếu lượt sau đó, nên đã thêm một lượt `publish`. Bài học: thử làm hỏng là để kiểm chính bài test.

`SwapDuringQuery` còn hỏng thêm một lần, trên CI. Bản đầu hãm ClickHouse cho câu chạy chậm rồi phát hành trong lúc đó. Trên máy viết mã thì xanh, trên máy CI đang tải thì câu xong trước khi phát hành xong. Đo lại: cùng một mức hãm, câu kéo dài từ 3 tới 20 giây. Bản hiện tại không đoán giờ nữa, chỉ chạy câu trên bản cũ **lặp liên tục** cho tới khi phát hành xong:

```go
go func() {
	for {
		table, err := w.run(t.Context(), store, old)
		all = append(all, outcome{table, err})
		if len(all) == 1 {
			close(started)        // lần đầu xong: báo cho bài biết vòng đã chạy
		}
		select {
		case <-stop:              // phát hành xong
		case <-t.Context().Done(): // bài hỏng ở chỗ khác, đừng quay mãi
		default:
			if err == nil {
				continue          // chưa ai bảo dừng: chạy tiếp
			}
		}
		done <- all               // chỉ goroutine này đụng "all"; trao qua kênh, không cần mutex
		return
	}
}()
```

Bài test dựa vào "cái này chắc lâu hơn cái kia" là bài sẽ đỏ vào lúc bận nhất. Đồng bộ bằng kênh thì không.

Ba phép phá thêm khi làm ADR-0054 (chạy `TestLookup_Publish` và `TestLookups_`):

| Sửa | Bài đỏ, thấy gì |
|---|---|
| Token lại tính từ tên bản và vị trí | `PublishReconciles`: khôi phục về bản đã xoá dòng thì `the dictionary holds 0 of 1 rows`; `CopyRows`: ghi lại sau khi xoá ra 0 dòng |
| Đọc tập cần giữ trước, tên còn dòng sau | `PublishRace`: dòng của bản vừa ghi bị xoá |
| Xoá dictionary hỏng mà vẫn xoá dòng | `PublishStuckDrop`: dòng của bản cũ mất |
| Không hỏi khoá đầu của khối | `CopyRows`: 7 dòng thay vì 5 |

Bạn thử: trong `Publisher.Step`, đổi `case c.current && …` thành `case false && …` rồi chạy `TestLookup_PublishReconciles`.

## 6. Tự kiểm

<details>
<summary>ClickHouse chết đúng lúc đang chép bản 3. Câu tìm trong lúc đó trả kết quả theo bản nào?</summary>

Bản 2. `Write` trả lỗi nên `Ready` không được gọi, `lookups.version` vẫn là 2, và dictionary bản 2 còn nguyên. Nếu cả ClickHouse chết thì câu tìm lỗi vì không đọc được sự kiện, không phải vì bảng.

</details>

<details>
<summary><code>jobs</code> bị tắt giữa <code>CREATE DICTIONARY</code> và <code>lookup_ready</code>. Lượt sau làm gì?</summary>

Bản 3 vẫn `loading` nên được ghi lại từ đầu: dòng đã đủ thì không chép nữa (`uniqExact(key)` bằng số dòng), dictionary bị xoá và tạo lại, kiểm, rồi mới `ready`. Không bước nào cần biết lần trước dừng ở đâu.

</details>

<details>
<summary>Vì sao dictionary đọc bảng bằng một tài khoản riêng, không dùng tài khoản của <code>jobs</code>?</summary>

Mật khẩu của nó nằm trong DDL trên đĩa ClickHouse. Tài khoản `siem_lookup_source` chỉ `SELECT` một bảng và chỉ đăng nhập được từ chính máy đó, nên lộ nó thì mất ít nhất ([ADR-0052](../../adr/0052-hai-tai-khoan-clickhouse-cho-bang-tra.md), `TestLookup_SourcePassword_T79`).

</details>

<details>
<summary>Vì sao câu gom sau <code>lookup</code> đặt điều kiện tra ở tầng ngoài của SQL, còn câu danh sách thì đặt trong?</summary>

Câu gom phải ra đúng số: bỏ bản trùng trước, rồi mới lọc theo bảng tra, đúng thứ tự của Go. Câu danh sách chỉ cần **thu hẹp** phần đọc, vì Go vẫn chạy lại mọi lệnh trên từng dòng. Cái giá đã ghi ở LLD 12 mục 3.10.3.

</details>
