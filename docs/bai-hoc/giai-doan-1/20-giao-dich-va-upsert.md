# Bài 20. Ghi lặp được bằng `ON CONFLICT`, giao dịch `pgx`, và xoá một gói bằng lỗi biên dịch

> Token tĩnh trong bài này đã bỏ ở giai đoạn 3A: chỗ nào dùng `$SIEM_API_TOKEN` thì nay dùng khoá tạo bằng `siemctl apikey create` ([bài 13 giai đoạn 3A](../giai-doan-3a/13-khoa-api.md)).

## 1. Ticket này làm gì

Bảng cảnh báo mới, gói `alert` ghi nó lặp được, và target `api` phục vụ `GET /v1/alerts` thay cho `alert-case`. Chưa có gì sinh cảnh báo: bộ chạy luật là ticket sau.

```sh
make migrate   # postgres siem: version 4
make run       # hay: bin/siem-go -target=api -config deploy/lab/siem.yaml
curl -s -H "Authorization: Bearer $SIEM_API_TOKEN" 'http://127.0.0.1:8086/v1/alerts?status=new&limit=1'
```

`SIEM_API_TOKEN` là token của lab: giá trị mặc định nằm ở `LAB_RUN_ENV` trong `Makefile`.

Với một dòng mẫu chèn tay vào bảng:

```json
{"alerts":[{"alert_id":"5f5f…","rule_id":"do-mat-khau","rule_version":1,"rule_name":"Dò mật khẩu SSH",
 "severity":"high","status":"new","verdict":null,"note":"",
 "entity":[{"field":"src_endpoint.ip","value":"45.9.1.2"}],"entity_truncated":false,
 "window_start":"2026-12-24T09:00:00.000Z","window_end":"2026-12-24T09:05:00.000Z","event_count":31,
 "first_event_time":"2026-12-24T09:01:00.000Z","last_event_time":"2026-12-24T09:01:20.000Z",
 "source_ids":["bastion"],"created_at":"2026-12-24T18:12:22.871Z","updated_at":"2026-12-24T18:12:22.871Z",
 "acknowledged_at":null,"closed_at":null}],"next_cursor":""}
```

Kiểm nhanh:

```sh
go test -race -tags integration ./internal/alert/... ./internal/api/... ./internal/app/... && make docs-check
```

## 2. Đi theo một đầu vào

Bộ chạy luật (ticket sau) sẽ chạy lại cùng một cửa sổ nhiều lần: dữ liệu tới muộn, chạy lại sau khi sập, hai bản `jobs` chạy chồng nhau một lát. Đây là bốn lần ghi trong `TestAlert_CountOnlyGrows_INV05`, cùng luật, cùng địa chỉ, cùng cửa sổ 09:00:

```go
firing(12, "bastion")   // lần 1
firing(31, "bastion")   // lần 2: thêm sự kiện tới muộn
firing(31, "bastion")   // lần 3: chạy lại y hệt
firing(20, "web01")     // lần 4: bản khác chỉ thấy 20, nhưng có nguồn mới
```

Lần 1 đi qua `Store.Record` (`internal/alert/alert.go`):

```go
id := ids.NewAlertID(install, f.RuleID, f.Entity, f.WindowStart)
// id = sha256(bản cài | "do-mat-khau" | src_endpoint.ip=45.9.1.2 | 09:00) — không có số đếm,
//      nên bốn lần ghi ra cùng một id
v, cut := storable(e.Value)
//   "45.9.1.2": UTF-8 hợp lệ, không NUL, ngắn hơn 1.024 byte → v = "45.9.1.2", cut = false
sources := slices.Compact(slices.Sorted(slices.Values(f.SourceIDs)))
//   ["bastion"] → ["bastion"]
err := s.db.QueryRow(ctx, upsert, …).Scan(&created)
//   chưa có dòng id → INSERT chạy, RETURNING old.alert_id IS NULL → true
switch {
case errors.Is(err, pgx.ErrNoRows):  // không vào
case err != nil:                     // không vào
case created:
	return id, Created, nil          // ← lần 1 ra đây
```

Câu `upsert` quyết định ba lần còn lại:

```sql
INSERT INTO siem.alerts AS a (…) VALUES (…)
ON CONFLICT (alert_id) DO UPDATE SET           -- lần 2, 3, 4 vào đây
    event_count = greatest(a.event_count, excluded.event_count),   -- a = dòng đang có, excluded = dòng vừa định chèn
    first_event_time = least(…), last_event_time = greatest(…),
    source_ids = (SELECT array_agg(DISTINCT s ORDER BY s) FROM unnest(a.source_ids || excluded.source_ids) AS s),
    updated_at = now()
WHERE excluded.event_count > a.event_count OR NOT excluded.source_ids <@ a.source_ids
RETURNING old.alert_id IS NULL AS created
```

| Lần | `excluded.count > a.count` | Có nguồn mới | `WHERE` | Kết quả | Số đếm sau đó |
|---|---|---|---|---|---|
| 2 | 31 > 12: đúng | không | đúng | `created = false` → `Updated` | 31 |
| 3 | 31 > 31: sai | không | sai | **không trả dòng nào** → `ErrNoRows` → `Unchanged` | 31 |
| 4 | 20 > 31: sai | `web01` mới | đúng | `Updated` | `greatest(31, 20)` = 31, nguồn `[bastion, web01]` |

`<@` là "mảng trái nằm trọn trong mảng phải". `old.*` trong `RETURNING` là tính năng của PostgreSQL 18: `old` là dòng trước câu lệnh, chèn mới thì mọi cột của nó là `NULL`. Trước đó người ta đoán bằng `xmax = 0`, một chi tiết bên trong không ai hứa giữ.

Đọc ra: `List` chọn một trong hai câu. Không lọc thì `listAll`, lọc theo trạng thái thì `listByStatus`; mỗi câu đi đúng chỉ mục của nó (`alerts_recent_idx`, `alerts_status_idx`). Trang đầu chưa có vị trí nên `from` là `infinity`, để điều kiện `(created_at, alert_id) < ($1, $2)` đúng với mọi dòng mà không cần câu thứ ba.

Ở phía REST (`internal/api/api.go`), `?status=new&limit=1`:

```go
guard(…)                 // hỏi người gọi là ai (token) và có quyền alerts.read không, trước khi xét tham số
h.parseListQuery(r)      // status = "new" (Valid), limit = 1, cursor rỗng → after = zero
alerts, err := h.alerts.List(ctx, by.Scope, "new", after, 2)   // limit+1: dư một dòng là còn trang sau
h.storeUp(true)          // /readyz ghi postgres "up" theo lần đọc này
// len(alerts) = 1, không > 1 → next_cursor rỗng
```

`?stauts=new` dừng ở `parseListQuery` với 400 `"Only status, limit and cursor are accepted"`. Lờ tham số lạ đi thì người viết sai một chữ tưởng mình đã lọc.

## 3. Khái niệm Go mới

**Interface nhỏ khai ở phía dùng, để giao dịch cũng vừa.**

```go
type DB interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}
```

`*pgxpool.Pool` và `pgx.Tx` đều có đúng hai hàm này, nên cả hai thoả `DB` mà không khai gì. Một câu lệnh đơn tự nó đã là một giao dịch: `Record` trên pool không cần `BEGIN`. Nhưng ticket chạy cửa sổ cần ghi cảnh báo **và** dời mốc của luật cùng sống cùng chết, lúc đó nó làm:

```go
pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
	_, _, err := alert.NewStore(tx).Record(ctx, install, firing)
	// … UPDATE siem.rule_state SET covered_until = … trên cùng tx
	return err            // trả lỗi là ROLLBACK, trả nil là COMMIT
})
```

So với NestJS: đây là `dataSource.transaction(manager => …)` của TypeORM, nhưng không có repository nào phải "lấy lại từ manager". Kho chỉ là một struct giữ `DB`; tạo lại trên `tx` là xong. Bẫy: `pgxpool.Pool` dùng đồng thời được, `pgx.Tx` thì không, nên `Store` trên giao dịch không được chia cho hai goroutine.

**`pgx.ErrNoRows` không phải lúc nào cũng là lỗi.** Ở đây nó có nghĩa "`WHERE` đã bỏ qua lần ghi". So bằng `errors.Is`, không so chuỗi.

**Cột `NULL` cần con trỏ.** `verdict` và `closed_at` để trống tới khi đóng, nên `scanAlert` đọc vào `*string`, `*time.Time` rồi mới đổi sang giá trị zero. `Scan` thẳng `NULL` vào `string` là lỗi lúc chạy, không phải lúc biên dịch.

**Xoá một gói rồi đọc lỗi biên dịch.** Sau `git rm -r internal/alertcase`:

```console
$ go vet -tags integration ./...
internal/app/targets_test.go:12:2: no required module provides package github.com/duongbui234/siem-go/internal/alertcase
```

Sửa từng chỗ tới khi hết lỗi là xong danh sách việc. TypeScript cũng làm được vậy với `tsc`; điểm khác là Go không có `any` để một chỗ dùng cũ lọt qua. Cái trình biên dịch **không** thấy: chuỗi `"alert-case"` trong test, khoá cấu hình, `Makefile`, `.golangci.yml`, tài liệu. Những chỗ đó phải `git grep`.

Nhớ thêm `-tags integration`: không có nó, tệp test tích hợp không được biên dịch và lỗi nằm im tới CI.

## 4. Vì sao không làm cách khác

**Đọc trước rồi mới `INSERT` hay `UPDATE`.** Hai tiến trình cùng đọc "chưa có" rồi cùng chèn: một bên lỗi trùng khoá. Muốn đúng phải khoá hay thử lại. `ON CONFLICT` làm cả việc đó trong một câu, và khoá chính là chỗ hai bên xếp hàng.

**Luôn `UPDATE` khi trùng, bỏ `WHERE`.** Số đếm vẫn đúng, nhưng `updated_at` đổi mỗi lần chạy lại và mỗi lần ghi tạo thêm một phiên bản dòng cho PostgreSQL dọn. Người trực nhìn `updated_at` sẽ tưởng có chuyện mới.

**Băm khoá trên giá trị đã làm sạch.** Hai tên `root\x00` và `root\xff` cùng lưu thành `root�`; băm sau khi làm sạch thì chúng gộp thành một cảnh báo. Băm trên giá trị gốc thì vẫn là hai.

**Giữ chuỗi truy vấn lỗ chỗ `WHERE ($4 = '' OR status = $4)`.** Một câu cho cả hai trường hợp, nhưng kế hoạch chung của PostgreSQL phải đúng cho cả hai nên dễ bỏ chỉ mục theo trạng thái.

**Để `alert-case` chạy song song thêm một thời gian.** Không ai ghi topic `alert`, bảng cũ trống; giữ lại chỉ có hai lược đồ cho cùng một thứ. Migration `00004` từ chối chạy nếu bảng cũ có dòng, nên giả định đó được máy kiểm chứ không phải tin.

## 5. Thử phá

Đã chạy, rồi trả mã về như cũ.

1. Trong `storable`, bỏ việc thay NUL, chỉ giữ `strings.ToValidUTF8(v, "\uFFFD")`:

   ```text
   --- FAIL: TestAlert_NulInEntity_Nano9_T26
       Record: upsert alert: ERROR: invalid byte sequence for encoding "UTF8": 0x00 (SQLSTATE 22021)
   ```

   Ngoài đời: kẻ tấn công đăng nhập bằng tên có NUL là cảnh báo về chính họ không lưu được.

2. Đổi `WHERE excluded.event_count > …` thành `WHERE true`:

   ```text
   --- FAIL: TestAlert_CountOnlyGrows_INV05
       []alert.Outcome{
         	1,
         	2,
       - 	3,
       + 	2,
         	2,
       }
   ```

   Lần chạy lại y hệt bị tính là `Updated`.

3. Bỏ `status` khỏi chữ ký con trỏ (`mac` trong `internal/api/cursor.go`):

   ```text
   --- FAIL: TestAPI_CursorOtherFilter
       phản hồi = 200 …; muốn 400 invalid-cursor
   ```

4. Trong migration, thay dòng `REVOKE DELETE …` bằng `SELECT 1;`: `TestAppRole_CannotDeleteAlerts` đỏ ở cả ba bảng.

## 6. Tự kiểm

1. Bản A ghi cảnh báo với 31 sự kiện, rồi bản B (chạy chậm, dữ liệu cũ hơn) ghi 12. Kho có số nào, và `Record` của B trả gì?

<details><summary>Trả lời</summary>

Kho vẫn là 31. `12 > 31` sai và không có nguồn mới nên `WHERE` sai: không dòng nào trả về, `Record` trả `Unchanged`.
</details>

2. Vì sao khoá cảnh báo không có `rule_version`?

<details><summary>Trả lời</summary>

Đổi bản luật rồi chạy lại cùng cửa sổ thì vẫn là một sự việc. Có `rule_version` trong khoá là người trực nhận cảnh báo thứ hai cho cùng địa chỉ, cùng khoảng giờ.
</details>

3. PostgreSQL chết. `GET /v1/alerts` và `/readyz` trả gì?

<details><summary>Trả lời</summary>

`GET` trả 503 kèm `Retry-After: 5`. `/readyz` vẫn 200, thân ghi `"postgres":"down"`: tiến trình còn nhận và trả lời được, chết là hệ phía sau (ADR-0029). Thử ở `TestService_PostgresOutage`.
</details>

4. Vì sao `api.listen_addr: ":8086"` giờ là lỗi cấu hình?

<details><summary>Trả lời</summary>

API chưa có TLS và dùng một token tĩnh; nghe mọi địa chỉ là token đi trên mạng ở dạng rõ (T-25). `:8086` nghĩa là mọi địa chỉ, nên chỉ `localhost` hay địa chỉ loopback được nhận.

Đó là lúc viết bài này. Token tĩnh đã bỏ, và từ ticket 49 của giai đoạn 3A cổng nghe được ra mạng khi có `api.tls_cert` và `api.tls_key` ([bài 3A-49](../giai-doan-3a/49-x509-gioi-han-ten.md)); không có TLS thì vẫn chỉ loopback.
</details>

5. Một tệp cấu hình cũ còn mục `alertcase:`. Chuyện gì xảy ra? Còn biến `SIEM_ALERTCASE_API_TOKEN` thì sao?

<details><summary>Trả lời</summary>

Khoá lạ trong tệp làm chương trình không khởi động và nêu tên khoá. Biến môi trường lạ chỉ có một dòng WARN. Lúc viết bài này `api` còn báo thiếu `api.token`; từ giai đoạn 3A token tĩnh đã bỏ: `api` khởi động không cần nó, và Bearer chỉ nhận khoá API.
</details>
