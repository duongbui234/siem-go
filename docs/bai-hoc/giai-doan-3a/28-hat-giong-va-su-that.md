# Bài 28: Tệp là hạt giống, bảng là sự thật

## 1. Ticket này làm gì

Luật chuyển từ tệp YAML vào PostgreSQL và có phiên bản. `siemctl migrate up` chèn vào bảng những tệp mà bảng chưa có; `jobs` đọc bảng mỗi nhịp 5 giây; `PUT /v1/rules/{id}` lưu phiên bản kế, và lần chạy sau dùng nó, không khởi động lại gì. Chạy thử (cần lab đang bật):

```bash
go test -count=1 -tags integration -run 'TestRules_SeedThenEdit_INV05|TestRuleSave_SecondWriterConflicts' -v ./internal/detect/
# --- PASS: TestRules_SeedThenEdit_INV05
# --- PASS: TestRuleSave_SecondWriterConflicts
```

## 2. Đi theo một đầu vào

Đầu vào: `do-mat-khau` đang ở bản 1. Một `admin` gửi cùng tệp đó, đã đổi `version: 1` thành `version: 2` và `lan >= 10` thành `lan >= 20`, tới `PUT /v1/rules/do-mat-khau`.

**Ở cổng**, `updateRule` trong `internal/api/rules.go` đọc đường dẫn và thân, rồi giao cho `RuleDesk.Update` (`internal/api/ruledesk.go`, chung với trang luật):

```go
id, apiErr := h.ruleID(r)                            // id = "do-mat-khau", đúng dạng → đi tiếp
data, apiErr := ruleBody(w, r)                       // ≤ 64 KiB
change, err := h.desk.Update(r.Context(), by, id, data)

// trong RuleDesk.Update
current, _, err := d.rules.Get(ctx, id)              // current.Version = 1, current.Mode = "alert"
if !CanEdit(current.Mode, by.Principal) {            // luật đang canh cần rules.publish; admin có → không vào
	// … 403 và một dòng "bị từ chối" trong kiểm toán (analyst rơi vào đây)
}
change, err := d.rules.Update(ctx, by, id, source)
```

`Update` mở một giao dịch bằng `audit.Do`: thay đổi và dòng kiểm toán cùng sống hay cùng chết. Bên trong là `detect.Save` (`internal/detect/catalog.go`):

```go
r, err := Parse(id+".yaml", data)          // đúng phép kiểm của `siemctl rule validate`, gồm cả tests
tx.QueryRow(ctx, currentVersion, id)       // current = 1, mode = "alert"
if r.ID != id { /* … */ }                  // trùng → không vào
if r.mode() != mode { /* … */ }            // "alert" = "alert" → không vào: sửa không được đổi chế độ
if int64(r.Version) != int64(current)+1 {  // 2 = 1+1 → không vào
	return Change{}, &VersionError{Current: current}
}
tag, err := tx.Exec(ctx, advanceRule, id, r.Version)
// UPDATE siem.rules SET version = 2, updated_at = now() WHERE rule_id = 'do-mat-khau' AND version = 2 - 1
if tag.RowsAffected() != 1 { /* … */ }     // 1 dòng → không vào
tx.Exec(ctx, insertVersion, id, r.Version, r.Source, author) // thêm bản 2, bản 1 còn nguyên
```

Trả về `200` với `{"rule_id":"do-mat-khau","version":2,"previous_version":1}`, và một dòng kiểm toán `rule.update` mang `{"from":1,"to":2}`.

**Gửi lại đúng thân đó** (người thứ hai, chưa biết đã có bản 2): `current` giờ là 2, `2 != 2+1` → `VersionError` → `409` "the rule is at version 2: read it again and send version 3". Không dòng kiểm toán nào thêm, vì `audit.Do` huỷ giao dịch khi hàm bên trong lỗi.

**Ở `jobs`**, nhịp kế tiếp, `Loader.Load`:

```go
stored, err := List(ctx, l.db)          // do-mat-khau: Version 2, Source là YAML mới
key := s.ID + "@" + strconv.Itoa(int(s.Version)) // "do-mat-khau@2"
r, ok := l.compiled[key]                // chưa có (mới biên dịch "@1") → ok = false
if !ok {
	r = compile(s)                      // đọc YAML; hỏng thì r.Broken != nil, không trả lỗi
}
```

Rồi `register` thấy `registered["do-mat-khau"] == 1` khác 2, ghi `config_version = 2` vào `rule_state`. Mốc `covered_until` giữ nguyên, nên không cửa sổ nào bị bỏ. Cảnh báo cũ cũng không đổi: câu "vì sao" của nó vẫn nói `lan >= 10` (`TestReason_NamesTheRuleVersion`).

## 3. Khái niệm Go mới

### Khoá lạc quan bằng số phiên bản

Không khoá gì khi người dùng đang sửa. Lúc ghi mới hỏi: "bản đang chạy vẫn là bản tôi đã đọc chứ?", và hỏi ngay trong câu `UPDATE`:

```sql
UPDATE siem.rules SET version = $2 WHERE rule_id = $1 AND version = $2 - 1
```

Hai người cùng gửi bản 2: người thứ nhất `UPDATE` được và giữ khoá hàng; người thứ hai đứng chờ ở chính câu `UPDATE` đó. Người thứ nhất commit, PostgreSQL xét lại điều kiện trên dòng mới, thấy `version` đã là 2, trả 0 dòng. Phép so `r.Version != current+1` ở trên **không đủ** một mình: cả hai đều đã đọc `current = 1` trước khi ai kịp ghi.

Với TypeORM đây là `@VersionColumn`; khác là ở đây câu SQL và `RowsAffected()` nằm trước mắt, không có gì tự ném `OptimisticLockVersionMismatchError`.

Thứ tự `UPDATE` trước, `INSERT` sau cũng có chủ ý: làm ngược lại thì người thứ hai đụng khoá chính của `rule_versions` và nhận lỗi "duplicate key", thành `500` thay cho `409`.

### `switch` trên lỗi với câu lệnh đứng trước

```go
switch err := tx.QueryRow(ctx, currentVersion, id).Scan(&current, &mode); {
case errors.Is(err, pgx.ErrNoRows):
	return Change{}, ErrNoRule
case err != nil:
	return Change{}, fmt.Errorf("read rule: %w", err)
}
```

`switch x := f(); { … }` là `switch` không có biểu thức, có một câu lệnh chạy trước; `err` chỉ sống trong khối này. Hợp khi một lời gọi có hơn hai ngả: không có dòng, lỗi khác, và đi tiếp.

### Truyền cách nạp vào dưới dạng hàm

`Scheduler` không biết luật từ đâu tới. Nó nhận `Load func(context.Context) ([]Rule, error)` và gọi mỗi nhịp:

```go
// bản chạy thật (service.go)        bài test (scheduler_test.go)
Load: NewLoader(s.pool).Load         Load: detect.Fixed(rules)
```

`NewLoader(s.pool).Load` là **method value**: hàm đã buộc sẵn với receiver, nên `l.compiled` (bộ nhớ đệm) sống cùng nó. Trong TypeScript phải viết `loader.load.bind(loader)`; quên `bind` thì `this` là `undefined`. Go không có bẫy đó.

### Đổi cấu hình đang chạy: thay cả tập, không sửa tại chỗ

`load` dựng một `map` mới rồi gán đè `s.rules`. Lần chạy đang dở đã cầm **bản chép** của `Rule` (một struct truyền theo giá trị), nên nó chạy trọn bằng bản cũ; lần sau mới thấy bản mới. Không cần mutex vì chỉ goroutine của vòng lập lịch đụng `s.rules`.

## 4. Vì sao không làm cách khác

- **`jobs` tự chèn tệp mới vào bảng lúc khởi động.** Như vậy `jobs` phải được ghi bảng luật; chiếm được `jobs` (tiến trình đọc dữ liệu do người ngoài gửi) là tắt được phát hiện. Để `siemctl migrate up` làm, `jobs` chỉ có `SELECT` (`TestRoles_RulesTable_T57`).
- **Tệp đè bảng mỗi lần nâng cấp.** Người trực sửa ngưỡng trên web, lần nâng sau sửa đó mất mà không ai hay. Ở đây tệp khác bảng chỉ được in ra: `rules: do-mat-khau.yaml differs from version 2 in the database; the database is the truth`.
- **Dùng luôn `rule_state.rule_version` cho số bản của bảng.** Quay lui về bản phần mềm cũ thì nó thấy "có bản mới hơn" và bỏ qua luật, tức là **mất phát hiện mà không báo lỗi**. Cột mới `config_version` tránh việc đó.

## 5. Thử phá

Đã chạy cả ba, rồi trả mã về như cũ. Lệnh test: `go test -count=1 -tags integration -run 'TestRules_|TestRuleSave|TestLoader' ./internal/detect/`.

1. Trong `advanceRule` (`catalog.go`), đổi `AND version = $2 - 1` thành `AND $2 > 0`. Đỏ: `TestRuleSave_SecondWriterConflicts`, người thứ hai nhận `duplicate key value violates unique constraint "rule_versions_pkey"`.
2. Trong `compile`, thay dòng trả luật hỏng bằng `_ = err`. Đỏ: `TestLoader_BrokenVersionOnlyBreaksItsRule`.
3. Trong `registerRule` (`state.go`), thêm `rule_version = excluded.config_version,` vào `SET`. Đỏ: `TestRules_OldVersionColumnUntouched`, ở bước "sau khi sửa luật".

## 6. Tự kiểm

1. Hai người cùng đọc bản 1 rồi cùng gửi bản 2. Phép kiểm nào chặn người thứ hai, và nó chờ ở đâu?
2. Ghi kiểm toán hỏng giữa chừng một lần `PUT`. Bảng luật ra sao?
3. Một bản trong bảng không còn biên dịch được sau khi nâng phần mềm. Luật khác có chạy không?
4. Vì sao `mode_since` của luật gieo từ tệp là 1970?

<details>
<summary>Đáp án</summary>

1. Điều kiện `version = $2 - 1` của câu `UPDATE`. Người thứ hai chờ khoá hàng ở chính câu đó, rồi nhận 0 dòng.
2. Không đổi: `Save` và dòng kiểm toán cùng một giao dịch (`audit.Do`).
3. Có. `compile` gắn lỗi vào `Rule.Broken` của riêng luật đó; lần chạy của nó ghi lỗi `query-error` và hẹn lại sau một phút.
4. Theo LLD 09 mục 3.2, chế độ `alert` chỉ cảnh báo cho cửa sổ kết thúc sau `mode_since` (ticket 30 mới đọc cột này). Luật gieo từ tệp đã canh từ trước khi có bảng; đặt `mode_since` là lúc nâng cấp thì những cửa sổ trước đó bị coi là "trước khi bật" và không kêu nữa.

</details>
