# Bài 30: Thêm một lệnh vào ngôn ngữ truy vấn: cú pháp, bộ tính, bộ kiểm

## 1. Ticket này làm gì

Bảng tra nạp ở [ticket 29](29-tra-dai-dia-chi.md) chưa câu nào đọc được. Ticket này thêm hai lệnh:

```bash
siemctl lookup load ip_xau ds.csv -kind ip
siemctl query -from -1h 'class_uid=3002 | lookup ip_xau src_endpoint.ip as xau | where xau.nguon=*'
siemctl query '| inputlookup ip_xau'
```

Luật tức thời cũng dùng được `lookup`. Kết quả, tín hiệu và sự kiện phát hiện ghi lại đã đọc **bản** nào của bảng. Phần khó không nằm ở phép tra mà ở đường đi: bảng đổi lúc tiến trình đang chạy, và có năm nơi chạy một câu.

## 2. Đi theo một đầu vào

Câu:

```text
* | lookup ip_xau src_endpoint.ip as x | where x.nguon=* | table src_endpoint.ip, x.nguon
```

Bảng `ip_xau` đang ở bản 8, cột `ip, nguon, diem`, có `45.0.0.0/8,rong,1` và `45.9.1.0/24,hep,9`.

**Bước 1, biên dịch** (`query.Compile`, tệp `lookup.go`). Lúc này không có bảng nào trong tay.

```go
s := &Lookup{Table: "ip_xau", Source: f, As: "x"} // f là src_endpoint.ip
p.lookups = append(p.lookups, s)
// đọc tới "where x.nguon=*": x.nguon chưa là cột nào → tableColumn
//   "x.nguon" có dấu chấm, "x" là tên của một lookup → cấp ô mới, nhớ vào lookup đó:
//   plan.Extra = ["x.nguon"], s.Cols = [{Name: "nguon", Field: <ô 0>}]
// finishTables: plan.unbound = true
```

Câu biên dịch xong mà **chưa chạy được**: `p.TableNames()` là `[ip_xau]`, `p.TableUses()` rỗng, và `query.Run` trả `query: the lookup tables of this query are not bound`. Cột `x.tuoi` không có thật cũng qua được bước này, vì chưa ai biết bảng có cột gì.

**Bước 2, gắn** (`Plan.Bind`).

```go
out := *p                                    // chép struct: các slice bên trong VẪN chung mảng
out.Pre = slices.Clone(p.Pre)                // … nên chép từng slice sẽ ghi vào
bound := *l                                  // chép lệnh lookup
r.data, r.Cols = data, slices.Clone(r.Cols)  // p không đổi một byte nào
// "nguon" là cột số 1 của bảng → r.index = [1]
out.unbound = false
// b.TableUses() = [{ip_xau 8}]
// gắn câu có "x.tuoi": lookup table "ip_xau" has no column "tuoi" (its columns are ip, nguon, diem)
```

Câu này kết thúc bằng `table`, nên không thêm cột nào. Bỏ `table` đi thì `Bind` thêm `x.ip` và `x.diem` vào cuối bảng kết quả.

**Bước 3, chạy.** Với dòng có `src_endpoint.ip = 45.9.1.2`:

```go
cells := l.find(r)          // dải hẹp nhất: ["45.9.1.0/24", "hep", "9"]
v := ""                     // ô rỗng là "thiếu trường"
if cells != nil {           // có khớp → vào nhánh này
	v = cells[l.index[i]]   // index[0] = 1 → "hep"
}
r.set(c.Field, v)           // ô của x.nguon = "hep"
```

Địa chỉ `9.9.9.9` không khớp: `cells` là nil, `x.nguon` thiếu, `where x.nguon=*` loại dòng đó. Kết quả:

```text
[src_endpoint.ip x.nguon]  [[45.200.0.1 rong] [45.9.1.2 hep]]
```

**Ai gọi `Bind`, lấy bảng ở đâu:**

```text
matcher   bản chụp "lookups" (giữ cả trên đĩa)  → bindRules, ở ranh giới lô
jobs      chỉ tên cột (lookupShapes)             → gắn thử; không được thì luật "hỏng"
api       lookup.Cache                           → lúc đặt câu (báo lỗi ngay) và lúc chạy
```

`query` không import `lookup`. Nó khai `Tables` và `LookupTable`, còn `internal/app/lookups.go` là chỗ duy nhất biết cả hai.

**Chuyện hỏng thì sao.** Nạp lại `ip_xau` mà thiếu cột `nguon`: `matcher` bỏ riêng luật đó, `jobs` ghi `query-error` rồi báo sự cố. Nạp lại đủ cột thì `keepState` (tệp `detect/check.go`) làm trong **một** câu SQL: quãng từ mốc tới giờ thành khoảng hở `rule_broken`, xoá lỗi, dời mốc. Thiếu bước đó thì một bảng hỏng rồi sửa trong năm phút không để lại dấu gì, dù các sự kiện trong năm phút đó chưa hề được xét.

## 3. Khái niệm Go mới

- **Chép struct là chép cạn.** `out := *p` cho một struct mới, nhưng `out.Pre` và `p.Pre` trỏ cùng một mảng: `out.Pre[0] = x` sửa luôn câu gốc. Câu gốc được nhiều goroutine dùng chung và được gắn lại mỗi khi bảng đổi, nên `Bind` chép mọi slice nó sắp ghi. Ở TypeScript, `{...plan}` mắc đúng bẫy này với mảng bên trong. Khác biệt: Go còn có `append`, có lúc ghi vào mảng chung, có lúc cấp mảng mới, tuỳ còn chỗ hay không, nên lỗi lúc hiện lúc không.
- **Nhúng struct (embedding).** `Lookup` và `TableInput` đều viết `TableRef` không tên trường. Trường và phương thức của `TableRef` dùng được thẳng: `l.Table`, `l.bind(t)`. Trông như `extends` nhưng không phải: `*Lookup` không truyền được vào chỗ đòi `*TableRef`, phải viết `&l.TableRef`, và không có phương thức ảo. `tableRefs()` dùng đúng điều đó để gom phần chung của hai lệnh. Từ Go 1.27, khi dựng giá trị cũng viết thẳng được `&Lookup{Table: "ip_xau"}`, không phải `&Lookup{TableRef: TableRef{Table: "ip_xau"}}` như trước.
- **Interface nhỏ khai ở phía dùng, thêm một lần nữa** ([bài 05 giai đoạn 1](../giai-doan-1/05-interface-o-phia-nguoi-dung.md)). `tableScanner` cài `Scanner`, nên `inputlookup` đi qua đúng đường lọc, sắp xếp và `stats` đã có: thêm một **nguồn dòng**, không thêm một bộ tính.
- **Fuzz cho một phép hai bước.** `FuzzBindRun_Lookup` đưa câu bất kỳ qua `Compile`, `Bind`, `Run`. Điều nó đòi không phải kết quả đúng mà là không panic: `l.index[i]` sai một chỗ là panic ở `matcher`, và câu thì do người dùng gõ.

## 4. Vì sao không làm cách khác

- **`Compile` nhận bảng làm tham số.** `siemctl rule validate` và trang web biên dịch câu mà không có PostgreSQL. Và `matcher` sẽ phải biên dịch lại hai nghìn luật mỗi khi một bảng đổi.
- **Câu chưa gắn vẫn chạy, coi bảng là rỗng.** Luật kiểu "đăng nhập **không** nằm trong danh sách miễn" sẽ báo động trên mọi sự kiện, còn luật "nằm trong danh sách xấu" thì im. Cả hai đều không có lỗi nào.
- **Ai tìm được sự kiện thì dùng được `lookup`.** `| eval a="10.0.0.5" | lookup dia_chi_mien a as m` là cách hỏi "địa chỉ này có được miễn không". Vì vậy hai lệnh đòi `rules.read`, và `viewer` không dùng được chúng.
- **Nhận diện bản bảng bằng số bản.** Khôi phục PostgreSQL từ bản lưu làm số 3 có thể mang nội dung khác số 3 trước đó. `bindRules`, `Cache` và `Image` so băm SHA-256.

## 5. Thử làm hỏng

Đã thử ngày 30/12/2026, mỗi lần sửa một chỗ rồi trả lại:

| Sửa | Bài đỏ |
|---|---|
| `bindRules` không đưa băm vào `identity` | `TestBindRules`: `cùng số bản, nội dung khác: identity đổi = false` |
| `find` chỉ xét phần tử đầu của trường danh sách | `TestRun_Lookup`, ca `unmapped.peers` |
| `finishTables` đặt `unbound = false` | `TestPlan_Unbound`: `MatchRow trên câu chưa gắn khớp` |
| `apply` ghi `"-"` khi không khớp | `TestRun_Lookup`, `TestMatchRow_Lookup` |
| `readsTablesAllowed` luôn trả `true` (cần lab) | `TestSearch_Lookup_T82`: `mất quyền xem luật mà vẫn mở được` |
| `keepState` không ghi khoảng hở (cần lab) | `TestRuleCheck_LookupTable_INV06`: `số khoảng hở rule_broken = 0, muốn 1` |

Một lỗi thật do bài mới bắt được: `siemctl query '| inputlookup ip_xau'` đòi `-from`, trong khi câu đọc bảng không có giờ sự kiện.

Cả đường, từ `siemctl lookup load` qua luật tức thời tới hai câu tìm ở `api`, nằm trong `TestE2E_Lookup` (cần lab):

```sh
go test -race -count=1 -tags integration -run TestE2E_Lookup ./internal/e2e
```

Bạn thử: viết một luật tức thời có `lookup may_quan_trong`, thêm khoá `tests` mà chưa thêm `test_tables`, chạy `siemctl rule validate` và đọc lỗi. Rồi thêm bảng theo [bài 19](19-bai-thu-cua-bai-thu.md) mục "Mẫu của luật tra bảng" (ADR-0060; lúc ticket 30 xong thì mẫu chưa khai được bảng).

## 6. Tự kiểm

<details><summary>Vì sao <code>Bind</code> trả câu mới thay vì sửa <code>p</code>?</summary>

`p` được giữ lại để gắn vào bản bảng sau, và goroutine khác có thể đang chạy bản đã gắn trước. Sửa tại chỗ là đua dữ liệu, và một lô có thể khớp nửa bằng bảng cũ nửa bằng bảng mới.
</details>

<details><summary>Vì sao <code>matcher</code> chờ đủ cả hai bản chụp mới đọc Kafka?</summary>

Có luật mà chưa có bảng thì luật dùng bảng bị bỏ, và những sự kiện đọc trong lúc đó không quay lại.
</details>

<details><summary>Câu tìm đã chạy xong rồi người đặt bị hạ xuống <code>viewer</code>. Chuyện gì xảy ra?</summary>

Kết quả mang ô của bảng, nên `Get`, `Page` và `Recent` coi như câu không có (`readsTablesAllowed`).
</details>

<details><summary>Vì sao lệnh <code>lookup</code> đứng trước <code>stats</code> làm câu chậm hơn?</summary>

ClickHouse chưa biết bảng, nên phải đọc từng dòng về Go rồi mới gom, trần một triệu dòng. Ticket 31 đưa phép tra xuống ClickHouse.
</details>
