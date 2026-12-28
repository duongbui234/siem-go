# Bài 19. Bảng hàm: kiểm lúc biên dịch, giá trị thiếu lan ra, và test đọc tài liệu

> **Đã đổi khi soát đợt 2 (28/12/2026):** vòng lặp ở mục 4 vẫn dựng trọn mẫu thay của **một** chỗ khớp trước khi kịp cắt, nên mẫu `$0$0$0…` cấp phát 880 MB cho một câu. Nay mẫu được cắt thành mảnh, mỗi mảnh nhắc một nhóm; và giá trị cắt ra từ chuỗi dài được chép riêng để không ghim cả dòng log.

## 1. Ticket này làm gì

Câu tìm giờ có `eval` và 31 hàm, gọi được trong `eval` và trong `where` ([LLD 08](../../thiet-ke/08-tim-kiem.md) mục 3.6). Mã mới: `internal/query/{value,funcs,exprparse,pipeline}.go`, trang `/help/query`.

Chạy thật ngày 28/12/2026, bốn sự kiện từ địa chỉ `10.0.0.x` nhận lúc 00:0x UTC, múi giờ bản cài `Asia/Ho_Chi_Minh`:

```console
$ siemctl query -from -15m '* | eval gio=hour(time) | where is_private_ip(src_endpoint.ip) | stats count() by gio'
gio	count
7	4
đường tính: go

$ siemctl query -from -15m '* | eval a=len()'
siemctl: at byte 11: len takes 1 argument (len(s))
  * | eval a=len()
             ^
```

`gio` là 7 chứ không phải 0: `hour()` tính theo múi giờ của bản cài (ADR-0048).

## 2. Đi theo một đầu vào

```text
* | eval p=tonumber(src_endpoint.port), muc=if(p>1000, "cao", "thap") | where muc="cao" | stats count() as n by muc
```

**Đọc câu.** Trước `eval`, mẩu được tách theo luật của bộ lọc. Sau `eval`, `lexExpr` tách theo luật của biểu thức: `p>1000` là ba mẩu, `"cao"` là chuỗi, `p` là tên cột. Vì hai luật khác nhau, `parser` không cắt sẵn cả câu nữa mà cắt từng mẩu khi cần (`at`, `seek`).

```go
p.command(plan)                  // "eval" → evalCommand
  newExprParser(p, p.pos)        // đọc tiếp từ byte ngay sau chữ "eval"
  e.expression()                 // Call{tonumber, [Ref{src_endpoint.port}]}
  p.defineColumn("p")            // cột mới: Extra = ["p"], ô Field 64
  e.expression()                 // Call{if, [Cmp{>, Ref{64}, Lit{1000}}, Lit{"cao"}, Lit{"thap"}]}
  p.defineColumn("muc")          // Extra = ["p", "muc"], ô Field 65
  p.seek(e.tok.pos)              // gặp "|": trả chỗ đọc về cho bộ lọc
p.command(plan)                  // "where": đứng sau eval nên KHÔNG gộp vào Filter
p.command(plan)                  // "stats … by muc": by là ô 65; từ đây chỉ còn cột muc, n
// Plan: Filter nil, Pre [*Eval, *Where], Stats{n, By [65]}
```

**Chạy** (`run.go`). `Pre` khác rỗng nên kho không được gom hộ (`pushable`), và `fieldsOf` đi cả vào biểu thức để hỏi kho đúng cột `src_port`. Ba dòng đi qua `apply`:

```go
// cổng 4003:  p = "4003"  muc = "cao"   → where đúng → vào nhóm "cao"
// cổng 22:    p = "22"    muc = "thap"  → where sai  → bỏ
// không cổng: p = ""      muc = "thap"  → where sai  → bỏ
// Kết quả:  muc  n
//           cao  1
```

Dòng thứ ba đáng xem kỹ. Thiếu cổng thì `tonumber` ra `""` chứ không ra `0`, và `""  >  1000` là **sai**, nên `if` đi nhánh sau. "Không lớn hơn 1000" không có nghĩa là "nhỏ". Muốn tách ra thì viết `case(isnull(p), "không rõ", p>1000, "cao", "thap")`.

Một giá trị luôn là chuỗi và thiếu là `""`, đúng như trường của sự kiện. Vì vậy chuỗi rỗng và thiếu là một, ở bộ lọc cũng như trong biểu thức; thứ phải giữ khác nhau là thiếu và số 0.

**Lỗi bắt lúc biên dịch.** Mỗi hàm là một dòng của bảng `functions`:

```go
{name: "substr", sig: "substr(s, từ[, dài])", min: 2, max: 3, check: numbers(1, 2), eval: …}
```

`exprParser.call` tra tên, đếm tham số, rồi gọi `check`. `check` chỉ xét được **hằng** (kiểu của một trường chỉ biết lúc chạy), và dựng sẵn thứ tốn công: regex của `match`, dải của `cidr_match`.

```text
* | eval a=substr("x", "y")   → byte 23: substr: expected a number here
* | where len(user.name)      → byte 10: len() is not a condition: compare it with a value
* | eval a="x" * 2            → byte 15: * needs numbers (to join text, use concat(a, b))
```

## 3. Khái niệm Go mới, so với TypeScript/NestJS

**Bảng hàm là một slice các struct chứa closure.** Trong TS bạn sẽ viết `const functions: Record<string, {min, max, eval}>`. Go cũng làm được với `map`, nhưng ở đây dùng slice vì thứ tự khai là thứ tự đọc, và 31 phần tử tra tuần tự một lần lúc biên dịch câu thì không đáng một map. Một hàm dùng lại cho nhiều hàm: `numbers(1, 2)` **trả về** một hàm kiểm, giống factory trả closure.

**Interface đóng làm cây cú pháp.** `Node` có một phương thức không xuất `node()`, nên chỉ gói `query` tạo được loại nút. Đây là cách Go làm union phân biệt. Cái giá đã nói ở [bài 18](18-re2-va-netip.md): type switch không được kiểm đủ nhánh. Bù lại có `walkExpr` và `walkNode`: những chỗ cần "câu này đọc gì" (`fieldsOf`, `UsesClock`) đi chung một bộ duyệt, nên thêm loại nút thì sửa một chỗ.

**Đệ quy xuống theo độ buộc.** Mỗi mức ưu tiên là một phương thức gọi mức chặt hơn: `expression` (OR) → `and` → `not` → `comparison` → `sum` → `product` → `unary` → `primary`. `writeNode` in ngược lại và chỉ thêm ngoặc khi nút con buộc lỏng hơn chỗ nó đứng. `FuzzRoundTrip` kiểm hai chiều đó khớp nhau.

**Bản sao thay vì sửa.** `Plan.At(now, zone)` trả `*Plan` mới:

```go
out := *p        // chép cả struct; các slice bên trong vẫn trỏ cùng mảng, và không ai sửa chúng
out.clock = …
return &out
```

Một `Plan` của luật được chạy đồng thời; gán thẳng giờ vào nó là data race. Trong NestJS tương đương là không nhét state theo request vào một service singleton.

**Test đọc tài liệu.** `TestQueryDocs_MatchCode` mở `docs/thiet-ke/08-tim-kiem.md`, lấy tên hàm ở cột đầu bảng mục 3.6 bằng regexp, và so với `query.Functions()`. Đường dẫn tương đối chạy được vì `go test` luôn đặt thư mục làm việc ở thư mục của gói. Thêm hàm mà quên tài liệu thì đỏ. Trang `/help/query` cũng dựng từ đúng bảng đó.

## 4. Vì sao không làm cách khác

- **Kiểm kiểu lúc chạy:** câu `substr(x, "y")` sẽ ra một cột rỗng trên mọi dòng, và người trực tưởng là không có dữ liệu.
- **Giá trị có kiểu (số, chuỗi, null):** đúng hơn về lý thuyết, nhưng trường của sự kiện đã là chuỗi ở bộ tính (ADR-0017). Hai hệ kiểu trong một ngôn ngữ là hai bộ quy tắc ép kiểu phải giữ khớp với ClickHouse.
- **Cho vế phải của phép so trong `where` là trường:** `user.name=root` trong bộ lọc là chữ `root`. Đổi nghĩa sau `| where` là cái bẫy. So hai trường thì `eval x=a=b | where x="true"`.
- **Cho hàm đứng trong bộ lọc (trước `|`):** `len(x)` ở đó hôm qua nghĩa là tìm hai từ. Giờ nó là lỗi có gợi ý, không lặng lẽ đổi nghĩa.
- **Cho luật dùng `eval` ngay:** bộ chạy luật tính cửa sổ bị chạm bằng bộ lọc đẩy xuống kho. Một lệnh chen giữa làm phép tính đó sai mà không ai biết, nên từ chối lúc nạp luật.
- **`regexp.ReplaceAllString` cho `regex_replace`:** nó dựng hết kết quả rồi mới cắt được. Một dòng 64 KiB thay mỗi byte bằng 8 KiB là nửa GB; vòng lặp tự viết dừng khi đã quá trần.

## 5. Thử phá

Mỗi dòng đã làm thật rồi khôi phục:

| Sửa | Test đỏ |
|---|---|
| Bỏ `row.env = e` trong `scan` | `TestEval_ClockAndZone_ADR0048`, `TestEval_LongStrings_INV10` |
| Ghi `seen[id]` sau khi chạy lệnh thay vì trước | `TestRun_EvalList_NewestCopyDecides` |
| Cho kho gom khi có `eval` | `TestRun_EvalStats_INV08/cột_tạo_trước_stats_rồi_tạo_lại_sau` |
| Cột do câu tạo xếp theo chữ | `TestRun_EvalStats_INV08/cổng_9_đứng_trước_cổng_10` |
| `fieldsOf` không đi vào biểu thức | `TestRun_EvalList` |
| In `-(5)` thành `-5` | `FuzzRoundTrip` (hạt giống) |
| In bộ lọc có hàm không qua `where` | `FuzzRoundTrip` (hạt giống) |
| Bỏ chặn `where cột` đứng một mình | `TestCompile_EvalErrors/cột_đứng_một_mình` |
| Luật nhận `eval` | `TestRuleFile_BadValue` (hai ca) |
| `substr` cắt theo byte | `TestEval_Functions` (bốn ca `substr`), `TestEval_LongStrings_INV10` |
| Cắt 8 KiB giữa ký tự | `TestEval_LongStrings_INV10/cắt_ở_ranh_giới_ký_tự` |

## 6. Tự kiểm

1. `* | eval x=1/0 | where isnull(x)` trả dòng nào?
2. `where len(user.name)>4` có làm câu gom chạy ở ClickHouse không?
3. Vì sao `now()` là lúc đặt câu chứ không phải lúc chạy?
4. `* | eval n=1 | stats count() as n` có lỗi không?
5. Vì sao `if` không báo lỗi khi điều kiện là chuỗi `"yes"`?

<details><summary>Đáp án</summary>

1. Mọi dòng: chia cho 0 ra thiếu, không ra lỗi và không ra vô cùng.
2. Không. Nó được gộp vào `Filter`, bộ dịch SQL không biết `*Test` nên trả "không đẩy được", và `condition` báo không đúng hẳn, nên kho không gom.
3. Câu chạy nền có thể chạy lại ở bản khác. Lấy giờ lúc đặt thì mọi lần chạy ra cùng kết quả, và cùng mốc với `earliest=-15m`.
4. Không. `stats` bỏ mọi cột cũ, chỉ còn các trường `by` và cột đếm; `n` của `eval` không còn.
5. Điều kiện chỉ đúng khi giá trị là `"true"`. Giá trị đến từ log, nên một dòng lạ không được làm cả câu hỏng.

</details>
