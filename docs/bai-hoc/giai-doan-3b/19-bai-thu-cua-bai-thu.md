# Bài 19: Bài thử của bài thử

## 1. Ticket này làm gì

Mẫu của luật giờ viết được bằng **dòng log thô**: dòng đó đi qua parser thật rồi mới tới bộ lọc. Và CI có thêm một bước cố ý làm hỏng parser để biết mẫu có đang kiểm gì không (F-21).

Vì sao cần. Mẫu kiểu cũ là sự kiện đã chuẩn hoá viết tay:

```yaml
- match: {class_uid: 3002, status_id: 2, src_endpoint.ip: 45.9.1.2}
```

Sửa parser `sshd` cho nó không đọc ra địa chỉ nữa thì mẫu này vẫn xanh: nó không hề đi qua parser. Luật câm, CI xanh.

Đầu ra dưới đây là lúc ticket 19, khi kho có ba luật; [bài 20](20-viet-luat-it-keu-nham.md) thêm 12 luật.

```bash
make rules-check
# RULE                 MATCH  NO_MATCH
# do-mat-khau-siem-go  2/2    2/2
# do-mat-khau          3/3    2/2
# thu-duong-di         2/2    2/2
# samples: 13 passed, 0 failed
# ok   github.com/duongbui234/siem-go/internal/rulesample
```

## 2. Đi theo một đầu vào

Mẫu đầu của `do-mat-khau.yaml`:

```yaml
- match: {parser: sshd, raw: "<86>Dec  3 10:11:12 web-01 sshd[1022]: Failed password for root from 45.9.1.2 port 51234 ssh2"}
```

`sample` (`internal/detect/samples.go`) đọc mục thành bảng tên → chữ, thấy có khoá `raw` nên coi là dòng thô:

```go
event := {"parser": "sshd", "raw": "<86>Dec  3 …"}
if _, isRaw := event["raw"]; !isRaw { … }        // có raw → không vào nhánh này
raw = &RawSample{Parser: "sshd", Line: "<86>…"}   // SourceID rỗng
```

`runRaw` gọi `rulesample.Run(raw)`:

```go
tried, err := normalize.TrialShipped(ctx, "sshd", "sample", time.UTC, sampleNow, lines) // đúng đường normalizer chạy
ev := tried[0].Event      // class_uid=3002, status_id=2, src_ip=45.9.1.2, user=root, parse_error=""
match.EventRow(row, ev)   // thành dòng như kho đưa lên: row.Values[FieldSrcIP] = "45.9.1.2"
```

Về lại `detect`:

```go
verdict(r.Plan.MatchRow(row), true, …)    // bộ lọc class_uid=3002 status_id=2 → true, mục nói match → đạt
for _, name := range r.Carried() {        // ["src_endpoint.ip"]: khoá gom, thực thể, requires
	if row.Value(name) == "" { … }         // có địa chỉ → đạt
}
```

**Phá parser.** `unnoticed` (`internal/rulesample/rules_test.go`) lấy `r.ParserFields()` = `[class_uid, src_endpoint.ip, status_id]` và với từng trường, bọc `Run` thành một hàm quên đúng trường đó:

```go
broken := func(s detect.RawSample) (*query.Row, error) {
	row, err := run(s)                 // row có src_endpoint.ip = "45.9.1.2"
	…
	return row.Without(field), nil     // field = "src_endpoint.ip" → bản chép không còn địa chỉ
}
```

Chạy lại mọi mẫu với `broken`. Bộ lọc vẫn khớp (nó không nhắc tới địa chỉ!), nhưng vòng `Carried` thấy thiếu `src_endpoint.ip` → mẫu đỏ → trường này **có người canh**. Trường nào bỏ đi mà mọi mẫu vẫn xanh thì bài thử đỏ và nêu tên nó.

## 3. Khái niệm Go mới

**Kiểu hàm làm chỗ cắm.** `detect` không được import `normalize` (depguard). Thay vì khai interface một phương thức, nó khai một kiểu hàm:

```go
type RunRaw func(RawSample) (*query.Row, error)
```

`rulesample.Run` là một hàm thường có đúng chữ ký đó, nên đưa thẳng vào: `detect.Check(rulesample.Run)`. Bài thử đưa hàm giả viết tại chỗ. Trong NestJS đây là chỗ bạn khai một token và `@Inject` một provider; ở Go chỉ là một tham số.

**Hàm bọc hàm.** `broken` ở trên nhớ `run` và `field` của vòng lặp (closure) và có cùng chữ ký, nên `RunSamples` không biết mình đang chạy trên parser hỏng. Giống decorator, nhưng không có cú pháp riêng.

**Mảng chép theo giá trị.** `Without` viết:

```go
out := &Row{Time: r.Time, Values: r.Values}
out.Values[f] = ""
```

`Values` là `[NumFields]string`, một **mảng** (độ dài nằm trong kiểu), không phải slice. Gán nó là chép cả mảng, nên sửa `out` không đụng `r`. Với slice (`[]string`) hai bên sẽ dùng chung bộ nhớ. TypeScript không có cái nào giống mảng này: `const b = a` luôn là chung một mảng.

## 4. Vì sao không làm cách khác

- **Cho `detect` import thẳng `normalize`.** Đổi chiều phụ thuộc đã chốt, và tệ hơn: `jobs` đọc luật qua `Parse`, nên một bản parser mới làm mẫu cũ trượt sẽ làm tắt một luật đang canh. Nên `Parse` chỉ kiểm **dạng** của dòng thô; chạy nó là việc của `rule validate`, lúc lưu trên web, và CI.
- **Phá bằng cách sửa tệp parser.** Phải giữ một bản hỏng cho từng trường của từng parser. Bỏ trường ở dòng kết quả cho cùng tín hiệu (parser không đọc ra nó) mà không tệp nào phải giữ.
- **Chỉ kiểm "bộ lọc khớp".** Trường nằm ở `stats … by` không có trong bộ lọc, nên mất nó không mẫu nào đỏ. Vì vậy mẫu `match` còn đòi đủ `Carried`.
- **Cho mẫu `no_match` không đọc được thì vẫn đạt.** Dòng rác không bao giờ khớp `class_uid=3002`, nên mẫu như vậy đạt mãi mà không chứng minh gì. Vì vậy dòng parser không đọc ra gì (`parse_error` khác rỗng và không trường nào) là trượt.

## 5. Thử làm hỏng

Cả ba đã chạy thật trên `content/parsers/sshd.yaml` rồi trả tệp về:

| Sửa parser | `make rules-check` | Vì sao |
|---|---|---|
| Xoá mọi dòng `src_endpoint.ip` | Đỏ 7 mẫu ở ba luật, như `the event that parser "sshd" makes from this line has no src_endpoint.ip` | Trường luật cần |
| Đổi `Accepted\|Failed` thành `Accepted\|Failed_` | Đỏ đúng một mẫu của `do-mat-khau` (dòng đăng nhập bằng `publickey`) | Các mẫu `password` khác vẫn xanh vì còn ca `hong-ten-co-dau-cach` đọc được chúng |
| Xoá mọi dòng `user.name` | Đỏ 4 mẫu của `do-nhieu-tai-khoan` và `dang-nhap-duoc-sau-nhieu-lan-hong` | Hai luật này cần tên tài khoản. Trước ticket 20 phép phá này **xanh** vì chưa luật nào cần nó |

Bài học của dòng cuối: `rules-check` canh những gì **luật** cần, không canh cả parser. Trường chưa luật nào dùng thì chỉ bài golden của parser (`go test ./internal/normalize/`) canh. Dòng giữa nói vì sao một luật nên có mẫu của nhiều dạng dòng.

Tự thử: thêm `NOT user.name=root` vào câu của `do-mat-khau` (tăng `version`), chạy `make rules-check`. Trường nào chưa được canh, và phải thêm mẫu gì?

## 6. Tự kiểm

<details><summary>Vì sao mẫu <code>match</code> đòi <code>src_endpoint.ip</code> dù bộ lọc không nhắc tới nó?</summary>

Nó là khoá gom và thực thể. Sự kiện thiếu nó vẫn qua bộ lọc nhưng không được đếm vào địa chỉ nào, nên không bao giờ ra cảnh báo đúng.
</details>

<details><summary>Parser mới làm một mẫu trượt. <code>jobs</code> có ngừng chạy luật đó không?</summary>

Không. `jobs` đọc luật từ bảng mà không chạy mẫu. CI và `rule validate` mới đỏ.
</details>

<details><summary>Trong bài tự thử ở mục 5, mẫu nào làm <code>user.name</code> được canh?</summary>

Một mẫu `no_match` là đăng nhập hỏng của `root`. Khi parser mất `user.name`, `NOT user.name=root` thành đúng, mẫu đó khớp và đỏ.
</details>
