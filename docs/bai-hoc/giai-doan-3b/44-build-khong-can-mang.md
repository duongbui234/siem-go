# Bài 44: Ghim dữ liệu của người khác vào repo, dịch lúc chạy

## Ticket này làm gì

Bộ dịch của [bài 43](43-kieu-tong-cho-cay.md) nhận một luật. Ticket này cho nó ăn cả kho SigmaHQ: bản `r2026-07-01` được nén lại thành `content/sigma/rules.zip` (khoảng 3,6 MB), đóng vào binary bằng `//go:embed`, và dịch trong bộ nhớ khi có người cần. Build không cần mạng, và không có tệp sinh ra nào để lệch.

```bash
make content-report   # dịch được 2832 trên 2928 luật thuộc loại log đã có parser (96.7%)
make sigma-verify     # tải mẫu thật của SigmaHQ (~13 MB); 447 trên 450 luật có mẫu đã kêu
```

Đọc [`catalog.go`](../../../internal/sigma/catalog.go) từ `Load`, rồi [`sigma-pin.sh`](../../../scripts/sigma-pin.sh).

## Đi theo một đầu vào

Một mục của zip: `rules/windows/process_creation/proc_creation_win_certutil_download.yml`.

```go
// Load: đọc cả zip vào bộ nhớ, trần 16 MiB
data, err := readCapped(fsys, rulesFile, maxZipBytes)               // ≈ 3,6 MB → qua
archive, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
// len(archive.File) = 3750 (3749 luật và LICENSE) → dưới trần 10.000
slices.SortFunc(files, …)                                           // theo tên
for _, f := range files {
	if !isRule(f.Name) {                                            // "LICENSE" dừng ở đây; tệp của ta đi tiếp
		continue
	}
	e := c.translateFile(f, sources)
```

Trong `translateFile`:

```go
rc, err := f.Open()
doc, err := io.ReadAll(io.LimitReader(rc, maxRuleBytes+1))  // vài KB; nhánh too_large không chạy
reference := c.reference(f.Name)
// https://github.com/SigmaHQ/sigma/blob/552f3fee…/rules/windows/process_creation/proc_creation_win_certutil_download.yml
rule, from, err := translate(doc, sources, reference)       // đúng bộ dịch của bài 43, thêm liên kết
// from = product=windows category=process_creation  →  e.Known = true: luật này vào mẫu số của ngưỡng 80%
```

`e.Rule.YAML` là thứ người dùng sẽ nhận (rút bớt):

```yaml
id: sigma-19b08b1c-861d-4e75-a1ef-ea0c1baf202b
name: Suspicious Download Via Certutil.EXE
author: Florian Roth (Nextron Systems), Jonhnathan Ribeiro, oscd.community, Nasreddine Bencherchali (Nextron Systems)
license: DRL-1.1
reference: https://github.com/SigmaHQ/sigma/blob/552f3fee…/proc_creation_win_certutil_download.yml
mode: draft
kind: realtime
query: class_uid=1007 AND unmapped.EventID IN (1, 4688) AND (unmapped.Image ENDSWITH "\\certutil.exe" OR …) …
```

`author`, `reference`, `license` là phần giấy phép DRL 1.1 bắt giữ. Chúng nằm **trong tệp luật**, nên luật đi đâu (vào bảng, xuất ra, sửa) thì ghi công đi theo đó. Liên kết trỏ vào commit, không vào thẻ hay nhánh: SigmaHQ sửa luật thì liên kết vẫn mở đúng bản mà ta đã dịch.

Cuối `translateFile` có hai đường:

- dịch được: `c.byID[id] = vị trí`, và `verified.yaml` có mã này nên `c.Verified(id)` là `true`;
- không dịch được: `e.Skip` mang một mã lý do, và vòng lặp **đi tiếp**. Một tệp hỏng không làm hỏng kho.

`Report()` chỉ đếm lại `c.entries`, nên `dịch + bỏ = tổng` đúng theo cách dựng: mỗi tệp luật thành đúng một `Entry`, và mỗi `Entry` rơi vào đúng một trong hai nhánh.

## Khái niệm Go mới

### `archive/zip` cần `io.ReaderAt`

`zip.NewReader` không nhận `io.Reader`:

```go
func NewReader(r io.ReaderAt, size int64) (*Reader, error)
```

Mục lục của zip nằm ở **cuối** tệp, nên bộ đọc phải nhảy tới được vị trí bất kỳ. `bytes.NewReader(data)` thoả `io.ReaderAt` ([bài 2/14](../giai-doan-2/14-io-readseeker.md)), nên không phải giải ra đĩa. Với TypeScript, việc này giống đưa cả `Buffer` cho thư viện zip thay vì một stream.

Cỡ ghi trong mục lục là do người tạo zip viết, có thể nói dối (zip bomb: vài KB nén nở thành hàng GB). Vì vậy mã không xem `f.UncompressedSize64` mà đặt `io.LimitReader` quanh luồng giải nén, đúng kiểu "trần cộng một" của [bài 3A/54](../giai-doan-3a/54-tran-cong-mot.md): đọc được nhiều hơn trần thì biết là quá.

### `fs.FS` làm cửa thử

`Load` nhận `fs.FS`, không nhận đường dẫn hay `embed.FS`. Test đưa vào một `fstest.MapFS` (map từ tên tới byte) chứa một zip tự dựng bằng `zip.Writer`:

```go
return fstest.MapFS{
	"sigma/rules.zip":     {Data: buf.Bytes()},
	"sigma/pin.yaml":      {Data: []byte("repository: https://example.org/s\nrelease: r1\ncommit: abc\n")},
	"sigma/verified.yaml": {Data: []byte("license: MIT\nrules: []\n")},
}
```

Nhờ đó thử được zip hỏng, zip quá 16 MiB, 10.001 mục, mã trùng, mà không cần tệp nào trên đĩa. Ở NestJS bạn sẽ mock `fs`; ở Go, nhận một interface nhỏ là đủ.

### `sync.OnceValues`

Bản hai giá trị của `sync.OnceValue` ([bài 06](06-do-de-doi.md)): bọc một hàm trả `(*Catalog, error)` để nó chạy đúng một lần, kể cả khi nhiều goroutine gọi cùng lúc; mọi lần sau trả lại đúng hai giá trị đó.

```go
var shipped = sync.OnceValues(func() (*sigma.Catalog, error) { … sigma.Load(content.Sigma, sources) })
```

Ở đây là trong test (dịch cả kho tốn cỡ một giây, không test nào nên trả lại cái giá đó). Ticket 45 dùng cùng cách cho `api`. Bẫy: **lỗi cũng được nhớ**, không có lần thử lại. Với kho nằm trong binary thì đúng, vì lần sau đọc đúng byte đó.

### Duyệt map theo thứ tự

Go cố ý xáo thứ tự duyệt map. Muốn báo cáo in ra như nhau mỗi lần chạy thì xếp khoá trước:

```go
for _, name := range slices.Sorted(maps.Keys(sources)) {
```

`maps.Keys` trả một iterator ([bài 1/16](../giai-doan-1/16-iter-seq2-va-bo-tinh.md)), `slices.Sorted` gom nó thành slice đã xếp. Ngay sau đó `slices.SortStableFunc` xếp lại theo số luật; bản "stable" giữ thứ tự chữ cái cho các loại bằng số nhau.

## Ghim: build ra đúng từng byte

`rules.zip` không tải lúc build. Người lên bản mới chạy `make sigma-pin`:

1. tải zip của thẻ, **so SHA-256 với `pin.yaml` trước khi giải**;
2. giải vào thư mục tạm riêng, chỉ lấy tệp thường (liên kết mềm bị bỏ);
3. xếp tên theo byte, đặt mọi giờ về 1980-01-01, quyền 0644, nén bằng `zip -X -D`.

Bước 3 làm cho hai lần chạy, ở hai máy, ra cùng một tệp. Không có nó thì mỗi lần dựng lại là một khối 3,6 MB khác trong Git dù nội dung không đổi. `TestSigma_Pin` so SHA-256 của tệp trong repo với `zip_sha256`, nên đổi zip mà quên khai thì đỏ.

Bộ mẫu thật **không** vào repo vì giấy phép của mẫu chưa ghi rõ. `make sigma-verify` (một job CI) tải nó, chạy, rồi chỉ giữ lại **mã những luật đã kêu** ở `verified.yaml`. File test đó có `//go:build sigmaverify` ([bài 04](../giai-doan-0/04-chay-ca-chuong-trinh-trong-test.md)), nên `go test ./...` thường ngày không cần mạng.

## Vì sao không làm cách khác

- **Dịch lúc build, ghi 2.832 tệp YAML vào repo.** Đọc được diff bản dịch. Đổi lại mỗi lần sửa bộ dịch là một commit hàng nghìn tệp, và phải có thêm một phép kiểm "tệp đã sinh còn khớp mã không". Dịch lúc chạy thì không có gì để lệch; cái mất là không xem được diff (LLD 13 mục 12).
- **Tải kho lúc chạy.** Luật mới hơn. Đổi lại bản cài phụ thuộc GitHub lúc chạy, và nội dung chưa ai thử đi thẳng vào sản phẩm.
- **Nâng trần 64 KiB cho một tệp 295 KB** (`driver_load_win_vuln_drivers.yml`, hàng nghìn mã băm). Trần đó che cả luật người dùng tự nhập. Ticket chọn bỏ riêng tệp ấy, ghi lý do `too_large` và một dòng nợ.

## Thử phá

Ba phép đã chạy thật, rồi khôi phục. Lệnh: `go test ./internal/sigma/`.

1. Xoá nhánh `case len(doc) > maxRuleBytes:` trong `translateFile`. Tệp to vẫn bị bỏ, vì `readRule` cũng có trần, nhưng lý do thành `unreadable`: `TestSigma_OversizedEntrySkipped` và `TestSigma_LoadBadFiles` đỏ. Trần hai lớp giữ an toàn; mã lý do đúng mới giữ báo cáo đúng.
2. Trong `reference`, đổi `c.pin.Commit` thành `c.pin.Release`. Mọi thứ vẫn dịch, liên kết vẫn mở được. `TestSigma_Attribution` đỏ ở từng luật.
3. Thêm `- sigma-ffffffff-ffff-ffff-ffff-ffffffffffff` vào cuối `verified.yaml`. `TestSigma_VerifiedList` đỏ: `verified.yaml names … which is not a rule of the catalog`. Danh sách này mở cổng rời nháp, nên nó không được chứa mã lạ.

## Tự kiểm

1. Vì sao `zip.NewReader` cần cỡ của tệp, còn `gzip.NewReader` thì không?
2. Một luật có hai tệp cùng `id`. Tệp nào vào kho, và vì sao `Load` xếp danh sách tệp trước khi duyệt?
3. `make content-report` in 96,7% nhưng `make sigma-verify` chỉ thử được 450 luật. Hai con số trả lời hai câu hỏi nào?
4. Vì sao `verified.yaml` mang giấy phép MIT mà `rules.zip` mang DRL-1.1?

<details>
<summary>Đáp án</summary>

1. Zip để mục lục ở cuối tệp, phải biết cuối ở đâu. Gzip là một luồng nén đọc từ đầu tới hết.
2. Tệp đứng trước theo tên; tệp sau nhận `duplicate_id`. Xếp trước để tệp thắng không đổi theo thứ tự ai đó nén.
3. 96,7% là "bộ dịch viết được câu truy vấn". 447/450 là "câu đó kêu trên sự kiện thật". Phần lớn luật chưa có mẫu nên chưa được trả lời câu thứ hai.
4. `rules.zip` là tác phẩm của người khác, giữ giấy phép của họ. `verified.yaml` là kết quả đo của dự án: một danh sách mã, không chép nội dung luật hay mẫu.

</details>
