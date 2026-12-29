# Bài 16: Đổi tệp khi đang có người đọc

## 1. Ticket này làm gì

Hai tệp GeoIP giờ tự được tải mỗi tháng từ DB-IP, được kiểm, rồi được dùng mà không khởi động lại. Tải tắt được (`enrich.geoip.download: false`, `siemctl install -no-geoip-download`), và `siemctl content update geoip` tải ngay khi người gõ. Tệp thiếu, hỏng hay cũ quá 60 ngày thì có chuông. Cách dùng 12 cột mới ở [bài 15](15-them-cot-khong-pha.md).

Thử đường bị chặn, không cần mạng (địa chỉ trỏ vào chính máy này, T-37):

```text
$ SIEM_STATE_DIR=/tmp/siem SIEM_ENRICH_GEOIP_URL=https://127.0.0.1:1/free go run ./cmd/siemctl content update geoip
city: failed, /tmp/siem/geoip/dbip-city-lite.mmdb is unchanged: download dbip-city-lite-2026-12.mmdb.gz: http request failed: dial tcp 127.0.0.1:1: destination is an internal address; list it in egress.allow if it is meant to be reached: 127.0.0.1
asn: failed, /tmp/siem/geoip/dbip-asn-lite.mmdb is unchanged: …
siemctl: the geoip download failed
```

Còn đủ kiểu tải hỏng thì xem bằng `go test ./internal/geoupdate/ -run TestGeoUpdate_Rejected_INV15 -v`.

## 2. Đi theo một đầu vào

Ngày 3/1/2027. Trên đĩa là bản tệp thành phố tháng 12, cạnh nó là `dbip-city-lite.mmdb.edition` ghi `2026-12`. DB-IP vừa phát hành bản tháng 1. Đây là bước "phát hành rồi" của `TestGeoUpdate_Months`.

`Updater.update` (`internal/geoupdate/geoupdate.go`):

```go
have := u.local(f)                     // tệp mở được và đúng loại → have.month = "2026-12" (đọc từ .edition)
month := now.Format(monthLayout)       // "2027-01"
if !force && have != nil && have.month >= month { // "2026-12" >= "2027-01" sai → đi tiếp, không trả Current
	// …
}
err := u.download(ctx, f, month, have)
```

`download` xin `dbip-city-lite-2027-01.mmdb.gz`. Nguồn trả 200, nên hai nhánh `404` và "không phải 200" không chạy:

```go
removeStale(f.Path, u.now())           // không có tệp tạm cũ nào → không xoá gì
err = atomicfile.WriteFrom(f.Path, 0o644, func(tmp *os.File) error {
	return u.unpack(tmp, http.MaxBytesReader(nil, resp.Body, u.limit), f.Kind, have)
})
```

`WriteFrom` tạo `dbip-city-lite.mmdb.<số ngẫu nhiên>.tmp` cùng thư mục rồi gọi hàm trên. Trong `unpack`:

```go
zr, err := gzip.NewReader(src)                        // đọc đầu gzip → đúng
n, err := io.Copy(tmp, io.LimitReader(zr, u.limit+1)) // đọc tới hết luồng, CRC khớp; n ≤ trần
r, err := mmdb.Open(tmp.Name())                       // mở chính tệp vừa ghi
// CheckType: "DBIP-City-Lite" chứa "City" → đúng
// Shrunk(meta, have.meta): số nút mới × 2 < số nút cũ? không → nil
```

Hàm trả `nil` nên `WriteFrom` `fsync` rồi đổi tên tệp tạm đè lên `dbip-city-lite.mmdb`. Sau đó `.edition` được ghi `2027-01`, và log có `geoip database downloaded`. Nếu bất kỳ bước nào ở trên trả lỗi, tệp tạm bị xoá và tệp tháng 12 còn nguyên từng byte.

Lúc này `normalizer` vẫn tra bản tháng 12 trong RAM. Trong vòng 30 giây, `Store.Watch` gọi `Reload`, và `Store.check` (`internal/enrich/store.go`):

```go
info, err := os.Stat(f.path)        // inode mới, do đổi tên
if Unchanged(f.stamp, info) {       // khác inode → sai, đọc tiếp
	return false
}
f.stamp = info                      // lấy dấu TRƯỚC khi đọc
r, err := open(f.kind, f.path)      // đọc cả tệp vào RAM, kiểm loại
switch {
// … thiếu, hỏng, co quá nửa: ba nhánh này không chạy
default:
	f.reader, f.problem, f.since = r, ProblemNone, time.Time{}
	return true
}
```

`check` trả `true`, nên `Reload` dựng `Snapshot` mới rồi `s.current.Store(...)`. Sự kiện kế tiếp: `locate` gọi `geo.Current()` một lần và tra cả IP nguồn lẫn IP đích trên bản mới. Sự kiện đang tra dở vẫn cầm bản cũ và tra xong trên bản cũ.

Với tệp thật tháng 12/2026 (tệp thành phố 119,5 MB, 14.026.094 nút), lượt tải đầu, đọc từ đĩa thay cho mạng, mất 1,8 giây; một lượt `Reload` mất 35 tới 60 ms.

## 3. Khái niệm Go mới

### Xếp các `io.Reader` chồng lên nhau

Thân trả lời đi qua bốn lớp mà không bao giờ nằm cả trong RAM:

```text
resp.Body → http.MaxBytesReader → gzip.Reader → io.LimitReader → io.Copy → tmp
            trần byte nén          giải nén        trần byte bung
```

Mỗi lớp chỉ là một kiểu có phương thức `Read`, bọc lớp trước. Node viết `pipeline(res, createGunzip(), createWriteStream(path))` và phải lo backpressure qua sự kiện; Go thì ngược lại: `io.Copy` **kéo** từng khúc từ lớp ngoài cùng, nên không đọc nhanh hơn ghi được, và lỗi của lớp nào cũng về đúng một chỗ.

Hai cái bẫy:

- `io.LimitReader` tới trần thì trả `EOF`, **không báo lỗi**: tệp quá lớn trông như một tệp ngắn. Vì vậy đọc `limit+1` byte và so `n > limit`. `http.MaxBytesReader` thì trả lỗi thật.
- gzip chỉ kiểm tổng CRC ở cuối luồng. Dừng đọc sớm thì tệp sai tổng kiểm lọt qua.

Trần byte nén cũng cần, không chỉ trần byte bung: một luồng gồm toàn gzip rỗng nối nhau bung ra 0 byte mãi mãi (ca "gzip rỗng nối mãi, không báo độ dài" trong bài thử).

### `os.SameFile` và đổi tên

`os.Stat` trả `fs.FileInfo`; `os.SameFile(a, b)` hỏi hai lần stat có cùng một inode không. Ghi bằng tệp tạm rồi đổi tên nghĩa là tệp mới luôn là inode mới, dù cùng tên, cùng cỡ. Node có `stats.ino` cho việc tương tự. `Unchanged` còn so cỡ và giờ sửa, để bắt cả người chép đè tại chỗ.

### Đổi một thứ đang có người đọc

`atomic.Pointer` đã học ở [bài 08](08-atomic-pointer.md). Cái mới là khuôn: **không sửa** bản đang dùng, dựng bản mới cạnh nó rồi đổi con trỏ. Người đọc không khoá; bản cũ không cần ai `close`, vì bộ gom rác dọn nó khi người cuối cùng buông. Vì vậy `Snapshot` mang luôn bộ nhớ đệm của nó: đổi tệp là bỏ cả đệm, không có giá trị cũ sót lại.

Trong NestJS, một luồng JS thì gán `this.db = next` là đủ. Trong Go, gán một biến thường trong khi goroutine khác đọc là data race, `go test -race` sẽ báo, và hành vi không được bảo đảm.

### `time.AddDate` chuẩn hoá ngày tràn

"Tháng trước" của 31/3 không phải `now.AddDate(0, -1, 0)`: Go ra 31/2 rồi chuẩn hoá thành 3/3, vẫn là tháng 3. `Updater.update` lấy ngày 1 của tháng rồi mới trừ. `Date.setMonth` của JavaScript tràn y như vậy.

## 4. Vì sao không làm cách khác

**`mmap` thay cho đọc cả tệp.** Đỡ được RAM của tiến trình (đo với tệp thật: khoảng 350 MB lúc thường, đỉnh 730 MB lúc đổi, TD-83). Nhưng tệp `mmap` bị ai đó cắt ngắn thì lần đọc kế tiếp nhận tín hiệu SIGBUS, và `recover` không bắt được: cả tiến trình chết, log ngừng vào chỉ vì một tệp phụ. Đó đúng là điều INV-15 cấm.

**Thư viện canh tệp (`fsnotify`) thay cho hỏi mỗi 30 giây.** Phản ứng nhanh hơn, nhưng thêm phụ thuộc, và sự kiện mất được (canh một tệp rồi nó bị đổi tên đè thì mất dấu; một số hệ tệp gắn qua mạng không báo). Hai lời `stat` mỗi 30 giây thì rẻ và không bao giờ lỡ, mà dữ liệu đổi mỗi tháng một lần.

**Cho `Updater` gọi thẳng `Store.Reload` sau khi tải.** Bớt được tối đa 30 giây, nhưng tệp còn tới bằng đường khác: người chép tay, `siemctl content update geoip` chạy ở tiến trình khác. Một đường cho mọi trường hợp thì chỉ phải thử một đường.

## 5. Thử phá

1. Trong `check`, chuyển `f.stamp = info` xuống nhánh `default` (chỉ đánh dấu tệp tốt). `TestEnrich_Shrunk_INV15` đỏ: `co quá nửa: reload failures = 2, want 1`. Tệp bị từ chối sẽ bị đọc lại cả 120 MB mỗi 30 giây, mãi mãi.
2. Trong `update`, thay dòng tính tháng trước bằng `month = now.AddDate(0, -1, 0).Format(monthLayout)`. `TestGeoUpdate_FirstDownload/lùi_một_tháng` đỏ: `Update = "city:failed: asn:failed:"`, vì bài đặt hôm nay là 31/3.
3. Trong `check`, ở nhánh `case err != nil`, thêm `f.reader = nil; return true` (tệp mới hỏng thì bỏ luôn bản cũ). `TestEnrich_TruncatedFile_INV15` đỏ (`cắt còn 949 byte, tiến trình đang chạy: "" AS29518, muốn bản cũ`), cùng `TestEnrich_Shrunk_INV15` và `TestEnrich_SwapUnderLoad_INV15`.

## 6. Tự kiểm

1. Vì sao `f.stamp = info` đứng trước `open`, không phải sau?
2. Vì sao ghi tệp tải về vào tệp tạm rồi đổi tên, không ghi thẳng vào `dbip-city-lite.mmdb`?
3. Tệp trên đĩa bị hỏng lúc đang chạy thì không mất gì cho tới khi nào?
4. Vì sao `Store.Watch` không tự tải tệp mà để một gói khác?

<details>
<summary>Đáp án</summary>

1. Tệp có thể bị thay ngay trong lúc đang đọc. Dấu lấy trước thì lượt sau thấy dấu khác và đọc lại; lấy sau thì dấu của tệp mới bị gán cho nội dung cũ, và tệp mới không bao giờ được đọc.
2. Ghi thẳng thì `Store` (ở tiến trình khác cũng vậy) có lúc đọc được nửa tệp, và lần tải hỏng giữa chừng đã phá mất bản tốt.
3. Tới khi tiến trình khởi động lại: bản trong RAM còn đó, bản trên đĩa thì không (TD-82). Chuông `geoip-broken` kêu trước đó.
4. Tải cần mạng, `egress` và cấu hình; tra thì không. Tách ra thì `normalize` nhập `enrich` mà không kéo theo đường nào ra Internet, và depguard giữ điều đó.

</details>
