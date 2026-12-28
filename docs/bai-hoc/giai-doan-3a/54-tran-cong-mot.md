# Bài 54: Trần cộng một, và giữ chỗ trước khi giải nén

## 1. Ticket này làm gì

Cửa HTTP nhận thân nén gzip. Trước ticket này, `Content-Encoding: gzip` bị trả 415 vì một tệp nén vài MB có thể bung ra vài GB. Giờ cửa giải nén trong một ngân sách RAM đã giữ trước, dừng ở 4 MiB + 1 byte, và trả 413 cho quả bom. Cùng lúc, `http.go` tách thành **lõi** (thứ tự các bước, mọi trần, chờ Kafka) và **giao thức** (token nằm đâu, thân thành bản ghi thế nào, trả lời ra sao), để HEC và OTLP ở hai ticket sau dùng chung đúng lõi đó.

```bash
# Trên Kafka thật (cần make lab-up): cùng một lô, không nén rồi nén, cùng Idempotency-Key.
go test -count=1 -tags integration -run TestIngest_GzipSameEventsAsPlain_INV11 ./internal/ingest/
```

Bài test xanh nghĩa là: bốn bản ghi trong `ingest.raw` chỉ có hai `event_id`, nên kho đếm một lô.

Bên gửi thì chỉ cần thêm một header:

```bash
gzip -c lo.log | curl --data-binary @- -H "Content-Encoding: gzip" -H "Authorization: Bearer $TOKEN" …/ingest
```

## 2. Đi theo một đầu vào

Đầu vào: hai dòng `sshd` (184 byte), nén bằng gzip còn 122 byte, header `Content-Encoding: gzip`, `Idempotency-Key: b-54`, token của `bastion`.

`httpDoor.handle` (tệp `http.go`), chỉ những dòng liên quan:

```go
sum, ref := p.token(r)                  // p là linesProtocol; token Bearer → SHA-256
source, out, ok := d.identify(out, sum) // "bastion"
ref := p.check(r)                       // đường /ingest, POST → nil
compressed, ref := gzipEncoded(r.Header) // ["gzip"] → compressed = true; ["br"] hay ["gzip","gzip"] → 415 ở đây
reserved := r.ContentLength             // 122 (cỡ TRÊN DÂY)
hold, err := d.pub.Admit(source, reserved) // đang giữ: 122
if ok, why := d.queue.Open(); !ok {     // hàng đợi mở → không vào
body, ref := d.readBody(w, r)           // 122 byte nén
if compressed && len(body) > 0 {        // đúng → vào
	body, ref = d.decompress(hold, reserved, body)
}
return d.publish(r, p, out, sum, hold, body) // body giờ là 184 byte đã giải
```

`decompress`:

```go
hold.Grow(maxBodyBytes)   // đang giữ: 122 + 4.194.304 = 4.194.426. Hết chỗ → 503, chưa cấp byte nào
out, err := inflate(body) // len(out) = 184, cap(out) = 185
hold.Shrink(reserved + maxBodyBytes - int64(cap(out))) // trả 4.194.241; đang giữ: 185
```

Thứ tự là cả vấn đề: **giữ chỗ cho trường hợp xấu nhất rồi mới làm**, vì trước khi giải xong không ai biết thân nén 122 byte sẽ ra bao nhiêu. Giải xong thì biết, nên trả phần thừa ngay, không đợi Kafka.

Sau đó `publish` tách hai dòng và `hold.Grow(2 × 512)`: đang giữ 1.209 byte trong lúc chờ Kafka. Trả lời xong thì về 0.

`inflate` (tệp `gzip.go`):

```go
z := inflaters.Get().(*inflater)  // lấy một gzip.Reader dùng lại
z.src.Reset(body)                 // nguồn đọc trỏ vào 122 byte
z.zr.Reset(&z.src)                // đọc header gzip; sai → errCorruptGzip
hint = int(binary.LittleEndian.Uint32(body[len(body)-4:])) // 4 byte cuối: [184 0 0 0] → 184
out := make([]byte, 0, min(hint, maxBodyBytes)+1)          // cap 185: đúng một lần cấp
for {
	if len(out) == cap(out) { … }     // chỉ chạy khi gợi ý nói dối
	n, err := z.zr.Read(out[len(out):cap(out)])
	out = out[:len(out)+n]            // 184
	switch {
	case len(out) > maxBodyBytes:     // bom dừng ở đây, với len = 4.194.305
		return nil, errDecompressedTooLarge
	case errors.Is(err, io.EOF):      // hết luồng, CRC đã khớp → trả out
		return out, nil
	case err != nil:                  // cụt, sai CRC, rác phía sau
		return nil, errCorruptGzip
	}
}
```

Quả bom trong `TestGzip_Bomb_T23` nặng 3.911.000 byte và bung ra 4 GB. Nó lọt trần thân (4 MiB), được giữ chỗ như mọi thân nén, rồi `inflate` đọc tới byte thứ 4.194.305 thì bỏ. 4 GB kia không bao giờ được giải.

## 3. Khái niệm Go mới

### "Trần cộng một"

Muốn đọc tối đa N byte **và biết thân có dài hơn N không**, hãy đọc tối đa N + 1. Được đúng N + 1 byte nghĩa là quá trần. Đọc tối đa N thì một thân dài N và một thân dài 1 GB cho cùng kết quả: N byte đầu, không lỗi, tức là cắt cụt trong im lặng.

Thư viện chuẩn có sẵn `io.LimitReader(r, n)`: một `io.Reader` bọc `r`, trả `io.EOF` sau n byte.

```go
data, err := io.ReadAll(io.LimitReader(zr, maxBodyBytes+1))
if len(data) > maxBodyBytes { /* quá trần */ }
```

`FuzzInflate` dùng đúng dạng này làm "đáp án" để so. Mã thật không dùng nó vì muốn tự quản slice: `io.ReadAll` bắt đầu nhỏ rồi lớn dần, có lúc giữ gấp đôi, còn `inflate` cấp đúng một lần theo gợi ý.

Cẩn thận với `io.LimitReader` và gzip: hết trần thì nó trả `EOF` **giả**, nên CRC ở cuối luồng chưa hề được kiểm. Phải xét độ dài trước rồi mới tin dữ liệu.

`http.MaxBytesReader` (đã gặp ở [bài 08 giai đoạn 1](../giai-doan-1/08-net-http.md)) là cùng ý, nhưng trả hẳn một lỗi `*http.MaxBytesError` thay vì `EOF`.

So với NestJS: `app.use(json({ limit: '4mb' }))` của body-parser cũng tính trần trên cỡ sau giải nén. Ở Go không có ai làm hộ, và đổi lại thấy rõ bộ nhớ nằm đâu.

### Ngân sách RAM chung: `Grow` và `Shrink`

`publish.Publisher` giữ hai con số: số byte mỗi nguồn đang chiếm (trần 8 MiB) và tổng cả tiến trình (trần 64 MiB). `Admit` mở một "phiếu giữ chỗ", `Grow` xin thêm, `Shrink` (mới) trả bớt, `Close` trả hết phần của nguồn. Đây là semaphore đếm theo byte.

```go
hold, err := d.pub.Admit(source, reserved)
if err != nil { … }
defer hold.Close() // mọi đường thoát, kể cả panic, đều trả chỗ
```

Mỗi lần giải nén giữ 4 MiB **cộng** thân nén đang nằm trong bộ nhớ, nên 64 MiB cho tối đa 15 lô giải nén cùng lúc. Lô thứ 16 nhận 503 kèm `Retry-After`.

`Shrink` phải nhớ hai điều: không trả quá số đang giữ, và không làm gì sau `Send` hay `Close`, vì từ đó chỗ được trả theo câu trả lời của Kafka. Trả hai lần là bộ đếm âm, tức trần biến mất.

### `sync.Pool`

`gzip.Reader` mang theo cửa sổ 32 KiB và bảng Huffman. Dựng mới ở mỗi lô là rác cho GC. `sync.Pool` là kho đồ dùng lại, an toàn giữa các goroutine:

```go
var inflaters = sync.Pool{New: func() any { return new(inflater) }}

z := inflaters.Get().(*inflater) // có sẵn thì lấy, không thì New
defer func() {
	z.src.Reset(nil) // bỏ tham chiếu tới thân nén trước khi cất
	inflaters.Put(z)
}()
```

Bẫy: pool có thể vứt đồ bất kỳ lúc nào (không phải cache), và đồ cất vào phải được dọn, nếu không nó giữ sống một thân 4 MiB.

### Interface làm chỗ nối giữa lõi và giao thức

```go
type protocol interface {
	name() string
	channel() ingestv1.Channel
	token(r *http.Request) ([32]byte, *refusal)
	check(r *http.Request) *refusal
	split(r *http.Request, body []byte, hold *publish.Batch) (records, *refusal)
	answer(r *http.Request, out outcome) answer
}
```

Giống một `abstract class` của TypeScript chỉ có phương thức trừu tượng, nhưng không cần `implements`: `linesProtocol` có đủ phương thức là thoả. Lõi quyết `outcome` (được nhận, hay từ chối vì loại gì), giao thức chỉ đổi nó thành mã HTTP và thân. Nhờ vậy câu "200 chỉ sau khi Kafka xác nhận" viết đúng một lần.

`records` là một con số và một hàm, không phải slice:

```go
type records struct {
	n  int
	at func(i int) envelope.Item
}
```

Bản đầu trả `[]envelope.Item`. `BenchmarkIngest` cho thấy B/op ở lô 1.000 dòng tăng 6,7%: thêm một slice 104 byte mỗi dòng. Đổi sang hàm thì lõi dựng thẳng `RawRecord` từ các dòng đã tách, và B/op về đúng mốc cũ.

## 4. Vì sao không làm cách khác

**Giải nén dạng dòng chảy, không giữ cả thân.** Tách dòng ngay khi giải thì đỡ 4 MiB. Nhưng lô phải được nhận hết hoặc không nhận gì (ADR-0029): CRC nằm ở cuối, nên phải giải xong mới biết có được gửi dòng nào không. Giữ cả thân là giá của luật đó.

**Chỉ tin bốn byte ISIZE ở cuối gzip.** Nó nói cỡ sau giải nén, trông như đủ để từ chối sớm. Người gửi ghi được số bất kỳ vào đó, và với nhiều member nối nhau nó chỉ là cỡ của member cuối. `inflate` chỉ dùng nó làm gợi ý cấp phát, đã chặn ở trần.

**Một handler `gzip` bọc ngoài cửa** (middleware). Gọn hơn, nhưng nó giải nén trước khi lõi xác thực và giữ chỗ, nên kẻ không có token làm máy chủ giải bom được.

## 5. Thử phá

Đã thử, mỗi lần một chỗ, rồi trả lại:

1. Xoá `hold.Grow(maxBodyBytes)` trong `decompress`. `TestGzip_SeventeenthWaits_INV10` đỏ: `17 lô đang giải nén, 0 bị từ chối; muốn 15 và 2`.
2. Xoá `hold.Shrink(…)`. Cùng bài đỏ: `giải xong vẫn giữ 62922795 byte`.
3. Trong `inflate`, đổi `return nil, errCorruptGzip` ở nhánh `case err != nil` thành `return out, nil`. `TestGzip_RefusedBodies_T23` đỏ bốn ca (cụt, sai CRC, rác sau member): cửa trả 200 cho một thân hỏng.
4. Nâng hai chỗ `maxBodyBytes` trong vòng đọc lên `64<<20`. `TestGzip_Bomb_T23` đỏ: `cấp phát 186 MiB để từ chối một quả bom, muốn dưới 32`.
5. Đổi `gzipEncoded` thành `strings.Contains(values[0], "gzip")`. Hai ca "hai tầng nén" đỏ: 200 thay vì 415.

Khi thử lần 1, bài "lô thứ 17" không đỏ mà panic `deadlock`: `t.Fatalf` bỏ đi trong lúc goroutine còn kẹt, và `testing/synctest` coi đó là deadlock. Bài giờ có một `defer` thả mọi goroutine trước khi thoát. Test đỏ mà không đọc được vì sao thì cũng là test hỏng.

## 6. Tự kiểm

1. Vì sao đọc tối đa 4 MiB + 1 chứ không phải 4 MiB?
2. Vì sao `Grow(maxBodyBytes)` phải đứng trước `inflate`, không phải sau?
3. Thân nén 122 byte: đang giữ bao nhiêu trong lúc giải, và trong lúc chờ Kafka?
4. Vì sao `z.src.Reset(nil)` trước `inflaters.Put(z)`?

<details>
<summary>Đáp án</summary>

1. Để phân biệt "dài đúng 4 MiB" với "dài hơn và đã bị cắt".
2. Giữ sau thì bộ nhớ đã cấp rồi; một trăm yêu cầu cùng lúc cấp 400 MiB trước khi có ai đếm.
3. 4.194.426 byte lúc giải (122 + 4 MiB); 1.209 byte lúc chờ Kafka (185 của thân đã giải và 2 × 512 phụ phí mỗi dòng).
4. Pool giữ `inflater` sống; không bỏ tham chiếu thì nó giữ luôn thân nén của yêu cầu cũ.

</details>
