# Bài 14: Cây nhị phân nằm phẳng trên một mảng byte

## 1. Ticket này làm gì

Cho siem-go một bộ đọc tệp MMDB, định dạng mà DB-IP và MaxMind dùng để trả lời "địa chỉ IP này ở nước nào, của nhà mạng nào". Gói `internal/enrich/mmdb` đọc tệp vào RAM, tra một địa chỉ và lấy vài trường. Chưa sự kiện nào được thêm vị trí; việc đó ở ticket 15.

```bash
go test ./internal/enrich/mmdb/ -run TestMMDB_Known -v
```

Bài này tra 30 địa chỉ và so với kết quả do một thư viện khác, viết bằng Python, ghi sẵn.

## 2. Đi theo một đầu vào

Tra `1.1.1.3` trong `testdata/maxmind/MaxMind-DB-test-ipv4-24.mmdb`. Tệp này có 139 nút, bản ghi 24 bit: cây dài 834 byte, phần dữ liệu 69 byte.

```text
[ cây: 139 nút × 6 byte ][ 16 byte 0 ][ dữ liệu 69 byte ][ dấu ][ metadata ]
```

Mỗi nút là hai **bản ghi**, trái và phải. Địa chỉ được đọc từng bit từ cao xuống thấp; bit 0 lấy bản ghi trái, bit 1 lấy bản ghi phải. Đây là vòng lặp trong `Reader.Lookup` (`mmdb.go`):

```go
for i := 0; i < len(key)*8 && node < nodes; i++ {
	node = r.record(node, key[i/8]>>(7-i%8)&1)
}
```

`1.1.1.3` là `00000001 00000001 00000001 00000011`:

```go
// i=0..6  bit 0 → node đi 0 → 1 → 2 → … → 7          (bảy bit 0 đầu của byte đầu)
// i=7     bit 1 → nút 7 có 6 byte 00 00 8b 00 00 08; bản ghi PHẢI = 00 00 08 → node = 8
// i=8..29 cứ thế: node tăng từng bước tới 30
// i=30    bit 1 → nút 30 có 00 00 1f 00 00 a7; bản ghi phải = 0x0000a7 = 167
//         167 >= 139 (số nút) → thoát vòng lặp, không đọc bit cuối
```

Giá trị trong bản ghi có ba nghĩa, tuỳ so với số nút:

```go
switch {
case node == nodes:  // 167 != 139 → không vào: "==" nghĩa là tệp không có địa chỉ này
	return Record{}, false, nil
case node < nodes:   // không vào: hết bit mà vẫn ở một nút là cây hỏng
	return Record{}, false, corrupt("search tree is deeper than the address")
}
offset := node - nodes           // 167 − 139 = 28, tính cả 16 byte 0
// offset >= 16 và 28−16 < 69 → hợp lệ
return Record{r: r, offset: int(offset - separatorBytes)}, true, nil // offset = 12
```

`Lookup` mới tìm ra **chỗ** của bản ghi. `Decode` đọc nó, bắt đầu ở `data[12]`:

```text
e1            0b111_00001  → loại 7 (map), 1 cặp
20 01         0b001_00_000 → loại 1 (con trỏ), trỏ tới data[1]
              data[1]: 42 69 70 = chuỗi 2 byte "ip"
47 31 2e 31 2e 31 2e 32     → loại 2 (chuỗi), 7 byte "1.1.1.2"
```

Kết quả: `map[ip:1.1.1.2]`. Khoá `"ip"` chỉ được ghi một lần ở bản ghi đầu tiên; các bản ghi sau trỏ lại nó. Đó là lý do định dạng có con trỏ, và cũng là chỗ một tệp cố ý xoắn lợi dụng được (mục 3.4).

Với tệp thành phố thật, `Record.String("country", "iso_code")` không giải mã cả bản ghi. `decoder.find` đi qua từng khoá của map, khoá không cần thì `decoder.skip` nhảy qua giá trị của nó. Bản ghi của DB-IP mang tên nước bằng nhiều ngôn ngữ; nhảy qua rẻ hơn dựng chúng thành map rồi vứt.

## 3. Khái niệm Go mới

### 3.1 Cây nằm phẳng trên `[]byte`

Trong TypeScript bạn sẽ dựng cây bằng object: `{ left: Node, right: Node }`. Ở đây 14 triệu nút của tệp thành phố không thành 14 triệu object. Cây giữ nguyên là một lát byte, nút `n` bắt đầu ở byte `n × 6`, và "đi sang con" là một phép nhân rồi đọc ba byte (`Reader.record`):

```go
case 24:
	b := r.tree[node*6+uint(bit)*3:]
	return uint(b[0])<<16 | uint(b[1])<<8 | uint(b[2])
```

Được hai thứ: không tốn thời gian dựng, và bộ gom rác không phải đi qua hàng triệu con trỏ. `r.tree` là một **lát** (slice) trỏ vào mảng byte của cả tệp, không phải bản chép: cắt lát trong Go không sao dữ liệu.

Mặt trái của điều đó: một lát nhỏ giữ sống cả mảng lớn. Nếu trả chuỗi trỏ thẳng vào tệp, một sự kiện đang chờ ghi sẽ giữ 120 MB của tệp cũ sau khi đã đổi tệp mới. Vì vậy mọi thứ trả ra đều được chép: `string(b)` luôn chép, còn byte thô thì `append([]byte{}, b...)` (`decoder.copyBytes`).

### 3.2 `encoding/binary`

Byte không tự là số. `binary.BigEndian.Uint32(b)` đọc bốn byte, byte cao đứng trước. Bản 24 bit không có hàm sẵn nên tự dịch bit như trên. Bản 28 bit oái oăm nhất: bảy byte chứa hai số 28 bit, và byte giữa chia đôi:

```go
b := r.tree[node*7 : node*7+7]
if bit == 0 {
	return uint(b[3]&0xf0)<<20 | uint(b[0])<<16 | uint(b[1])<<8 | uint(b[2]) // nửa TRÊN của b[3]
}
return uint(b[3]&0x0f)<<24 | uint(b[4])<<16 | uint(b[5])<<8 | uint(b[6])     // nửa DƯỚI của b[3]
```

Tệp thử nhỏ không lộ lỗi ở đây, vì giá trị của chúng không vượt 2²⁴ nên nửa byte đó luôn là 0. `TestRecord_Layouts` viết byte bằng tay để thử đúng chỗ này.

### 3.3 `netip.Addr` là giá trị

`netip.Addr` không phải chuỗi và không phải object. Nó là một struct nhỏ: so được bằng `==`, làm khoá `map` được, chép khi gán. `addr.Unmap()` biến `::ffff:8.8.8.8` thành `8.8.8.8`; `addr.As4()` trả `[4]byte`, một **mảng** (giá trị, nằm trên stack), không phải lát. Nhờ vậy `Lookup` không cấp phát gì, và `TestLookup_Addresses` kiểm điều đó bằng `testing.AllocsPerRun`.

Bên TypeScript, `"1.2.3.4" === "001.002.003.004"` là `false` dù cùng địa chỉ. Với `netip.Addr`, việc phân tích chuỗi xảy ra một lần ở cửa vào.

### 3.4 Byte của người lạ: đặt trần trước khi làm

Tệp đến từ ngoài, nên bộ đọc không tin bất cứ con số nào trong đó. Mỗi lần gọi mang một `decoder` với ngân sách riêng: độ sâu 512, 65.536 giá trị, 2 MiB chữ. Con trỏ cho phép vài trăm byte mô tả một cây nở ra hàng tỉ giá trị (mảng hai phần tử cùng trỏ tới mảng sau, lặp 40 lần là 2⁴⁰), nên đếm số giá trị đã đọc chứ không đếm byte tệp.

Có một bẫy mà bài này đã mắc trong lúc viết. Mã đầu tiên kiểm số phần tử khai với số byte còn lại, rồi cấp ngay:

```go
m := make(map[string]any, size) // size là con số tệp tự khai
```

Mỗi tầng khai 60.000 là "chứa nổi", và giá trị chỉ bị trừ khi đọc tới. 400 tầng lồng nhau thì 400 map 60.000 chỗ cùng sống một lúc. Đo được: tệp 122 KB làm cấp **2 GiB**. Cách sửa là trừ ngân sách **lúc cấp**, không phải lúc đọc (`decoder.container`):

```go
if size > d.slots {
	return corrupt("more than %d values in one entry", maxValues)
}
d.slots -= size
```

Bài học chung cho mọi bộ đọc: con số do bên kia khai mà bạn đem đi `make` là con số phải nằm trong một ngân sách **chung** của cả lần đọc.

## 4. Vì sao không làm cách khác

- **`mmap` tệp thay vì đọc vào RAM.** Rẻ hơn khi nhiều tiến trình cùng mở một tệp. Nhưng tệp bị cắt ngắn trong lúc đang đọc thì tiến trình nhận SIGBUS và chết, và `recover` không bắt được. Một lần tải lỗi không được phép làm `normalizer` chết (INV-15).
- **Giải mã cả bản ghi rồi lấy trường từ `map`.** Mã ngắn hơn nhiều: chỉ cần `value`, không cần `find` và `skip`. Nhưng mỗi sự kiện sẽ dựng cả cây tên nhiều ngôn ngữ để dùng bốn trường.
- **Kiểm cả tệp lúc mở.** Bắt được tệp hỏng sớm hơn, đổi lại mỗi lần mở đi hết 14 triệu nút. Thay vào đó, metadata nằm ở cuối tệp nên tệp bị cắt ở đâu cũng mở lỗi (`TestMMDB_Truncated`), còn chỗ hỏng ở giữa thì ra `ErrCorrupt` lúc tra.

## 5. Thử phá

Cả ba đã thử; tự làm lại rồi chạy `go test ./internal/enrich/mmdb/`.

1. Trong `decoder.header`, đổi `value += 2048` thành `value += 0`. `TestDecoder_PointerSizes` và `TestMMDB_Known` đỏ.
2. Trong `Reader.record`, đổi `b[3]&0xf0)<<20` thành `b[3]&0x0f)<<24` ở nhánh trái. Chỉ `TestRecord_Layouts` đỏ: thử đoán xem vì sao `TestMMDB_Known` vẫn xanh.
3. Trong `decoder.container`, đổi `size > d.slots` thành `size > 1<<30`. `TestMMDB_Preallocation_T09` đỏ, kèm số MiB đã cấp.

## 6. Tự kiểm

1. Bản ghi của một nút bằng đúng số nút nghĩa là gì?
2. Vì sao `decoder.copyBytes` phải chép, trong khi `decoder.take` thì không?
3. Vì sao cấm "con trỏ trỏ tới con trỏ" lại đủ để khỏi kiểm độ sâu trong `follow`?
4. Địa chỉ `::ffff:1.1.1.1` tra trong tệp chỉ có IPv4 ra gì?

<details>
<summary>Đáp án</summary>

1. Tệp không có mạng nào chứa địa chỉ. `Lookup` trả `found=false`, không lỗi.
2. `take` chỉ trả một lát để đọc trong lúc giải mã, không sống quá lần gọi. Thứ `copyBytes` trả ra đi tới người gọi và có thể sống lâu hơn cả tệp.
3. Không có chuỗi nào chỉ gồm con trỏ. Mọi vòng đệ quy đều phải đi qua một map hay mảng, và `container` kiểm độ sâu ở đó.
4. Cùng kết quả với `1.1.1.1`, vì `Lookup` gọi `Unmap` trước khi xét địa chỉ là IPv4 hay IPv6.

</details>
