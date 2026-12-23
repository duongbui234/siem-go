# Bài 06. Byte và băm

## 1. Ticket này làm gì

Mỗi sự kiện cần một mã tính được từ chính nó, để gửi lại bao nhiêu lần vẫn đếm là một. Ticket này viết công thức mới cho năm loại mã sự kiện (HTTP, syslog, connector, sự kiện tách từ một dòng, dòng kiểm toán) trong [internal/ids/ids.go](../../../internal/ids/ids.go). Công thức cũ có tenant được giữ tạm ở `legacy.go` dưới tên `LegacySyslogEventID`, vì ingest còn dùng nó tới ticket 14; [ticket 15](15-xoa-ma-an-toan.md) xoá hẳn tệp đó.

```console
$ go test -v -run Golden ./internal/ids/
--- PASS: TestIDs_Golden_INV11_T27 (0.00s)
    --- PASS: TestIDs_Golden_INV11_T27/syslog,_bản_ghi_41 (0.00s)
    --- PASS: TestIDs_Golden_INV11_T27/connector (0.00s)
    // … bốn hàng nữa
ok  github.com/duongbui234/siem-go/internal/ids
```

## 2. Đi theo một đầu vào

Bản ghi thứ 41 trên một kết nối syslog của nguồn `web-01`. Đây là `SyslogEventID` cùng `appendHead`, `appendPart`, `appendNumber`, chạy với đầu vào đó:

```go
func SyslogEventID(install uuid.UUID, sourceID, connID string, record uint64) EventID {
	// install  = 6f1c2a9e-0d4b-4c7a-9b1e-2f5a8c3d7e10
	// sourceID = "web-01"
	// connID   = "019ae0c4-7b1e-7c55-9f3e-5d1a2b3c4d5e"   (36 ký tự)
	// record   = 41
	var buf [idBufSize]byte                      // 256 byte trên stack, toàn số 0
	b := appendHead(buf[:0], eventScheme, "syslog", install)
	// appendHead nối ba phần, mỗi phần là "độ dài 4 byte + nội dung":
	//   00000007 "siem-v2"                              len(b) = 11
	//   00000006 "syslog"                               len(b) = 21
	//   00000010 6f1c2a9e0d4b4c7a9b1e2f5a8c3d7e10       len(b) = 41   (UUID là 16 byte thô, không phải chữ)
	b = appendPart(b, sourceID)                  // 00000006 "web-01"            len(b) = 51
	b = appendPart(b, connID)                    // 00000024 "019ae0c4-…4d5e"    len(b) = 91
	return eventID(appendNumber(b, record))      // 00000008 0000000000000029    len(b) = 103
	// eventID: sha256.Sum256(103 byte) → 32 byte → lấy 16 byte đầu
	//   = 6aa7d8d9e6c78289694051300d93f900
}
```

Chuỗi 103 byte không bao giờ vượt 256, nên `append` ghi thẳng vào `buf` và không cấp phát gì. Đo được: `BenchmarkSyslogEventID` 122 ns, 0 allocs; hàm cũ 295 ns, 4 allocs.

`HTTPEventID` đi giống vậy, thêm một bước: nội dung dòng được băm **riêng** thành 32 byte rồi mới ghép. Cùng mã lô `lo-1`, cùng dòng 0:

```text
nội dung = dòng log ssh   → 47e681b49c21a7e8e2e840e22fb4b0f3
nội dung = "x"            → b9d1b35d20ba1e92dde7d54b0937cc6a
```

## 3. Khái niệm Go mới

**Mảng và slice là hai thứ khác nhau.** `[16]byte` là mảng: kích thước nằm trong kiểu, gán là chép cả 16 byte, so bằng `==` được và làm khoá map được. `[]byte` là slice: một cửa sổ (con trỏ, độ dài, sức chứa) nhìn vào một mảng nào đó. `EventID` là mảng, nên `seen := map[ids.EventID]bool{}` trong test chạy đúng. TypeScript chỉ có `Uint8Array`, so hai mảng bằng `===` là so địa chỉ. `EventID(sum[:16])` đổi slice thành mảng (chép ra), và panic nếu slice ngắn hơn 16.

**`buf[:0]`** là slice dài 0 nhưng sức chứa 256, nhìn vào mảng `buf`. `append` còn chỗ thì ghi vào chính mảng đó; hết chỗ thì tự cấp mảng mới lớn hơn, chép sang và trả slice mới. Vì vậy luôn phải viết `b = append(b, …)`. Bẫy hay gặp: quên gán lại, hoặc giữ hai slice cùng nhìn một mảng rồi một bên ghi đè bên kia (bài 07).

**`encoding/binary`.** `binary.BigEndian.AppendUint32(b, 6)` nối `00 00 00 06`: byte lớn đứng trước. Giống `Buffer.writeUInt32BE` của Node, nhưng nối vào cuối thay vì ghi tại vị trí.

**Kiểu tham số (generics).** `func appendPart[P string | []byte](b []byte, part P) []byte` nhận cả chuỗi lẫn slice byte. `append(b, part...)` dùng được cho cả hai, nên gọi với chuỗi không phải chép chuỗi sang slice trước. Giống `<P extends string | Uint8Array>` của TypeScript, khác ở chỗ trình biên dịch Go sinh mã thật cho từng kiểu.

**Băm.** `sha256.Sum256(data)` băm một lần và trả mảng `[32]byte`. Khi dữ liệu đến từng khúc thì dùng `h := sha256.New()`; `h` là một `hash.Hash`, cũng là một `io.Writer`, nên `io.Copy(h, file)` băm được tệp bất kỳ cỡ nào. Con trỏ phân trang của `alertcase` (`cursorCodec.mac`) dùng đúng kiểu đó với HMAC.

**Golden test.** `testdata/ids.json` giữ giá trị mẫu tính **ngoài** Go. Giống snapshot test của Jest, khác ở chỗ không có lệnh cập nhật tự động: giá trị đỏ nghĩa là công thức đã đổi và dữ liệu trong kho mất nghĩa.

**Fuzz.** `FuzzParts_Unambiguous_T27` nhận đầu vào do Go tự biến đổi từ các mẫu gốc. `go test` thường chỉ chạy các mẫu gốc; `go test -fuzz FuzzParts ./internal/ids/` mới sinh đầu vào mới, liên tục tới khi hết giờ.

## 4. Vì sao không làm cách khác

**Nối chuỗi bằng dấu `|`** như công thức cũ: `("a|b", "c")` và `("a", "b|c")` ra cùng chuỗi, nên hàm cũ phải từ chối mọi giá trị chứa `|` và trả lỗi. Tên đăng nhập do kẻ tấn công đặt có thể chứa bất kỳ ký tự nào, tức là chúng chọn được sự kiện nào không có mã. Ghi độ dài đứng trước thì mọi giá trị đều băm được và không hàm nào phải trả lỗi.

**Sinh UUID ngẫu nhiên** (v4 hay v7): đơn giản hơn nhiều, nhưng gửi lại một lô là ra mã mới, và mọi phép đếm đếm hai lần.

## 5. Thử phá

Đã thử cả ba:

1. Trong `appendPart`, xoá dòng `AppendUint32` (bỏ độ dài). Sáu hàng golden đỏ, và `FuzzParts` đỏ ngay ở mẫu gốc: `("ab", "") và ("a", "b"): byte bằng nhau là true, muốn false`.
2. Trong `HTTPEventID`, bỏ hai dòng băm nội dung. `TestHTTPEventID_SameBatchOtherContent_T32` đỏ cả năm ca: mọi nội dung cùng ra `e000ddd4d0f53f4328c3bea523487a8b`.
3. Trong `appendHead`, đổi chỗ `kind` và `install`. Chỉ golden đỏ. Đó là lý do cần giá trị mẫu: mã vẫn tất định, vẫn không trùng, mọi test tính chất vẫn xanh, chỉ là khác với mọi mã đã ghi.

## 6. Tự kiểm

1. Vì sao `SyslogEventID` không băm nội dung dòng, còn `HTTPEventID` thì có?
2. `var buf [256]byte; b := appendPart(buf[:0], longString)` với chuỗi 1.000 byte thì chuyện gì xảy ra?
3. `appendNumber(nil, 1)` và `appendPart(nil, "1")` khác nhau thế nào?

<details>
<summary>Đáp án</summary>

1. Mã kết nối của syslog do máy chủ sinh, người gửi không chọn được, nên không gửi lại được "cùng mã kết nối, khác nội dung". Mã lô HTTP do người gửi chọn: không băm nội dung thì kẻ có token gửi lại mã cũ với nội dung khác và một sự kiện biến mất khỏi phép đếm (T-32).
2. `append` thấy không đủ chỗ, cấp mảng mới trên heap, chép sang và trả slice trỏ vào mảng mới. Kết quả vẫn đúng, chỉ tốn một lần cấp phát; `buf` giữ nguyên.
3. `00000008 0000000000000001` (12 byte) so với `00000001 31` (5 byte).

</details>
