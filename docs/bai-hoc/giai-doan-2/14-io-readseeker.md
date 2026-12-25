# Bài 14. Tua lại được thì gửi lại được

## 1. Ticket này làm gì

Bản lưu sẽ nằm ở một kho S3 ngoài máy. Ticket này viết phần nói chuyện với kho đó, gói `internal/platform/s3x`, và một lệnh hỏi bucket có đáng tin không. Chưa sự kiện nào được xuất: đó là việc của ticket 16.

```sh
eval "$(make -s lab-env)"
bin/siemctl archive status -config deploy/lab/siem.yaml
# Bản lưu: bucket siem-go-archive ở localhost:8334 dùng được: giữ mọi phiên bản, khoá chống xoá ít nhất 365 ngày.
```

Trỏ sang một bucket trần thì mã thoát là 1, kèm lý do:

```text
Bản lưu: bucket siem-go-archive-tran ở localhost:8334 KHÔNG dùng được.
siemctl: bucket siem-go-archive-tran: bucket does not protect what is written to it: versioning is not enabled, so overwriting a file destroys it; object lock is not enabled, so a stored version can be deleted
```

Mọi thứ ở đây chạy với SeaweedFS của lab. Backblaze thật thì ticket 15 đã thử, cùng kết quả ([báo cáo](../../nghien-cuu/2026-12-26-thu-backblaze.md)).

## 2. Đi theo một đầu vào

Đầu vào của `TestPut_ResendsWholeFile`: một tệp 440.006 byte. Người gọi đã đọc qua 6 byte đầu và muốn gửi 440.000 byte còn lại. Mạng đứt ở lần gửi đầu, kho quá tải ở lần hai. Các dòng `Seek` dưới đây là số in ra khi bọc tệp bằng một kiểu biết in.

`Put` so phần còn lại với `size` trước khi gửi:

```go
left, err := remaining(f)      // xem bên dưới → 440000
if left != size {              // 440000 == 440000 → không vào nhánh này
	return "", fmt.Errorf(…)    // (quên tua tệp tạm thì left = 0, và dừng ở đây)
}
```

`remaining` hỏi kích thước chỉ bằng `Seek`, rồi trả tệp về chỗ cũ:

```go
at, err := f.Seek(0, io.SeekCurrent) // "đang đứng đâu?"         → 6
end, err := f.Seek(0, io.SeekEnd)    // "cuối tệp ở đâu?"        → 440006
_, err = f.Seek(at, io.SeekStart)    // quay về chỗ người gọi để → 6
return end - at, err                 // 440006 − 6 = 440000
```

Rồi `minio-go` gửi, và tua lại trước mỗi lần thử:

```text
  9 ms  lần 1: PUT, Content-Length=440000   kho nhận 1.000 byte rồi đóng kết nối
162 ms  lần 2: PUT, Content-Length=440000   HTTP 503
563 ms  lần 3: PUT, Content-Length=440000   nhận đủ 440.000 byte → phiên bản v1
```

Cả ba lần mang cùng một `Content-MD5`, `Mt3tBETr6ZFmJqgIq86BDg==`. Không lần nào gửi từ byte 0 của tệp.

```go
if info.VersionID == "" || info.VersionID == "null" { // "v1" → không vào nhánh này
	return "", fmt.Errorf(…, ErrUnprotected)           // (bucket không giữ phiên bản thì dừng ở đây)
}
return info.VersionID, nil                            // "v1"
```

## 3. Khái niệm Go mới

**`io.ReadSeeker`.** Đây là hai interface nhỏ ghép lại, mỗi cái một phương thức:

```go
type ReadSeeker interface {
	Reader // Read(p []byte) (n int, err error)
	Seeker // Seek(offset int64, whence int) (int64, error)
}
```

`io.Reader` chỉ hứa "đọc tiếp được". Thân của một phản hồi HTTP là như vậy: đọc rồi là mất. `Seeker` hứa thêm "quay lại được". `*os.File` và `*bytes.Reader` có cả hai.

Chữ ký của `Put` vì thế là một điều kiện do trình biên dịch kiểm: đưa vào một luồng chỉ đọc được một lần thì không biên dịch được. Trong TypeScript, `Readable` không nói nó tua được hay không; bạn chỉ biết khi lần gửi lại đầu tiên ra một thân rỗng.

**Interface ẩn sau interface.** `Put` chỉ đòi `ReadSeeker`, nhưng `minio-go` hỏi thêm lúc chạy: giá trị này có `ReadAt` không?

```go
_, ok = reader.(io.ReaderAt) // *bytes.Reader: true
```

Có thì nó đọc từ đĩa tới đâu gửi tới đó. Không có thì nó cấp phát một slice bằng cả tệp. Không lỗi nào báo; chỉ có bộ nhớ tăng. `TestPut_LargeFile` đo điều đó: gửi 48 MB mà cấp phát quá 12 MB là đỏ. Cách hỏi này rất hay gặp trong thư viện Go, nên bọc một `*os.File` trong kiểu của mình có thể làm chậm đi mà không đổi kết quả.

**`x509.CertPool`.** Là tập CA mà client tin. `RootCAs` để `nil` nghĩa là tập của hệ điều hành. Lab dùng CA tự ký, nên cần tập riêng:

```go
pool := x509.NewCertPool()          // rỗng, không phải tập của hệ điều hành
if !pool.AppendCertsFromPEM(pem) {  // false khi tệp không có chứng chỉ nào
	return nil, fmt.Errorf("CA file %s has no certificate", path)
}
```

Hai bẫy. `AppendCertsFromPEM` trả `false` chứ không trả lỗi, nên bỏ qua kết quả là có một tập rỗng và mọi kết nối đều hỏng. Và bắt đầu từ `x509.SystemCertPool()` thì vẫn tin mọi CA công khai, tức là chỉ đích danh một CA mà không có tác dụng gì.

Cách hay thấy trên mạng là `InsecureSkipVerify: true`. Nó cũng làm lỗi biến mất, bằng cách tin mọi máy chủ.

**Lỗi bọc nhầm lớp.** Không tới được kho thì `minio-go` trả `*url.Error`. Kiểu này tự nhận là lỗi mạng, kể cả khi bên trong là chứng chỉ sai. `newError` gỡ lớp đó ra trước khi xếp nhóm:

```go
if u, ok := errors.AsType[*url.Error](err); ok {
	if untrusted(u.Err) { // chứng chỉ sai, hay máy chủ không nói TLS → Bug, chờ không hết
		return &Error{Op: op, err: u.Err, class: errclass.Bug}
	}
	return &Error{Op: op, err: u.Err, class: errclass.Transient} // đứt mạng, không ai nghe → lượt sau thử lại
}
```

## 4. Vì sao không làm cách khác

- **Nhận `io.Reader`.** Thử thật: có `Content-MD5` thì thư viện vẫn gửi lại được, nhưng bằng cách giữ cả tệp trong bộ nhớ. Bỏ `Content-MD5` thì đứt mạng một lần là hỏng luôn, `sau 1 lần gửi`.
- **Chia tệp thành nhiều phần.** Gửi lại đỡ tốn, nhưng chết giữa chừng là để lại những phần không ai thấy mà vẫn tính tiền. Khoá của `jobs` không được phép dọn.
- **Thêm hàm xoá "cho đủ bộ".** Không ai cần nó. Có nó thì một lần gọi nhầm là mất bản lưu.
- **Chép câu chữ của máy chủ vào lỗi.** Dễ đọc hơn, nhưng câu trả lời "sai chữ ký" của S3 chép lại cả mã khoá. Lỗi đọc XML cũng vậy: `strconv.ParseBool: parsing "…"` dán nguyên giá trị máy chủ gửi. `newError` chỉ giữ kiểu của những lỗi đó, bằng `%T`.

## 5. Thử phá

Đã tự thử ngày 25/12/2026.

| Đổi | Thấy gì |
|---|---|
| Đưa `io.Reader` thay cho `f` | `TestPut_LargeFile`: cấp phát 51.165.984 byte để gửi 50.331.648 byte |
| Như trên, bỏ cả `Content-MD5` | `TestPut_ResendsWholeFile`: `connection reset by peer sau 1 lần gửi` |
| Bỏ phép so `size` | `TestPut_WrongSize`: gửi 10 yêu cầu, muốn 0 |
| `Get` không gửi mã phiên bản | `TestS3_OriginalSurvives_T34`: tải bản gốc được `đã bị sửa` |
| Bỏ `ctx.Err()` sau vòng liệt kê | `TestVersions_Incomplete`: huỷ giữa hai trang mà kết thúc bằng `<nil>` |
| `InsecureSkipVerify` | `TestClient_TrustsOnlyCAFile`: yêu cầu tới được máy chủ lạ |
| Coi "không được đọc cấu hình khoá" là "không khoá" | `TestCheck_LockAnswers_T34`: lỗi đổ tại bucket, trong khi thiếu là thiếu quyền |
| Cho kẻ tấn công trong bài T-34 cầm khoá sai | Bản đầu của bài vẫn **xanh**. Bản sửa: `kẻ tấn công không thấy bản gốc` |

Dòng cuối là quan trọng nhất. Bài hỏi "xoá có bị từ chối không", mà khoá sai thì lệnh nào cũng bị từ chối. Bài khẳng định một việc **không** xảy ra thì phải chứng minh trước là nó đã thử thật. Ở đây có hai chỗ:

- Kẻ tấn công phải đọc được bản gốc trước khi ra tay, và mỗi lần từ chối phải là câu trả lời của kho, không phải mạng đứt.
- `TestS3_UnlockedOriginalDies_T34` là đối chứng: vẫn khoá đó, vẫn lệnh đó, trên bucket không khoá thì bản gốc mất thật. Vậy thứ giữ được nó là khoá chống xoá của bucket, không phải quyền của khoá truy cập, và `Check` phải hỏi bucket.

## 6. Tự kiểm

1. Tệp tạm vừa ghi xong 50 MB, bạn gọi `Put` ngay. Chuyện gì xảy ra?
   <details><summary>Đáp</summary>Tệp đang đứng ở cuối nên phần còn lại là 0 byte, khác <code>size</code>. <code>Put</code> trả lỗi trước khi gửi gì. Phải <code>f.Seek(0, io.SeekStart)</code> trước.</details>
2. Mạng đứt đúng lúc kho đã nhận xong mà câu trả lời chưa về. Kho có gì?
   <details><summary>Đáp</summary>Hai phiên bản giống hệt nhau, vì thư viện gửi lại. <code>Put</code> trả mã của bản sau; bản trước mồ côi và nằm đủ 12 tháng.</details>
3. Vì sao `Get` không nhận `version` trống, trong khi S3 cho phép?
   <details><summary>Đáp</summary>Trống nghĩa là bản mới nhất. Kẻ cầm khoá ghi đè được, nên bản mới nhất có thể là bản của hắn. Một mã bị quên phải là lỗi.</details>
4. Vì sao `Versions` phải tự hỏi `ctx.Err()` khi vòng đã hết?
   <details><summary>Đáp</summary>Bị huỷ giữa hai trang thì <code>minio-go</code> kết thúc vòng mà không báo gì. Việc soát bản lưu coi tệp không thấy là tệp đã mất, nên một danh sách dở sẽ thành báo động giả.</details>
