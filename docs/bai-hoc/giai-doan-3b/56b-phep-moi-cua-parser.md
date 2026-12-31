# Bài 56b: Giờ viết kiểu khác, nối chuỗi và băm tệp

Mã: [`compile.go`](../../../internal/normalize/decl/compile.go) (`parsePlainTime`, `appended`, `findSHA256`, `consumedBy`), [`targets.go`](../../../internal/normalize/decl/targets.go) (`fileAt`). Quyết định: [ADR-0064](../../adr/0064-hop-dong-parser-dot-d.md). Là phần dọn đường cho ticket 56: parser IIS và PostgreSQL cần đúng những phép này.

## 1. Việc này làm gì

PostgreSQL và IIS ghi giờ `2026-12-30 10:00:00`, không phải RFC 3339. IIS tách đường dẫn và chuỗi truy vấn thành hai cột. Sysmon gửi băm trong một chuỗi `MD5=…,SHA256=…,IMPHASH=…`. Tệp parser được thêm bốn phép đóng: dạng giờ mới (kèm `as: time_utc`), `append`, `as: sha256` và hai đích băm. `sysmon` lên 1.2.0 và ghi `process.file.hashes.sha256`.

```bash
go test ./internal/normalize/decl/ -run 'PlainTimeForms|Append|SHA256' -v
# --- PASS: TestDecl_SHA256_Skips/Sysmon_nhiều_thuật_toán
# --- PASS: TestDecl_PlainTimeForms/tên_viết_tắt_bị_bỏ_qua
# …
```

## 2. Đi theo một đầu vào

Một dòng JSON, parser có `time: {from: at, as: time}` và `file.hashes.sha256: {from: h, as: sha256}`, nguồn khai múi +07:00:

```text
{"k":"x","at":"2026-12-30 10:00:00.123 CEST","h":"MD5=0CC1…,SHA256=9F86…0A08,IMPHASH=0000…"}
```

`parseTime` nhận ra dạng này bằng hai byte, trước khi thử danh sách layout cũ:

```go
if len(s) >= len(plainLayout) && s[10] == ' ' && s[4] == '-' { // s[10] là dấu cách giữa ngày và giờ → vào
	t, ok := parsePlainTime(s, loc)
```

```go
stamp := s                                                       // "2026-12-30 10:00:00.123 CEST"
if i := strings.IndexByte(s[len(plainLayout):], ' '); i >= 0 {   // phần sau giây là ".123 CEST" → i = 4
	stamp = s[:len(plainLayout)+i]                               // "2026-12-30 10:00:00.123"
	zone := s[len(stamp)+1:]                                     // "CEST"
	switch {
	case zone == "UTC" || zone == "GMT":                         // không
	case zone != "" && (zone[0] == '+' || zone[0] == '-'):       // không
	case len(zone) < 2 || len(zone) > 5 || strings.Trim(zone, "ABC…XYZ") != "": // 4 chữ hoa → không hỏng
	}                                                            // không nhánh nào khớp: loc vẫn là múi nguồn
}
t, err := time.ParseInLocation(plainLayout, stamp, loc)          // 10:00:00.123+07 = 03:00:00.123Z
```

`time.ParseInLocation` nhận phần lẻ `.123` dù `plainLayout` không viết nó. Với `as: time_utc`, hàm đổi đã gán `loc = time.UTC` trước đó, nên cùng chữ ra `10:00:00.123Z`.

Trường băm đi qua `findSHA256`:

```go
if i := strings.Index(s, sha256Label); i >= 0 {  // tìm thấy "SHA256="
	s = s[i+len(sha256Label):]                   // "9F86…0A08,IMPHASH=0000…"
	if end := strings.IndexFunc(s, notHex); end >= 0 {
		s = s[:end]                              // cắt ở dấu phẩy: còn 64 chữ
	}
}
if len(s) != 2*sha256.Size || strings.IndexFunc(s, notHex) >= 0 { // 64 == 64, toàn hex → không vào
	return "", false
}
return strings.ToLower(s), true                  // "9f86…0a08"
```

Chỉ có `MD5=…` thì không vào nhánh đầu, độ dài khác 64, hàm trả `false`; hàm đổi biến nó thành `value{skip: true}` và bước ghi trả `nil`: không có trường, không có `parse_error`, dòng đọc tiếp.

## 3. Khái niệm Go mới

**Con trỏ tới con trỏ để "tạo nếu chưa có".**

```go
func fileAt(f **ocsf.File) *ocsf.File {
	if *f == nil {
		*f = &ocsf.File{} // gán vào chính trường File của Process, không phải vào bản chép của nó
	}
	return *f
}
// gọi: fileAt(&process(ev).File).Path = v.text
```

Truyền `*ocsf.File` thì hàm nhận bản chép của con trỏ, gán cho nó không đổi gì ở `Process`. Truyền địa chỉ của trường (`**ocsf.File`) mới gán được. TypeScript không làm được điều này: phải truyền cả object cha và tên khoá, hay viết `obj.file ??= {}` ở từng chỗ.

**`[]byte` và `string` đều có `IndexFunc`.** `strings.IndexFunc(s, notHex)` trả vị trí rune đầu tiên thoả hàm, hay -1. Hàm được truyền như giá trị, như callback của `findIndex`, khác là chạy trên rune (ký tự Unicode), không phải phần tử mảng.

**`sha256.Size`** là hằng 32 (byte) của gói `crypto/sha256`; dạng hex dài gấp đôi. Viết `2*sha256.Size` thay cho `64` để người đọc khỏi đoán con số.

## 4. Vì sao không làm cách khác

**Thêm hai chục layout vào `timeLayouts`** cho mỗi cách viết múi. `time.Parse` với `MST` đọc được tên viết tắt nhưng gán cho nó độ lệch **0** khi múi nguồn không biết tên đó: `10:00 CEST` thành `10:00 UTC`, sai hai giờ mà không lỗi. Tự tách múi rồi bỏ tên viết tắt thì giờ tính theo múi người vận hành khai.

**Coi trường đọc bằng `as: sha256` là đã chép, như mọi `set`.** Khi đó trong chuỗi bộ đọc và `windows_event`, `Hashes` biến khỏi `unmapped`: SHA-1, IMPHASH mất hẳn, và luật Sigma viết `Hashes|contains` không còn gì để tìm.

## 5. Thử phá

1. Trong `targets.go`, đổi `process.file.path` về `process(ev).File = &ocsf.File{Path: v.text}`. `TestDecl_SHA256_Skips` đỏ: `process.file` mất `Hashes`, vì đường dẫn ghi sau băm thay cả struct.
2. Trong `consumedBy`, bỏ vế `child(spec, "as").Value == "sha256"`. Parser `sysmon` không còn biên dịch được (`set reads "Hashes", so it does not stay in unmapped`, vì `keeps` nêu nó), và `TestDecl_SHA256_Skips` đỏ với `unmapped.h = ""`.
3. Trong `parsePlainTime`, thay `case len(zone) < 2 || …:` bằng `default:`. `TestDecl_PlainTimeForms` đỏ ở mọi ca tên viết tắt với `syntax: time is not a valid time`.

## 6. Tự kiểm

1. Nguồn khai múi UTC, dòng ghi `2026-12-30 10:00:00 +07`. `as: time` và `as: time_utc` ra giờ nào?
2. Vì sao một băm 65 chữ hex không được cắt lấy 64 chữ đầu?
3. `append` khi trường chính vắng mà trường phụ có chữ thì sao?

<details><summary>Đáp án</summary>

1. Cả hai ra `03:00:00Z`: múi viết trong dòng thắng, `loc` chỉ dùng khi dòng không nêu múi.
2. Nó không phải SHA-256. Cắt ra một giá trị trông đúng mà sai thì câu tra băm xấu không bao giờ khớp và không ai biết.
3. Không trường nào được ghi: `append` chỉ nối vào sau một giá trị chính. Trường phụ đã bị tính là "đã chép" nên không nằm ở `unmapped`.

</details>
