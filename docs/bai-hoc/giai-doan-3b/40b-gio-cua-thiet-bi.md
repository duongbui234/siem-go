# Bài 40b: Giờ của thiết bị cho dòng chưa có lớp

Mã: [`internal/normalize/decl`](../../../internal/normalize/decl/compile.go) (`deviceTime`, `withDeviceTime`, `CaseOf`), [`gate.go`](../../../internal/normalize/gate/gate.go) (`checkDeviceTime`). Quyết định: [ADR-0065](../../adr/0065-ca-chua-co-lop-duoc-dat-gio-thiet-bi.md). Trả TD-106. Đọc [bài 07](07-them-gia-tri-vao-hop-dong.md) trước: ca `class: 0` là gì.

## 1. Việc này làm gì

Cảnh báo IDS của Suricata, log UTM của FortiGate, bản ghi auditd, dòng CEF và LEEF không có `dst` đều là "đọc được, chưa có lớp". Trước đây ca đó không được ghi gì, nên sự kiện mang giờ header, không có header thì giờ nhận: nạp lại tệp của tuần trước thì dòng thời gian sai. Giờ ca lớp 0 được `set` đúng một đích là `time`, và năm parser đi kèm dùng nó.

```bash
go test ./internal/normalize/ -run WrongClock_ClassZero_T28 -v
# --- PASS: TestNormalize_WrongClock_ClassZero_T28/nạp_bù_ba_tháng
# --- PASS: TestNormalize_WrongClock_ClassZero_T28/tương_lai_xa
# --- PASS: … (5 bài con)
```

## 2. Đi theo một đầu vào

Một cảnh báo Suricata đi qua syslog. Giờ ở header và giờ trong JSON lệch nhau:

```text
<174>Dec 30 10:00:10 ids01 suricata[812]: {"timestamp":"2026-12-30T10:00:07.123456+0700","event_type":"alert",…}
```

Lúc nạp parser, `compiler.classlessCase` gọi `deviceTime` cho khoá `set`:

```go
names, specs, err := entries(n)                    // names = [time], specs = [{from: timestamp, as: time}]
if len(names) != 1 || names[0].Value != "time" {   // một đích, tên time → không vào nhánh này
	return at(n, "case %q has class 0 (read, but no class yet), so set can only give %q", cp.name, "time")
}
if _, err := fields(specs[0], "from", "as"); err != nil { // chỉ from và as; const, split, map là khoá lạ
	return err
}
// …
s, err := c.step(cp.branch, names[0], specs[0], readable) // cùng hàm biên dịch bước như ca có lớp
cp.steps, cp.writes = []step{s}, []string{"time"}
```

Lúc đọc dòng, `canh-bao-ids` khớp và `Program.apply` chạy bước đó:

```go
if c.class == ocsf.ClassBase {   // cảnh báo là lớp 0 → vào nhánh này
	return c, ev, c.run(f, &ev)  // chạy đúng một bước: ev.Time = 1798599607123 (03:00:07.123Z)
}
```

`ev` không mang gì ngoài `Time`. Đường chuỗi bộ đọc (`finish` trong `chain.go`) dựng Base Event từ header rồi đè giờ lên:

```go
return withDeviceTime(chainBase(l, &f.fields), ev.Time), nil
// chainBase: time = 1798624810000 (header, 10:00:10Z), device.hostname = ids01
// withDeviceTime: ev.Time != 0 → time = 1798599607123 (timestamp, 03:00:07.123Z)
```

Hai dòng khác đi nhánh khác:

```text
{"timestamp":"khong phai gio","event_type":"alert"}
  → bước đổi kiểu hỏng → apply trả lỗi → parse_error = syntax, giờ header (ở đây không header: time = 0, Normalizer lấy giờ nhận)

<174>Dec 30 10:00:10 ids01 suricata[812]: {"event_type":"alert"}
  → timestamp vắng → bước không ghi gì → ev.Time = 0 → withDeviceTime giữ giờ header 10:00:10Z
```

Giờ đọc được vẫn đi qua `pickTime` của Normalizer: quá tương lai 15 phút hay cũ hơn 365 ngày thì lấy giờ nhận và bật `time_suspect` (T-28). Không có đường riêng cho lớp 0.

## 3. Khái niệm Go mới

**`||` cắt ngắn để giữ chỉ số.** `len(names) != 1 || names[0].Value != "time"`: khi `set: {}` thì `len(names)` là 0, vế trái đúng và Go **không** xét `names[0]`. Giống `||` của TypeScript, khác ở hậu quả: TypeScript cho `names[0]` là `undefined` rồi lỗi ở `.Value`, Go `panic: index out of range` ngay ở `names[0]`.

**Hai kết quả `(deviceTime, ok bool)`.** `Program.CaseOf` trả "có phải nhánh của một ca" và "ca đó có đặt giờ không". Một `bool` không đủ: cổng cần phân biệt nhánh ca không đặt giờ với nhánh của bảng `map`. TypeScript hay trả `boolean | undefined`; Go trả cặp, người gọi buộc phải viết cả hai tên:

```go
if timed, ok := program.CaseOf(b); ok && timed {
```

**Con trỏ tới phần tử slice.**

```go
for i := range p.cases {
	if c := &p.cases[i]; c.branch == branch {   // &p.cases[i]: trỏ vào phần tử, không chép
		return c.class == ocsf.ClassBase && len(c.steps) > 0, true
	}
}
```

Viết `for _, c := range p.cases` thì mỗi vòng **chép** cả `caseProgram` (hàng chục byte, kèm mảng điều kiện). TypeScript không có chuyện này vì object luôn là tham chiếu. `if c := …; điều kiện` là câu lệnh khởi tạo trong `if`: `c` chỉ sống trong khối `if`.

**Zero value làm "không có".** `withDeviceTime` coi `ev.Time == 0` là "ca không đặt giờ". Dùng được vì 0 ở đây là 01/01/1970, giờ không log nào mang; nếu cũ tới vậy thì T-28 cũng loại.

## 4. Vì sao không làm cách khác

**Đọc giờ ở mã, không qua parser.** Normalizer tự tìm trường `timestamp`, `eventtime`, `rt` trong `unmapped`: không phải đổi tệp parser. Nhưng khi đó tên trường nằm trong Go, parser của người dùng không dùng được, và một trường trùng tên ở định dạng khác bị đọc nhầm thành giờ.

**Cho ca lớp 0 `set` mọi đích.** Tiện cho tìm kiếm cảnh báo theo IP. Nhưng sự kiện lớp 0 có cột chuẩn là một lớp nửa vời: luật viết theo lớp không thấy nó, còn bộ đếm "chưa có lớp" mất nghĩa. ADR-0065 chỉ mở đúng `time`.

**Cổng không chặn hết.** Cổng 3 và 4 đòi mẫu nêu `time` khác giờ nhận, không phân biệt được giờ do `set` đọc với giờ header. Với parser đi kèm, `TestContent_ClasslessTimeFromLine` đòi mỗi ca đặt giờ có một mẫu mà hai giờ khác nhau.

## 5. Thử phá

1. Xoá khối `set:` của ca `canh-bao-ids` trong `content/parsers/suricata.yaml`, chạy `go test ./content/`: đỏ ở `TestContent_ClasslessTimeFromLine` với `chỉ soát 5 ca lớp 0 đặt time`. Ca mất bước ghi thì không còn là ca "đặt giờ".
2. Trong `finish` (`chain.go`), trả `chainBase(l, &f.fields)` không qua `withDeviceTime` (thêm `_ = ev` để còn biên dịch). `go test ./internal/normalize/decl/`: `TestDecl_ClasslessTime/json_đặt_giờ_của_dòng` đỏ, `giờ 1798621200000 … muốn … 1798615800000`.
3. Trong `deviceTime`, bỏ `len(names) != 1 ||`. `TestCompile_Rejects/class_0_with_empty_set` không chỉ đỏ mà **panic** `index out of range [0] with length 0`: vế đó vừa là luật, vừa là thứ giữ `names[0]`.

## 6. Tự kiểm

1. Một dòng LEEF không có `dst`, `devTime` là chuỗi rác. Sự kiện ra sao?
2. Vì sao trường `timestamp` vẫn ở `unmapped` sau khi đã dùng làm giờ?
3. Người viết parser đặt `set: {time: {from: event_time, as: time}}` cho ca lớp 0, mẫu cũ nêu giờ header. Chuyện gì xảy ra lúc tải lên?

<details><summary>Đáp án</summary>

1. Base Event giờ header (không có thì giờ nhận), `parse_error = syntax`. Trước ADR-0065 dòng đó không có lỗi, vì không ai đọc `devTime`.
2. Ca lớp 0 không tiêu thụ trường nào: nó chưa biết sự kiện là gì, nên giữ nguyên mọi thứ đã đọc để tìm được.
3. Cổng 6 đỏ (`old sample …: time = …, want …`): mẫu của bản **đang chạy** nằm trong kho và không sửa được, mà bản mới cho dòng đó một giờ khác. Đường đi là hai bước: tải lại đúng parser cũ với mẫu bỏ `time` ở sự kiện lớp 0 (nội dung parser không đổi nên qua cổng 6), rồi mới tải parser có `set.time` (TD-124).

</details>
