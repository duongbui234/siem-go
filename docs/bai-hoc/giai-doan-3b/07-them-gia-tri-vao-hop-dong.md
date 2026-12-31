# Bài 07: Thêm một nghĩa mới vào hợp đồng dữ liệu mà không phá người đọc cũ

## 1. Ticket này làm gì

Trước ticket này, `sshd` chỉ biết hai câu trả lời cho một dòng: "đây là đăng nhập" hoặc "tôi không đọc được" (`parse_error = syntax`). Dòng mở phiên hay đóng kết nối rơi vào câu thứ hai, nên trang nguồn của một máy Linux gần như toàn "hỏng" (TD-39). Nay có câu trả lời thứ ba, "đọc được, chưa có lớp OCSF": `class_uid = 0` và `parse_error` rỗng. Trang nguồn và `siemctl source health` đếm hai số riêng.

```bash
go test -count=1 -v -run 'TD39|TestSshd_ReadButNoClass|TestSshd_StrangeStaysBroken' \
  ./content/ ./internal/normalize/decl/
# --- PASS: TestShippedSSHD_ReadsLoggen_TD39  2.000 dòng của loggen, không dòng nào mang parse_error
# --- PASS: TestSshd_ReadButNoClass         mỗi dạng đã liệt kê: class 0, không lỗi
# --- PASS: TestSshd_StrangeStaysBroken     dòng đăng nhập đổi dạng: vẫn ErrSyntax
```

## 2. Đi theo một đầu vào

Dòng syslog:

```text
<86>Dec  3 10:40:00 web-01 sshd[1100]: Connection closed by 10.0.1.5 port 51514
```

**Bước 1: tệp parser.** `content/parsers/sshd.yaml` có ba ca đăng nhập, rồi tới các ca lớp 0:

```yaml
  - name: ket-noi
    when: {field: msg, regex: '^(?:error: )?(?:Connection (?:closed|reset) by |Connection from |Disconnected from |…)'}
    class: 0
```

Lúc nạp, `compiler.classlessCase` (`decl/compile.go`) biên dịch ca này. Nó chỉ nhận `name`, `when`, `class` (và `keeps`, rồi từ [ADR-0065](../../adr/0065-ca-chua-co-lop-duoc-dat-gio-thiet-bi.md) thêm `set` chỉ có `time`, xem [bài 40b](40b-gio-cua-thiet-bi.md)):

```go
for _, key := range []string{"activity", "sample"} {       // ca ket-noi không có khoá nào trong hai
	if m[key] != nil {
		return at(m[key], "case %q has class 0 (read, but no class yet), so it cannot have %q", cp.name, key)
	}
}
if m["when"] == nil { /* … */ }                             // có when
groups, err := c.condition(m["when"], cp)                   // dịch regex thành hàm so, trả tên các nhóm
if err := c.deviceTime(m["set"], cp, groups); /* … */       // ket-noi không có set: không thêm bước nào
```

**Bước 2: chọn ca.** `Program.parse` (`decl/decl.go`) đọc header syslog, được `host = "web-01"`, `app = "sshd"`, `msg = "Connection closed by 10.0.1.5 port 51514"`, rồi gọi `apply`:

```go
for i := range p.cases {             // xac-thuc, hong-ten-co-dau-cach, sai-ten-nguoi-dung: không khớp
	c = &p.cases[i]
	if !c.matches(f) {
		continue
	}
	// … drop, sample: không có ở ca này
	if c.class == ocsf.ClassBase {    // ket-noi khớp, ClassBase == 0 → vào nhánh này
		return c, ev, c.run(f, &ev)   // không có bước nào: ev còn rỗng, lỗi nil
	}
	// … dựng sự kiện có lớp (đăng nhập đi đường này)
}
return nil, ev, nil                   // không ca nào khớp: c == nil
```

**Bước 3: người gọi quyết định nghĩa.** Vẫn trong `parse`:

```go
c, ev, err := p.apply(f, in)
switch {
case c == nil:                  // không: ta có ca ket-noi
	return syslog.BaseEvent(m), fmt.Errorf("%w: …", parsers.ErrSyntax, p.name)
case errors.Is(err, parsers.ErrDropped), errors.Is(err, parsers.ErrSampled):
	return ocsf.Event{}, err
case err != nil:
	return syslog.BaseEvent(m), err
case c.class == ocsf.ClassBase: // đúng nhánh này
	return withDeviceTime(syslog.BaseEvent(m), ev.Time), nil // ev.Time = 0 → giữ giờ header
}
```

`c == nil` và ca lớp 0 trả **cùng một sự kiện**. Khác nhau đúng một thứ: lỗi.

**Bước 4: ra khỏi `normalizer`.** `Normalizer.process` thấy không có lỗi nên `parse_error` rỗng và đếm bản ghi là `event`. Sự kiện thật của dòng này, cạnh dòng đăng nhập đổi dạng `Failed password for root from 45.9.1.2:51234 ssh2`:

```text
Connection closed …      class=0 parse_error=""       parser=sshd/1.3.0  unmapped={"app_name":"sshd","proc_id":"1100"}
Failed password …:51234  class=0 parse_error="syntax" parser=sshd/1.3.0  unmapped={"app_name":"sshd","proc_id":"1100"}
```

**Bước 5: người đọc.** `storage/sources.go` đếm hai thứ bằng hai điều kiện không giao nhau:

```sql
countIf(parse_error != ''),                   -- hỏng:        dòng Failed ở trên
countIf(class_uid = 0 AND parse_error = ''),  -- chưa có lớp: dòng Connection closed
```

Không có cột mới và không có giá trị mới. Người đọc cũ chỉ hỏi `parse_error != ''` (dashboard `nguon-log`, câu tìm `parse_error=*`) vẫn đúng, và giờ đúng hơn: các dòng phiên tự rơi ra khỏi kết quả. Người đọc nào hiểu `class_uid = 0` là "hỏng" thì sai, nên phải đi tìm và sửa: trang nguồn, `source health`, sáu cổng, một bài thử của dashboard.

Sự kiện **đã** vào kho không được viết lại. Chúng vẫn mang `syntax`, và vẫn đúng với nghĩa lúc được ghi.

## 3. Khái niệm Go mới

### Zero value làm nghĩa, và cái giá của nó

`ocsf.ClassBase` là `0`, cũng là zero value của `uint32` ([bài 3A-03](../giai-doan-3a/03-zero-value-khong-quyen.md) dạy zero value). Nghĩa là `ocsf.Event{}` chưa điền gì cũng "là lớp 0". Ở đường parser điều đó ổn vì nghĩa mới cần **hai** điều kiện, và điều kiện kia do lỗi trả về quyết định. Ở tệp mẫu thì không ổn: người viết mẫu quên `class_uid` không được tính là khai "lớp 0". `noClass` (`gate/samples.go`) vì vậy đòi khoá phải có mặt:

```go
func noClass(fields map[string]any) bool {
	n, ok := fields["class_uid"].(json.Number) // thiếu khoá → map trả nil → khẳng định kiểu cho ok = false
	return ok && n.String() == "0"
}
```

`fields["class_uid"]` của khoá không có trả zero value của `any`, là `nil`. Dạng hai kết quả `x.(T)` không panic mà trả `ok = false`. TypeScript phân biệt `undefined` với `0` ngay trong kiểu; Go thì phải hỏi "có khoá không" hoặc dùng con trỏ.

### `maps.Clone` trước khi xoá

Cổng 6 chạy mẫu của bản parser **đang chạy** bằng bản mới. Một dòng được nâng từ "chưa có lớp" lên có lớp là tiến bộ, không phải hỏng, nên `checkPrevious` (`gate/gate.go`) bỏ năm trường của lớp khỏi điều mẫu cũ đòi:

```go
if noClass(want) && !noClass(got) {
	want = maps.Clone(want) // bản chép: không sửa bảng mà người gọi còn giữ
	maps.DeleteFunc(want, func(field string, _ any) bool { return slices.Contains(classFields, field) })
}
```

Map trong Go là tham chiếu, giống object trong JavaScript: xoá khoá trên `want` gốc là xoá luôn trong tệp mẫu đang giữ. `maps.Clone` là chép nông, như `{...want}`. `maps.DeleteFunc` xoá mọi khoá mà hàm trả `true`, và được phép xoá trong lúc duyệt.

### Thứ tự nhánh của `switch` không điều kiện

`switch { case …: }` xét từ trên xuống và dừng ở nhánh đúng đầu tiên, không rơi xuống nhánh sau như `switch` của JavaScript. `case c == nil` phải đứng đầu: mọi nhánh sau đọc `c.class` hay dựa vào việc đã có ca. Đảo nó xuống dưới `c.class == ocsf.ClassBase` là panic ở dòng đầu tiên không ca nào nhận.

## 4. Vì sao không làm cách khác

- **Thêm giá trị `parse_error = no_class`.** Mọi người đọc đang viết `parse_error != ''` sẽ đếm dòng phiên là hỏng như cũ, tức TD-39 không được trả ở đúng những chỗ đã viết sẵn. Người dùng cũng có những câu như vậy mà ta không sửa được.
- **Thêm cột mới.** Đúng nhưng đắt: migration kho, protobuf, mọi đường ghi, chỉ để giữ một bit đã suy được từ hai cột đang có.
- **Một ca nhận hết ở cuối `sshd.yaml`** (`regex: '.'`, `class: 0`). Không phải giữ danh sách dạng dòng. Cái mất: ngày OpenSSH đổi chữ trong dòng đăng nhập, mọi lần đăng nhập thành "chưa có lớp", luật dò mật khẩu im, và con số "hỏng" vẫn bằng 0. ADR-0050 cấm, và phần 5 cho thấy vì sao một mình cổng không giữ nổi điều đó.

## 5. Thử phá

Cả ba đã chạy ngày 30/12/2026.

**1. Ca lớp 0 rộng quá một chút.** Trong `sshd.yaml`, thêm `Accepted |Failed |` vào đầu nhóm của ca `ket-noi`. Rồi:

```bash
go test -count=1 ./internal/normalize/...
go run ./cmd/siemctl parser test content/parsers/sshd.yaml content/parsers/samples/sshd.ndjson
```

`siemctl parser test` báo **cả sáu cổng đạt**, golden vẫn xanh. Chỉ một bài đỏ:

```text
--- FAIL: TestSshd_StrangeStaysBroken
    sshd_test.go: sshd: "Failed password for root from 45.9.1.2:51234 ssh2": class 0, <nil>; muốn ErrSyntax
```

Bài học: cổng chạy trên mẫu và dòng rác, nên nó không biết dòng đăng nhập **ngày mai** trông ra sao. Thứ giữ chỗ đó là một bài thử viết tay. (Thay cả regex bằng `'.'` thì cổng 4 bắt được: `junk line 1 was read as class 0`, và bốn ca đứng sau không còn mẫu nào tới.)

**2. Bỏ nhánh lớp 0 của Windows.** Trong `parseWindows` (`decl/decl.go`), xoá hai dòng `case c.class == ocsf.ClassBase: return windowsBase(w), nil`. Trình biên dịch không kêu gì. Nhưng `apply` trả `ev` rỗng cho ca lớp 0, nên sự kiện mất giờ và máy:

```text
--- FAIL: TestWinEvent_ForgedAndUnknown    Base Event mất giờ, máy hay trường
--- FAIL: TestProcess_SysmonColumns        cột sai
--- FAIL: TestContentParsers_F21           sysmon, windows-security, windows: 5 of 6 gates passed
```

**3. Để cổng 5 đếm cả mẫu lớp 0.** Trong `gate/values.go`, đổi `if !p.ok || noClass(p.flat)` thành `if !p.ok`:

```text
--- FAIL: TestContentParsers_F21/sshd        only 19 of 25 addresses, users, hosts and processes are mapped
--- FAIL: TestContentParsers_F21/linux-auth  only 36 of 50 …
```

Địa chỉ trong `Connection closed by 10.0.1.5` không nằm ở trường nào, và đúng là vậy: ca đó không hứa ánh xạ gì.

Nhớ hoàn lại: `git checkout -p` từng tệp, hoặc hoàn tác trong trình soạn thảo. Đừng `git checkout` cả tệp nếu bạn đang có thay đổi khác.

## 6. Tự kiểm

1. Vì sao `parse` trả `syslog.BaseEvent(m)` ở cả nhánh `c == nil` lẫn nhánh lớp 0, mà trang nguồn vẫn đếm khác nhau?
2. Vì sao ca của Windows được nhận hết (cả kênh), còn ca của `sshd` thì không?
3. Người dùng có parser `include: sshd` kèm một ca riêng cho `Connection closed` đứng sau dòng `include`. Sau khi nâng cấp chuyện gì xảy ra?
4. Một sự kiện ghi trước ticket này, mở phiên `sshd`, được đếm vào cột nào hôm nay?

<details>
<summary>Đáp án</summary>

1. Sự kiện giống nhau, lỗi khác nhau. `Normalizer` lấy lỗi làm `parse_error`, và hai câu `countIf` phân biệt bằng cột đó.
2. Bộ đọc XML tự báo lỗi khi sự kiện hỏng định dạng, nên tới được ca cuối là một sự kiện đã đọc trọn, mọi trường có tên. Với dòng chữ, "không ca nào khớp" là tín hiệu duy nhất cho biết định dạng đã đổi.
3. Ca lớp 0 của `sshd` được chèn đúng chỗ `include`, đứng trước ca riêng, nên ca riêng không còn được thử: dòng thành lớp 0 và luật dựa vào ca đó thôi thấy nó. Phải chuyển ca riêng lên trước `include` (LLD 11 mục 3.12).
4. Cột "hỏng": nó mang `parse_error = syntax` từ lúc ghi và không ai viết lại. Nó rời khỏi số đó khi ra khỏi cửa 24 giờ.

</details>
