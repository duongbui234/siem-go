# Bài 05: Biên dịch một tệp cấu hình thành closure

> Mã đã đổi ở ticket 12: tra ô nay là `c.slot(from)`, lấy và trả khung là `Program.frame` và `Program.release`, vòng thử ca là `Program.apply` ([bài 12](12-xml-theo-luong.md)). Từ ADR-0065 vòng chạy các bước ghi là `caseProgram.run`, dùng chung cho ca có lớp và ca lớp 0 ([bài 40b](40b-gio-cua-thiet-bi.md)).

## 1. Ticket này làm gì

Trước đây thêm một loại log là viết Go rồi build lại. `decl.Compile` đọc một tệp YAML và trả ra một `*Program` thoả interface `parsers.Parser`, tức thứ `Normalizer` vốn đã biết chạy. Tệp được đọc **một lần**; lúc có log chỉ còn gọi hàm. Chưa parser nào đi đường này cho tới ticket 06.

```bash
go test -race -cover ./internal/normalize/decl/
# ok  …/internal/normalize/decl  coverage: 95.2% of statements
```

## 2. Đi theo một đầu vào

Tệp (phần đầu `id`, `version`, `author`, `license`, `read: [syslog]` lược đi):

```yaml
cases:
  - name: dia-chi
    when: {field: msg, regex: '^from (?P<ip>\S+)$'}
    class: 3002
    activity: 1
    set:
      src_endpoint.ip: {from: ip, as: ip}
      dst_endpoint.hostname: {from: host}
```

**Lúc biên dịch** (`compile.go`). Mỗi tên trường đọc được thành một số, gọi là *ô*:

```go
c := &compiler{slots: map[string]int{"host": slotHost, "app": slotApp, "msg": slotMsg}} // host:0 app:1 msg:2
// regex có nhóm (?P<ip>…) → c.slot("ip") cấp số mới                                    // ip:3
```

Rồi `step` biến dòng `src_endpoint.ip: {from: ip, as: ip}` thành một hàm:

```go
t, ok := targetFor(name)          // name = "src_endpoint.ip" → có trong bảng, kiểu kindIP
// … m["const"] không có, from = "ip" nằm trong readable
idx := c.slots[from]              // 3
convert, err := converter(t.kind, name, n, m["as"]) // kindIP + "ip" → hàm ParseAddr
return func(f *frame, ev *ocsf.Event) error {
	s := f.slots[idx]             // nhớ sẵn số 3, không tra tên "ip" nữa
	// …
	v, err := convert(s)          // nhớ sẵn hàm đổi
	// …
	t.set(ev, v)                  // nhớ sẵn chỗ ghi
	return nil
}, nil
```

Mọi thứ có thể sai (tên trường, kiểu, tên nhóm, regex) đã sai ở đây, kèm số dòng: `line 12: unknown field "user.nmae"`.

**Lúc chạy** (`decl.go`, `Parse`), với dòng `<86>1 2026-12-30T09:00:00Z web-01 sshd - - - from ::ffff:10.0.0.7`:

```go
m := syslog.Message{Msg: in.Payload}
if syslog.Detect(in.Payload) != 0 {   // có header → đọc: host web-01, app sshd, msg "from ::ffff:10.0.0.7"
	// …
}
f, ok := p.pool.Get().(*frame)        // khung 4 ô, lấy lại từ pool
f.slots[slotHost], f.slots[slotApp], f.slots[slotMsg] = m.Hostname, m.AppName, string(m.Msg)
for i := range p.cases {
	c := &p.cases[i]
	if !c.matches(f) {                // regex khớp → f.slots[3] = "::ffff:10.0.0.7"
		continue
	}
	ev := ocsf.Event{ClassUID: c.class, CategoryUID: c.class / 1000, /* … */} // 3002, 3, type_uid 300201
	for _, s := range c.steps {       // hai hàm đã dựng sẵn
		if err := s(f, &ev); err != nil {
			return syslog.BaseEvent(m), err // nhánh này không chạy
		}
	}
	return ev, nil                    // src_endpoint.ip "10.0.0.7", dst_endpoint.hostname "web-01"
}
```

Đổi dòng thành `from x`: regex vẫn khớp, `ParseAddr("x")` hỏng. `Parse` trả Base Event (`device.hostname` web-01, giờ giữ nguyên) cùng lỗi `syntax: src_endpoint.ip is not a valid ip`. Lỗi không chép chữ `x`, vì giá trị trong log không được đi vào log của siem-go.

## 3. Khái niệm Go mới

### Closure làm "lệnh đã dịch"

Hàm khai trong hàm giữ được biến bên ngoài nó (`idx`, `convert`, `t`), giống arrow function của TypeScript. Sau khi `step` trả về, ba biến đó vẫn sống vì closure còn trỏ tới. Cả chương trình là một slice các closure; chạy nó không có `switch` nào về "thao tác này là gì".

Bẫy quen thuộc của JavaScript `var` trong vòng lặp không còn ở Go: từ Go 1.22, mỗi vòng `for` có biến riêng, nên closure dựng trong vòng không cùng trỏ vào một biến.

### Kiểu hàm có tên

```go
type step func(f *frame, ev *ocsf.Event) error
```

Như `type Step = (f: Frame, ev: Event) => Error | null`. Có tên rồi thì `[]step` đọc ra được ý.

### `yaml.Node`: đọc ra cây thay vì struct

[Bài 22 giai đoạn 1](../giai-doan-1/22-yaml-nghiem-ngat.md) giải mã YAML thẳng vào struct. Ở đây cần **số dòng** cho mọi lỗi và cần từ chối alias, nên giải vào `yaml.Node` rồi tự đi cây:

```go
if n.Kind == yaml.AliasNode {
	return at(n, "YAML aliases are not allowed") // "line 7: …"
}
```

Alias cho phép vài dòng nở thành hàng tỉ nút khi giải vào struct. Giải vào `Node` thì alias chỉ là con trỏ, chưa nở ra, nên chặn được trước.

### Kiểm interface lúc biên dịch

```go
var _ parsers.Parser = (*Program)(nil)
```

Go không có `implements`: kiểu có đủ method là thoả interface. Dòng này bắt trình biên dịch kiểm ngay tại đây, để thiếu một method thì lỗi chỉ vào gói `decl` chứ không chỉ vào chỗ dùng.

## 4. Vì sao không làm cách khác

- **Giữ cây cấu hình, duyệt nó ở mỗi dòng.** Mỗi log phải tra tên trường và `switch` theo thao tác, và một tên gõ sai chỉ lộ khi có log đi vào đúng ca đó.
- **Cho viết biểu thức** (Starlark, CEL). Tệp của người lạ sẽ chạy được vòng lặp trong `normalizer`, và không kiểm được bằng máy là nó ghi trường nào.
- **Sinh mã Go lúc build.** Nhanh nhất, nhưng parser người dùng thêm khi đang chạy không đi đường đó được, thành hai đường phải giữ cho giống nhau.

## 5. Thử phá

Đã chạy cả ba, rồi trả mã về như cũ.

1. `decl.go`, `matches`: bỏ đoạn `if from < 0 { … }`. Nhóm tuỳ chọn không khớp cho chỉ số `-1`, bài đổ với `panic: … slice bounds out of range [:-1]`.
2. `decl.go`, `Parse`: ca đổi kiểu hỏng thì `continue` sang ca sau. Đỏ: `TestProgram_Failures/conversion_fails`.
3. `compile.go`, `oneCase`: cho ca đọc mọi ô đã cấp, kể cả nhóm của ca trước. Đỏ: `TestCompile_Rejects/group_of_another_case`.

## 6. Tự kiểm

1. Vì sao trường đọc được lại đổi thành số ô thay vì một `map[string]string` mỗi dòng?
2. Hai ca cùng đặt nhóm tên `ip`. Chúng dùng chung một ô. Có sợ ca này đọc nhầm giá trị của ca kia không?
3. `src_endpoint.port: {from: p, as: int}` bị từ chối lúc biên dịch. Vì sao không cứ nhận?
4. Vì sao `metadata.uid` không có trong `targets`?

<details>
<summary>Đáp án</summary>

1. Map phải cấp phát và băm tên ở mỗi dòng. Slice cỡ cố định lấy lại từ pool thì chỉ là ghi theo chỉ số.
2. Không. Ca chỉ đọc được nhóm của chính regex của nó, và regex khớp thì ghi đủ mọi nhóm của nó, kể cả nhóm tuỳ chọn (ghi rỗng).
3. `int` nhận tới 32 bit. Cổng chỉ tới 65.535, nên `as: port` chặn `70000` thay vì ghi một cổng không tồn tại.
4. Đó là trường của hệ thống, quyết định khử trùng và truy vết. Danh sách đóng nghĩa là tệp parser không có cách nào ghi nó (T-19).

</details>
