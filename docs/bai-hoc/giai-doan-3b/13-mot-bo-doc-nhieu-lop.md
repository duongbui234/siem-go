# Bài 13: Một bộ đọc, nhiều lớp OCSF

## 1. Ticket này làm gì

Thêm parser `sysmon` cho năm loại sự kiện Sysmon (tạo tiến trình, kết nối mạng, tạo tệp, đặt giá trị registry, hỏi DNS) và parser `windows` gộp nó với `windows-security`, cho máy gửi cả hai kênh qua một kết nối. **Chưa thử trên máy Windows thật.**

Ticket này cũng sửa một chỗ thiếu từ trước: cột `dst_ip`, `dst_port` chưa từng được điền cho sự kiện của parser, nên `dst_endpoint.ip=…` không tìm ra sự kiện nào.

```bash
siemctl source create may-ke-toan -parser windows
# gửi XML từ máy Windows, rồi:
siemctl query 'class_uid=1007 process.cmd_line CONTAINS "-enc"'
siemctl query 'class_uid=4001 dst_endpoint.ip="45.9.0.0/16" | stats count by process.name'
go test -race ./internal/normalize/...
```

## 2. Đi theo một đầu vào

Một kết nối mạng (Sysmon 3, rút gọn phần `System`):

```xml
<System><Provider Name='Microsoft-Windows-Sysmon'/><EventID>3</EventID>
  <Channel>Microsoft-Windows-Sysmon/Operational</Channel><Computer>WIN-01.corp.example</Computer></System>
<EventData><Data Name='Image'>C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe</Data>
  <Data Name='User'>CORP\an</Data><Data Name='Protocol'>tcp</Data><Data Name='Initiated'>true</Data>
  <Data Name='SourceIp'>10.0.0.15</Data><Data Name='DestinationIp'>45.9.1.2</Data>
  <Data Name='DestinationPort'>80</Data></EventData>
```

```text
winevent.Parse            → Key "Microsoft-Windows-Sysmon/Operational/Microsoft-Windows-Sysmon/3"
ca sysmon-tien-trinh (…/1)→ không khớp
ca sysmon-ket-noi    (…/3)→ khớp: class 4001, activity 1
  user.name, as: basename           → CORP\an → "an"           (unmapped.User giữ "CORP\an")
  actor.process.name, as: basename  → "powershell.exe"
  dst_endpoint.ip, as: ip           → 45.9.1.2
  connection_info.direction_id, map → "true" → 2 (đi ra ngoài)
columns()                 → process_name = actor.process.name   (sự kiện này không có "process")
                            dst_ip = ::ffff:45.9.1.2, dst_port = 80
```

Cùng `winevent.Parse` đó đọc cả năm loại. Khác nhau chỉ ở tệp [sysmon.yaml](../../../content/parsers/sysmon.yaml): ca nào khớp thì quyết định lớp OCSF và trường nào đi đâu.

| Sysmon | Lớp OCSF | Ai là chủ thể |
|---|---|---|
| 1 | 1007 Process Activity | `process` là tiến trình **mới**, `process.parent_process` là tiến trình gọi nó |
| 3, 11, 13, 22 | 4001, 1001, 201002, 4003 | `actor.process` là tiến trình **đã làm** việc đó |

Người tìm viết `process.name=powershell.exe` ở cả hai trường hợp, nên [`columns`](../../../internal/normalize/normalize.go) lấy `process.name`, không có thì `actor.process.name`.

### Mật khẩu nằm ở hai phần tử

Sự kiện 13 viết tên giá trị registry ở `TargetObject` và nội dung ở `Details`. Với tự đăng nhập của Windows:

```text
<Data Name='TargetObject'>HKLM\…\Winlogon\DefaultPassword</Data>   → password = true
<Data Name='Details'>hunter2</Data>                                → password, nên che: ***
```

Che theo mẫu không thấy gì ở dòng thứ hai: `hunter2` không có khoá nào đi kèm. [`maskXML`](../../../internal/normalize/secrets.go) vốn đi lần lượt qua từng đoạn chữ, nên chỉ cần nhớ một cờ từ phần tử trước.

## 3. Khái niệm Go mới

### `switch` không biểu thức, và không có `?.`

```go
switch {
case ev.Process != nil:
	c.ProcessName = validUTF8(ev.Process.Name)
case ev.Actor != nil && ev.Actor.Process != nil:
	c.ProcessName = validUTF8(ev.Actor.Process.Name)
}
```

`switch` không có biểu thức là một chuỗi `if … else if` viết thẳng cột; nhánh đúng đầu tiên chạy, không rơi xuống nhánh sau. TypeScript viết `ev.process?.name ?? ev.actor?.process?.name`; Go không có `?.`, đọc qua con trỏ `nil` là `panic`, nên từng tầng phải hỏi. Các trường là **con trỏ** để `json:",omitempty"` bỏ hẳn cả nhánh khi sự kiện không có nó: struct lồng theo giá trị thì luôn được ghi ra, rỗng.

### Mảng `[16]byte` và slice

```go
ip := a.As16() // [16]byte: một mảng, gán và trả về đều chép cả 16 byte
return ip[:]   // []byte: slice trỏ vào mảng ip
```

`ip` là biến cục bộ mà slice trả về còn trỏ tới. Trong C đó là lỗi; trong Go trình biên dịch thấy biến "thoát" ra khỏi hàm (escape analysis) và đặt nó trên heap. Cái giá là một lần cấp phát cho mỗi địa chỉ.

## 4. Vì sao không làm cách khác

- **Mỗi loại sự kiện một bộ đọc viết bằng Go.** Bộ đọc là chuyện định dạng (XML), còn lớp OCSF là chuyện nội dung. Tách vậy thì thêm một loại Sysmon là thêm mười dòng YAML, không đụng mã đọc byte của người lạ.
- **Chọn ca bằng `EventID`.** Sysmon 1, sự kiện 1 của chương trình khác và một sự kiện giả ở kênh `Application` đều mang mã 1. `event_key` có cả kênh và bên phát (bài 12).
- **Chép ca của hai tệp vào `windows.yaml`.** Hai bản sẽ lệch nhau ở lần sửa đầu tiên. `include` giữ một nguồn.
- **Che mọi giá trị registry có tên đuôi `password`.** Kẻ tấn công đặt tên giá trị ở khoá tự chạy là `password` thì đường dẫn mã độc bị che, luật không thấy. Danh sách đích danh hai giá trị của Winlogon không mở đường đó. **Cái mất:** mật khẩu phần mềm khác cất trong registry vẫn lọt vào kho.

## 5. Thử phá

Đã thử cả ba ngày 30/12/2026:

1. Trong [sysmon.yaml](../../../content/parsers/sysmon.yaml), ca `sysmon-tien-trinh`, đảo `Image` với `ParentImage`. Cổng 3 đỏ: `sample 1: process.file.path = "…WINWORD.EXE", want "…powershell.exe"`, và `TestProcess_SysmonColumns` đỏ. Cổng 4 **không** đỏ: nó đổi chỗ hai giá trị trong dòng rồi xem trường có đi theo không, mà parser đảo đều thì vẫn đi theo. Chỉ mẫu, do người viết khai, mới biết cái nào là cha.
2. Trong [`columns`](../../../internal/normalize/normalize.go), bỏ dòng gán `c.DstIp, c.DstPort`. `TestProcess_SysmonColumns` đỏ: thiếu `45.9.1.2` và `10.0.0.15`.
3. Trong [`maskXML`](../../../internal/normalize/secrets.go), bỏ `secret = secret || password`. `TestProcess_SysmonRegistryPassword_T39` đỏ.

## 6. Tự kiểm

1. Sự kiện Sysmon 3 đi vào nhà (`Initiated=false`): `dst_endpoint` là máy nào?
2. Vì sao lớp 201002 có `category_uid` là 1 chứ không phải 201?
3. `query.hostname` được viết thường, còn `unmapped.QueryName` thì không. Vì sao giữ cả hai?

<details>
<summary>Đáp án</summary>

1. Vẫn là `DestinationIp` như Sysmon viết; chiều chỉ nằm ở `connection_info.direction_id` (1: đi vào). Parser không đoán lại đầu nào là máy mình.
2. 201002 là lớp của phần mở rộng Windows: số là `mã phần mở rộng × 100000 + lớp`. Nhóm nằm ở `201002 % 100000 / 1000 = 1`.
3. Tên miền không phân biệt hoa thường nên dạng viết thường để đối chiếu với danh sách IOC; dạng gốc là bằng chứng và là thứ luật Sigma đọc (cách viết hoa lộn xộn cũng là một dấu hiệu).

</details>
