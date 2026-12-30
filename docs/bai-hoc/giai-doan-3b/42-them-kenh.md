# Bài 42: một bộ đọc, thêm kênh bằng tệp

## 1. Ticket này làm gì

Máy Windows gửi thêm kênh PowerShell (nội dung script, sự kiện 4104) và kênh `System` (cài dịch vụ, xoá nhật ký, tắt máy). Không có dòng Go nào mới trong đường xử lý: bộ đọc `windows_event` của ticket 12 đã đọc được mọi kênh, nên chỉ cần hai tệp parser, mẫu của chúng, và một dòng `channels` trong mẫu Fluent Bit.

```sh
go test -run 'TestContentParsers_F21/(powershell|windows)' ./internal/normalize/gate/   # sáu cổng
go test -run TestTrial_PowerShellScript_T39 ./internal/normalize/                      # che mật khẩu trong script
```

| Tệp | Việc |
|---|---|
| `content/parsers/powershell.yaml` | Hai kênh PowerShell, lớp 0, năm mẫu `mask` |
| `content/parsers/windows-system.yaml` | Kênh `System`, lớp 0 |
| `content/parsers/windows.yaml` | 1.2.0: `include` cả hai, nên nguồn vẫn khai một parser |
| `deploy/collectors/fluent-bit-windows.yaml` | Thu thêm ba kênh |

## 2. Đi theo một đầu vào

Sự kiện 4104, rút còn chỗ đáng xem:

```xml
…<EventID>4104</EventID>…<Channel>Microsoft-Windows-PowerShell/Operational</Channel>…
<Data Name='ScriptBlockText'>Connect-Server -Name fs01 -Password Kho-BAU-42 -Verbose</Data>…
```

Script có mật khẩu, và script được ghi **nguyên văn**. Trước khi bất cứ thứ gì đọc dòng này, `Normalizer.process` che hai lượt:

```go
hidden := !src.NoMask && maskRecord(&env)   // lượt 1, bước che chung (bài 10)
// …
if m, ok := p.(parsers.Masker); ok {        // lượt 2, bước mask của parser: p là parser "windows"
	if masked, changed := m.Mask(env.GetPayload()); changed {
```

Lượt 1 không che được gì ở đây: nó nhận cờ **hai** gạch (`--password x`), còn PowerShell viết một gạch. Lượt 2 chạy từng regex trong `mask`. Regex cho giá trị không nháy:

```text
(?i)\s-(?:Password|…|ClientSecret)(?:\s+|:)([^\s"'&;|<>$(){}@-][^\s"'&;|<>(){}]*)
          tên cờ, không bắt          dấu nối  nhóm 1: ký tự đầu            phần còn lại
```

`maskGroup` (`internal/normalize/decl/mask.go`) chỉ thay **nhóm 1**. Với đoạn script trên (chỉ số tính trong đoạn này cho dễ đọc; thật ra tính trên cả dòng XML):

```go
for n, loc := range re.FindAllSubmatchIndex(line, maxMaskMatches+1) { // một chỗ khớp: n = 0, loc = [25 46 36 46]
	// loc[0], loc[1] là cả chỗ khớp " -Password Kho-BAU-42"; loc[2], loc[3] là nhóm 1
	from, to := loc[2], loc[3]                                        // 36, 46
	if from < 0 || from == to || from < last {                        // không nhánh nào đúng
		continue
	}
	out = append(append(out, line[last:from]...), maskText...)        // mọi thứ trước byte 36, rồi "***"
	last = to                                                         // 46
}
return append(out, line[last:]...), true                              // nối " -Verbose…" vào cuối
```

Kết quả: `Connect-Server -Name fs01 -Password *** -Verbose`. Từ đây trở đi mọi nơi (dòng gốc, `ocsf_json`, `unmapped`) là bản đã che.

Rồi bộ đọc XML cho ra `event_key = "Microsoft-Windows-PowerShell/Operational/Microsoft-Windows-PowerShell/4104"`, và parser `windows` thử lần lượt các ca:

```yaml
- include: windows-security   # when: Security/…                      → không khớp
- include: sysmon             # when: Microsoft-Windows-Sysmon/…      → không khớp
- include: powershell         # when: …PowerShell/Operational/…       → khớp: class 0
- include: windows-system     # không xét nữa
```

Lớp 0 nên trường ở `unmapped`: tìm `unmapped.ScriptBlockText="*Connect-Server*"` là ra.

`include` mang theo cả `mask` của tệp được gộp. Vì vậy năm mẫu của PowerShell chạy trên **mọi** sự kiện của nguồn `windows`, kể cả dòng lệnh 4688 `powershell.exe -Password x`.

**Không che được:** `$p = 'x'; Connect -Password $p` (mật khẩu nằm ở phép gán cho tên khác), chuỗi ghép, `-EncodedCommand`, `net use \\fs01 x` (theo vị trí). Che theo mẫu thì luôn có chỗ lọt; chỗ đúng để chặn là ai được đọc sự kiện.

## 3. Khái niệm Go mới

**`regexp` của Go là RE2.** Không có lookahead như JavaScript. Muốn nói "giá trị không phải biến" thì không viết được `(?!\$)`, mà viết ký tự **đầu tiên** bằng một lớp loại trừ, rồi phần còn lại bằng lớp rộng hơn. Đổi lại, thời gian chạy tuyến tính theo độ dài dòng, nên người gửi log không làm regex chạy vô tận được (T-09).

**Chỉ số thay vì chuỗi.** Trong TypeScript, thay riêng một nhóm thường là:

```ts
line.replace(re, (match, secret) => match.replace(secret, "***")); // sai khi secret lặp trong match
```

`FindAllSubmatchIndex` trả vị trí byte của từng nhóm, nên thay đúng đoạn đó, không cần tìm lại.

**Nháy đơn trong YAML.** Chuỗi `'…'` của YAML không có `\`; một dấu `'` viết thành `''`. Nhờ vậy `\s`, `\$` trong regex đi nguyên tới Go.

## 4. Đọc thêm trong mã

`TestTrial_PowerShellScript_T39` (`internal/normalize/windows_test.go`) đi qua `normalize.Trial`, đúng đường của normalizer. Nó đòi ba điều cùng lúc: bí mật biến mất, `$cred` còn nguyên, và XML vẫn đọc được (chỗ che không ăn qua thẻ).

## 5. Thử phá

Đã thử cả ba ngày 30/12/2026; mỗi cái làm test đỏ, rồi trả lại:

1. Bỏ cả khối `mask` của `powershell.yaml`. `TestTrial_PowerShellScript_T39` đỏ (`s3cret-tran` còn trong sự kiện và năm chỗ nữa); cổng 3 của `powershell` và `windows` đỏ vì mẫu đòi `***`.
2. Bỏ `$` và `(` khỏi lớp loại trừ của ký tự đầu. Ca "biến và biểu thức" đỏ: `-Password $cred -Token (Get-Secret x)` thành `-Password *** -Token *** x)`, người điều tra không còn thấy mật khẩu lấy từ đâu.
3. Bỏ dòng `- include: powershell` khỏi `windows.yaml`. Cổng 3 của `windows` đỏ: `no case of parser windows matches`. Sự kiện vẫn vào kho nhưng mang `parse_error = syntax`, không được che theo mẫu PowerShell.

## 6. Tự kiểm

1. Vì sao `-Password x` cần một mẫu riêng trong khi `--password x` thì không?
2. Một máy không cài PowerShell Script Block Logging thì tìm được gì?
3. Vì sao ca `powershell` so cả bên phát (`…/Microsoft-Windows-PowerShell/`) chứ không chỉ tên kênh?

<details>
<summary>Đáp án</summary>

1. Bước che chung nhận cờ hai gạch của dòng lệnh kiểu Unix; một gạch thì quá rộng cho mọi nguồn (`-p 8080`), nên nó nằm ở parser của PowerShell.
2. Kênh vẫn có sự kiện (4103, 400…), nhưng không có đủ nội dung script ở 4104. Đó là cài đặt của Windows, không phải của siem-go.
3. Ai trên máy cũng ghi được sự kiện với mã bất kỳ; so cả bên phát thì sự kiện giả khó được tính là đọc được hơn (T-81).

</details>
