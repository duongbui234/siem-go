# Bài 33: Luật tức thời hay luật theo lịch

## 1. Ticket này làm gì

Đưa bộ luật đi kèm lên 30 luật phát hiện (cộng luật thử của `siemctl smoke`). 15 luật mới đều ở chế độ ghi nhận; 14 cái là luật tức thời, một cái theo lịch. Không có mã Go mới: luật là tệp YAML, và mẫu của nó là dòng log thô đi qua parser thật.

Ticket 62 thêm luật phát hiện thứ 31, `quet-cong` ([bài 62](62-luat-quet-cong.md)).

```bash
make rules-check
# windows-doc-lsass                  2/2    4/4
# dns-du-lieu-qua-ten-mien           2/2    2/2
# samples: 133 passed, 0 failed
```

## 2. Câu hỏi để chọn loại

**Một sự kiện có đủ để kết luận không?**

| | Tức thời (`kind: realtime`) | Theo lịch (`every`, `window`) |
|---|---|---|
| Chạy ở | `matcher`, trên từng sự kiện lúc nó tới | `jobs`, một câu ClickHouse mỗi `every` |
| Viết được | bộ lọc, `where`, `eval`, `lookup` | bộ lọc, `where`, `stats` |
| Chống kêu lặp | `cooldown` | cửa sổ gối nhau (`step`) và `cooldown` |
| Ví dụ | đọc bộ nhớ `lsass` | 20 tên miền dài trong 10 phút |

"Xoá bản sao lưu" là một dòng lệnh: chờ một phút để hỏi ClickHouse là chờ mã độc mã hoá thêm một phút. "Đưa dữ liệu ra qua DNS" thì một câu hỏi tên dài chẳng nói gì, hai mươi câu mới nói.

## 3. Đi theo một đầu vào

Sysmon ghi một tiến trình mở `lsass.exe` (mã 10). Parser `sysmon` chưa có ca cho mã này nên nó thành sự kiện lớp 0, mọi trường ở `unmapped`:

```text
class_uid=0
unmapped.Channel       = Microsoft-Windows-Sysmon/Operational
unmapped.EventID       = 10
unmapped.SourceImage   = C:\Users\an\Downloads\m.exe
unmapped.TargetImage   = C:\Windows\System32\lsass.exe
unmapped.GrantedAccess = 0x1010
```

Câu của `windows-doc-lsass`:

```text
class_uid=0                                        # đúng. matcher còn dùng điều kiện này để bỏ qua luật
unmapped.Channel="…Sysmon/Operational"             # đúng: kênh Application thì ai cũng ghi được
unmapped.EventID=10                                # đúng
unmapped.TargetImage =~ "\\lsass\.exe$"            # đúng
unmapped.GrantedAccess =~ "^0x(1010|…|1fffff)$"    # đúng: 0x1010 có quyền đọc bộ nhớ; 0x1000 chỉ hỏi thông tin
unmapped.SourceImage !~ "^C:\\Windows\\System32\\(csrss|…)\.exe$|^C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\"
                                                   # đúng: m.exe không nằm trong danh sách bỏ qua
```

Khớp. `matcher` phát tín hiệu, `jobs` dựng cảnh báo cho thực thể `device.hostname`, và trong 60 phút (`cooldown`) các lần khớp tiếp của cùng máy gộp vào đó.

Điều kiện cuối bỏ qua theo **đường dẫn đầy đủ**. Bỏ qua theo tên thì kẻ tấn công đặt công cụ tên `svchost.exe` là thoát; mẫu `C:\Temp\svchost.exe` giữ đúng điều đó.

### `class_uid=0` đáng viết dù không đổi kết quả

`match.NewSet` hỏi mỗi câu `Plan.Classes()`: câu có `class_uid=…` ở tầng ngoài cùng thì chỉ thử trên sự kiện lớp đó; không có thì thử trên **mọi** sự kiện. Đo trên máy làm dự án, một nhân, một sự kiện qua 14 luật tức thời không tra bảng (có lọc theo lớp như `matcher`):

| Sự kiện | Thời gian |
|---|---|
| đăng nhập SSH | 6 µs |
| một dòng web | 10 µs |
| tiến trình Windows mới | 34 µs |

Tiến trình Windows đắt nhất vì nhiều luật cùng chạy regex dài trên dòng lệnh. Vẫn là chừng 29.000 sự kiện như vậy một giây một nhân; chưa cần tối ưu.

## 4. Khái niệm Go: `regexp` không bao giờ nổ

`=~` của luật là gói `regexp` của Go, tức cú pháp RE2. Nó chạy mọi mẫu trong thời gian tỉ lệ với độ dài chuỗi, vì không quay lui. Trong JavaScript:

```ts
/^(a+)+$/.test("a".repeat(40) + "!") // treo hàng giờ: thử mọi cách chia 40 chữ a
```

Cùng mẫu đó trong Go trả `false` ngay. Đổi lại, RE2 không có backreference và lookahead: "không phải `svchost`" phải viết bằng phép `!~` riêng như trên. Với một SIEM, nơi chuỗi đem so là chữ do kẻ tấn công viết, đổi như vậy là đáng.

## 5. Vì sao không làm cách khác

- **Mọi luật đều theo lịch:** ít đường mã hơn, nhưng cảnh báo trễ tới một `every` cộng một phút, và mỗi luật là một câu quét kho mỗi phút.
- **Đổi 15 luật cũ sang tức thời:** đổi hành vi của bản đang cài mà chưa đo gì. Làm khi có lý do.
- **Lọc lớp bằng trường riêng trong tệp luật:** thêm một chỗ có thể lệch với câu. `Classes()` đọc thẳng từ câu.
- **Dùng mã ATT&CK cũ (`T1562.001`, `T1070.001`):** ATT&CK bản hiện hành đã thu hồi chúng, thay bằng `T1685`, `T1685.005`, `T1685.006`, `T1686`. `rule validate` chỉ kiểm dạng mã, không biết mã nào còn sống, nên phải tự tra.

## 6. Thử phá

Đã chạy cả năm trên một bản chép của `content/rules` bằng `siemctl rule test`.

1. Bỏ dòng `unmapped.SourceImage !~` của luật lsass. Đỏ: mẫu Defender khớp (`item 3 … says no_match`).
2. Bỏ điều kiện `unmapped.Channel=…`. Đỏ: mẫu kênh Application khớp (`item 6`).
3. Bỏ `class_uid=0`. **Vẫn xanh**: nó chỉ đổi tốc độ, không đổi kết quả.
4. Bỏ vế `unmapped.ParentProcessName` của luật Office. Đỏ: mẫu sự kiện 4688 không khớp. Sysmon và Security ghi tiến trình cha ở hai trường khác nhau.
5. Đổi `lan >= 20` thành `lan >= 20000` ở luật DNS. **Vẫn xanh**: mẫu chỉ thử bộ lọc, không thử ngưỡng (TD-93). Đây là chỗ bài thử không che, không phải luật đúng.

## 7. Tự kiểm

1. Vì sao `windows-office-de-tien-trinh` không dùng `process.parent_process.name`?
2. Luật `ssh-root-tu-internet` có khớp một lần root đăng nhập từ `203.0.113.7` không? Vì sao mẫu dùng địa chỉ đó được coi là "ngoài tổ chức"?
3. Mẫu "Gần giống" để làm gì khi đã có mẫu không khớp bất kỳ?

<details>
<summary>Đáp án</summary>

1. Ô tìm và luật chỉ đọc được những trường có cột trong kho; tiến trình cha không có. Parser chép nó vào `unmapped.ParentImage` (Sysmon) hay `unmapped.ParentProcessName` (4688).
2. Có. `is_private_ip` chỉ coi RFC 1918, `fc00::/7`, loopback và link-local là nội bộ; dải tài liệu `203.0.113.0/24` không thuộc số đó.
3. Một mẫu không khớp chẳng liên quan (dòng web cho luật SSH) xanh kể cả khi bộ lọc rộng quá mức. Mẫu gần giống khác mẫu khớp đúng một chi tiết, nên nó giữ đúng chi tiết đó.

</details>
