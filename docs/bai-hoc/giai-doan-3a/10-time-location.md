# Bài 3A-10. `time.Time` là một thời điểm, `time.Location` là cách đọc nó

## 1. Ticket này làm gì

Mỗi bản cài có một múi giờ ([ADR-0048](../../adr/0048-mot-mui-gio-cho-ban-cai.md)). Web, câu "vì sao" trên web, thư và tin nhắn in giờ theo nó, luôn kèm độ lệch. JSON của REST và webhook, `siemctl`, kiểm toán và cửa sổ của luật vẫn là UTC. Mã mới: `internal/platform/localtime`, `internal/siemctl/timezone.go`, `internal/notify/clock.go`, migration `00020`.

Chạy thử:

```sh
bin/siemctl install timezone Asia/Sai_Gon_Moi
# siemctl: unknown time zone: want an IANA name like Asia/Ho_Chi_Minh, or UTC: "Asia/Sai_Gon_Moi"   (mã 2)
bin/siemctl install timezone Asia/Ho_Chi_Minh
# time zone set to Asia/Ho_Chi_Minh (was UTC, not set); pages and messages use it from the next one on
```

Tải lại trang cảnh báo: giờ đổi ngay, không phải khởi động lại.

## 2. Đi theo một đầu vào

Một cảnh báo có sự kiện đầu lúc `2026-12-27T18:48:00.789Z`. Người vận hành gõ `install timezone Asia/Ho_Chi_Minh`.

`parseTimezone` (`internal/siemctl/timezone.go`) kiểm tên **trước khi** nối database:

```go
if _, err := localtime.Load(cmd.name); err != nil { // "Asia/Ho_Chi_Minh" đọc được → không vào nhánh này
	// … lỗi dùng sai, mã 2
}
```

`runInstall` sửa bảng và ghi kiểm toán trong một giao dịch:

```go
tx.QueryRow(ctx, "SELECT install_id::text, coalesce(time_zone, '') FROM siem.install FOR UPDATE") // old = ""
if old == cmd.name || cmd.ifUnset && old != "" {   // "" khác tên mới, không có -if-unset → không vào
	return audit.ErrNoChange
}
e.Object, e.Detail = id, map[string]string{"from": old, "to": cmd.name} // {"from":"","to":"Asia/Ho_Chi_Minh"}
tx.Exec(ctx, "UPDATE siem.install SET time_zone = $1", cmd.name)
```

Người trực tải lại trang. Câu tra phiên (`internal/auth/session.go`) mang múi giờ về cùng người:

```go
// … s.last_seen_at <= now() - $3::interval, coalesce((SELECT time_zone FROM siem.install), '')
p.TimeZone = zone // "Asia/Ho_Chi_Minh"; chưa khai thì ""
```

Trang đổi thời điểm thành chữ (`toRow` trong `internal/web/alerts.go`, `detail` trong `internal/web/alert.go`):

```go
zone := localtime.Zone(who.TimeZone) // *time.Location của +07:00; tên hỏng thì time.UTC
at := func(t time.Time) string {
	// … zero thì ""
	return localtime.Format(t, zone)
}
// …
First: at(a.FirstEventTime),                      // 18:48 ngày 27 UTC → "28/12 01:48 +07:00"
From:  a.WindowStart.In(zone).Format(copyLayout), // chỗ để chép: "2026-12-28T01:45:00+07:00"
```

Ngày đổi từ 27 sang 28: cùng một thời điểm, khác cách đọc. REST trả cùng cảnh báo đó vẫn là `"first_event_time":"2026-12-27T18:48:00.789Z"`. Đổi sang `Asia/Kolkata` rồi tải lại thì trang hiện `28/12 00:18 +05:30`.

Thư đi đường khác. Câu claim của `jobs` (`internal/notify/service.go`) trả thêm múi giờ, rồi mỗi kênh có một "đồng hồ" (`internal/notify/clock.go`):

```go
b.clock = clockFor(c.Kind, zone)  // email, Telegram, Slack → {zone +07:00}; webhook → wireClock (zone == nil)
```

Một sự cố mang câu `nguồn bastion im từ 2026-12-28T02:06:00Z, …`, do `monitor` viết sẵn và cất trong bảng. `issueText` gọi `clk.prose` để đổi mốc nằm trong câu:

```go
rfc3339.ReplaceAllStringFunc(s, func(found string) string { // found = "2026-12-28T02:06:00Z"
	t, err := time.Parse(time.RFC3339, found)               // đọc được → không vào nhánh lỗi
	// …
	return c.full(t)                                        // "28/12 09:06 +07:00"
})
```

Với webhook, `zone == nil` nên `prose` trả nguyên câu: thân JSON giữ đúng từng byte như trước ticket này.

## 3. Khái niệm Go mới

**`time.Time` và `time.Location`.** `time.Time` là một thời điểm kèm một con trỏ `*time.Location` để biết đọc nó thế nào. `t.In(loc)` không đổi thời điểm, chỉ đổi cách đọc:

```go
u := time.Date(2026, 12, 28, 2, 6, 0, 0, time.UTC)
v := u.In(zone)   // Format ra "28/12 09:06 +07:00"
u.Equal(v)        // true: cùng một thời điểm
u == v            // false: hai con trỏ Location khác nhau
```

Bẫy là dòng cuối: so thời điểm thì dùng `Equal`, không dùng `==`, và đừng lấy `time.Time` làm khoá map khi múi giờ có thể khác nhau. `Date` của JavaScript chỉ là một số mili giây; múi giờ chỉ xuất hiện lúc in (`toLocaleString(…, { timeZone })`). Go gắn nó vào giá trị.

**Chuỗi mẫu `-07:00` và `Z07:00`.** Go định dạng giờ bằng cách viết ra một mốc mẫu. `Z07:00` in chữ `Z` cho UTC, `-07:00` in `+00:00`. Giờ cho người dùng `-07:00`; chỗ để chép trên web cũng vậy.

**`time.LoadLocation` và `time/tzdata`.** `LoadLocation("Asia/Ho_Chi_Minh")` đọc bảng IANA: biến `ZONEINFO`, rồi thư mục của máy, rồi bảng nhúng trong binary. Image của siem-go không có `/usr/share/zoneinfo`, nên gói `localtime` nhập bảng vào:

```go
_ "time/tzdata" // chỉ chạy init() của gói, không dùng tên nào của nó; binary to thêm khoảng 450 KB
```

Nhập bằng `_` giống `import 'reflect-metadata'` trong NestJS: nhập chỉ vì tác dụng phụ. Máy lập trình thường có sẵn bảng, nên quên dòng này thì test vẫn xanh và chỉ container mới hỏng.

**Giờ mùa hè.** Độ lệch là của **thời điểm**, không phải của múi giờ. Ở `America/New_York`, ngày 01/11/2026 đồng hồ lùi một giờ, nên `01:30` xảy ra hai lần: `01/11 01:30 -04:00` rồi `01/11 01:30 -05:00`. In kèm độ lệch thì hai dòng vẫn phân biệt được (`TestFormat_DaylightSaving`).

## 4. Vì sao không làm cách khác

- **Dùng giờ của máy (`time.Local`, hay biến `TZ`).** `api`, `jobs` và `siemctl` trên ba máy có thể khai lệch nhau, và container thì luôn là UTC. Vì vậy `Load` từ chối cả `"Local"` lẫn `"localtime"` dù thư viện đọc được.
- **Mỗi người một múi giờ.** Hai người nói về cùng một cảnh báo bằng hai giờ khác nhau, và thư gửi cho một nhóm thì không biết theo ai.
- **Đổi luôn giờ trong JSON.** Máy đọc webhook đang so đúng chuỗi UTC. `TestWebhook_BodyUnchanged` giữ từng byte, chép từ bản trước khi đổi.
- **Đọc múi giờ một lần lúc khởi động.** Đổi xong phải khởi động lại `api` và `jobs`, và trong lúc đó hai tiến trình nói hai giờ. Đọc kèm câu tra phiên và câu claim không thêm lượt hỏi nào.

## 5. Thử phá

Đã tự thử ngày 28/12/2026.

| Đổi | Thấy gì |
|---|---|
| Trong `clockFor`, bỏ nhánh của webhook | `TestWebhook_BodyUnchanged` đỏ |
| Cho `prose` trả nguyên câu với mọi kênh | `TestReason_ShowsOffset` của `notify` đỏ: còn mốc RFC 3339 |
| Trong `detail` (web), gọi `a.Reason()` thay cho `a.ReasonIn(zone)` | `TestReason_ShowsOffset` của `web` đỏ |
| Trong `runInstall`, bỏ điều kiện `cmd.ifUnset && old != ""` | `TestSiemctl_InstallTimezone` đỏ (cần lab) |
| Trong câu tra phiên, trả `''` thay cho múi giờ | `TestWeb_TimeZoneFromInstall` đỏ (cần lab) |
| Trong `Load`, không từ chối `"Local"` | `TestLoad` đỏ |
| Đổi `layout` sang `Z07:00` | `TestLoad` đỏ: `"28/12 02:06 Z"` |

## 6. Tự kiểm

1. Đổi múi giờ của bản cài, rồi một cửa sổ luật cũ chạy lại. `alert_id` có đổi không?
2. `u.In(zone) == u` cho gì, và nên so bằng gì?
3. Vì sao `prose` phải đọc lại chuỗi giờ trong câu của sự cố, thay vì định dạng từ một `time.Time`?
4. Bản cài đang chạy được nâng lên bản này. Giờ trong thư của nó đổi thế nào?

<details>
<summary>Đáp án</summary>

1. Không. Cửa sổ chia theo UTC và gói `detect` không đọc múi giờ; `TestRule_WindowIgnoresTimeZone_INV05` canh chỗ đó.
2. `false`, dù là một thời điểm. Dùng `Equal`.
3. Câu đó được viết sẵn thành chữ lúc mở sự cố và nằm trong bảng; lúc gửi chỉ còn chữ.
4. Từ `…T02:06:00Z` thành `28/12 02:06 +00:00`: cùng giờ, khác cách viết. Múi giờ chỉ đổi khi có người gõ `siemctl install timezone`; chỉ bản cài **mới** tự lấy múi giờ của máy.

</details>
