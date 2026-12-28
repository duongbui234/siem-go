# Bài 44: Thêm một kênh, và dọn hộp thư

## 1. Ticket này làm gì

Trước ticket này, khai nơi nhận cảnh báo chỉ làm được bằng `siemctl notify`, và muốn biết tin nào đã đi thì phải đọc database. Giờ `/admin/channels` thêm, sửa, tắt, gửi thử và liệt kê 100 tin mới nhất. Thêm một loại kênh: Microsoft Teams. Hộp thư chờ được dọn để không phình mãi (TD-40).

Ba việc đáng học:

- Thêm một loại kênh mà không sửa bộ gửi: chỉ thêm một dòng vào một bảng hàm.
- Đưa một gói vào trang web khi trang **không được phép** import gói đó.
- Xoá rất nhiều dòng mà không giữ khoá lâu, và không xoá nhầm dòng còn đang làm việc.

```bash
go test -count=1 -run 'Teams|TestWeb_Channels|T04_Channels' ./internal/notify/ ./internal/web/
# Trên PostgreSQL thật (cần make lab-up):
go test -count=1 -tags integration -run 'TestOutbox|TestNotify_APIRole|TestChannelAdmin|CleansOutbox' ./internal/notify/ ./internal/app/ ./internal/siemctl/
```

## 2. Đi theo một đầu vào

### Thêm một kênh Teams

Quản trị viên chọn loại `teams` và dán địa chỉ luồng Workflows vào ô "Bí mật":

```text
https://vi-du.logic.azure.com:443/workflows/abc/triggers/manual/paths/invoke?sig=XYZ
```

Cả địa chỉ là bí mật: ai cầm nó là đăng được vào phòng trực. Đi qua các lớp:

```go
// internal/web/channels.go: channelForm đọc các ô
in := ChannelForm{Secret: "https://vi-du.logic.azure.com:443/…?sig=XYZ"}   // MinSeverity nil: để trống
s.channels.Add(ctx, who, origin(w, r), "truc", "teams", in)                // channels là interface

// internal/app/channeladmin.go: Add
c := notify.Channel{Name: "truc", Kind: notify.Teams, Enabled: true}
c.MinSeverity, c.UrgentOnly = notify.Defaults(notify.Teams)                // 1, false (telegram mới là 4, true)
target, secret, err := notify.Resolve(notify.Teams, entryOf(in))           // → TeamsSecret
// target = "vi-du.logic.azure.com:443"   ← thứ duy nhất được hiện ra
// secret = cả địa chỉ                     ← sẽ bị khoá bằng khoá bản cài
a.record(ctx, …, notify.ActionAdd, "truc", func(tx, e) error {
    e.Detail = notify.AddDetail(c)          // {kind, min_severity, urgent_only, enabled}: không có địa chỉ
    return notify.Add(ctx, tx, a.key, c, secret)   // INSERT … secret_sealed = key.Seal(…)
})                                          // thay đổi và dòng kiểm toán cùng COMMIT, hay cùng không
```

Bí mật đi **một chiều**. Tiến trình `api` cầm khoá bản cài, nên nếu nó đọc được cột `secret_sealed` thì nó mở được mọi mật khẩu. Migration 00035 cấp quyền đọc theo từng cột và chừa cột đó ra:

```sql
GRANT SELECT (id, name, kind, target, …) ON siem.notify_channels TO siem_api;   -- không có secret_sealed
GRANT INSERT ON siem.notify_channels, siem.outbox TO siem_api;                  -- ghi thì được
```

Vì vậy câu `SELECT` của gói `notify` tách làm hai: `selectChannels` (không có bí mật, ai cũng dùng) và `selectSealed` (chỉ bên gửi, chạy bằng `siem_app`). `Update` cũng phải đổi: câu cũ ghi lại cả `secret_sealed` đã đọc lên; giờ chỉ ghi khi người dùng đưa bí mật mới.

### Gửi thử

```go
reason, err := s.channels.Test(ctx, who, …, "truc", 20*time.Second)
```

```go
var message notify.TestMessage
a.record(…, notify.ActionTest, func(tx, _) error {
    message, err = notify.QueueTest(ctx, tx, "truc")   // INSERT vào outbox, chưa COMMIT: jobs chưa thấy
    return err
})                                                     // COMMIT: tin và dòng kiểm toán cùng hiện
err = message.Await(ctx, a.db, 20*time.Second)         // hỏi lại mỗi 500 ms xem jobs gửi chưa
```

`api` không tự gửi: thứ cần biết là khoá, mạng và `egress.allow` ở **chỗ tin thật đi**, tức `jobs`. Ba kết cục:

| `jobs` làm gì | `Await` trả | Trang |
|---|---|---|
| gửi được | `nil` | 303 về danh sách, "Tin thử đã tới nơi" |
| thử rồi hỏng (`403`) | `*SendError{Kind: "http-403"}` | 422, "bên nhận trả mã 403" |
| không chạy | `ErrNotPickedUp` | 422, "jobs chưa nhặt tin" |

Hai kết cục sau đều **bỏ tin thử** khỏi hộp chờ, kẻo nó tới nơi ba giờ sau khi không ai còn nhớ.

### Tin đi ra Teams

Thân cảnh báo có tên đăng nhập do người gửi log đặt:

```go
m := Message{Subject: "Dò mật khẩu", Body: "user: [bấm vào](https://xau.example)\nIP: 45.9.1.2\n\nMã: 7f…"}
```

`teamsCard` (`internal/notify/teams.go`) tạo một khối cho mỗi dòng:

```go
blocks := [RichTextBlock("Dò mật khẩu", đậm)]
"user: [bấm vào](https://xau.example)"  // spacing medium (cách tiêu đề), sau đó spacing = none
"IP: 45.9.1.2"                          // none
""                                      // dòng trống: không thành khối, spacing = medium
"Mã: 7f…"                               // medium
```

`RichTextBlock` hiện chữ nguyên văn. `TextBlock` thì đọc Markdown, và dòng đầu sẽ thành liên kết "bấm vào" ngay trong phòng trực (T-04).

Teams từ chối thân quá 28 KB. Có hai cách phình: chữ dài, và **nhiều dòng ngắn** (mỗi khối tốn hơn trăm byte khung). Nên có hai trần: nhiều nhất 60 khối (dòng còn lại dồn vào một khối), và nếu JSON vẫn lớn thì cắt đôi thân rồi mã hoá lại.

### Dọn hộp thư

`siemctl migrate up` gọi `notify.Cleanup`:

```go
for {
    tag, err := db.Exec(ctx, cleanupOld, keepFor, cleanupBatch)  // một câu DELETE, tối đa 5000 dòng
    deleted += tag.RowsAffected()                                // 5000, 5000, 2004
    if tag.RowsAffected() < cleanupBatch {                       // lô cuối chưa đầy: hết
        return deleted, nil                                      // 12004
    }
}
```

`db` là một kết nối, không phải giao dịch, nên **mỗi câu tự commit**: khoá của lô trước đã nhả khi lô sau bắt đầu. PostgreSQL không có `DELETE … LIMIT`, nên câu chọn mã trước rồi xoá theo mã:

```sql
DELETE FROM siem.outbox WHERE id IN (
    SELECT o.id FROM siem.outbox AS o
    WHERE o.created_at < now() - $1::interval              -- cũ hơn 90 ngày
      AND (o.sent_at IS NOT NULL OR o.dropped_at IS NOT NULL)  -- đã xong
      AND NOT EXISTS (… sự cố của tin còn mở …)
      AND NOT EXISTS (… kênh khác còn đang nợ cùng chuyện …)
    LIMIT $2)
```

Hai điều kiện `NOT EXISTS` là phần quan trọng. Khoá chống gửi trùng nằm ngay trong các dòng này: `jobs` thấy sự cố còn mở thì xếp tin, và chỉ không xếp nữa vì dòng cũ còn đó. Xoá dòng là tin được gửi lại.

## 3. Khái niệm Go mới

**Interface khai ở phía người dùng.** `web` cần kênh nhưng `depguard` không cho nó import `notify`. Nó khai đúng thứ nó cần:

```go
// internal/web/channels.go
type Channels interface {
    List(ctx context.Context) ([]Channel, error)   // Channel là kiểu của web
    …
}
// internal/app/channeladmin.go
var _ web.Channels = channelAdmin{}                // kiểm lúc biên dịch
```

Trong NestJS bạn sẽ khai một interface rồi `@Inject` một provider cài nó. Khác ở Go: `channelAdmin` không cần ghi `implements`, chỉ cần có đủ hàm. Dòng `var _ … =` là cách bảo trình biên dịch báo ngay ở đây nếu thiếu.

**Bảng hàm thay cho `switch`.** Mỗi loại kênh là một mục trong `kinds` (`internal/notify/kind.go`): kiểm đích, kiểm bí mật, dựng yêu cầu HTTP. Thêm Teams là thêm một mục; bộ gửi (`webSender`) không đổi dòng nào. Gần với một `Record<Kind, Handler>` trong TypeScript.

**Lỗi canh gác bọc nhau.**

```go
ErrNotSent      = errors.New("the test message was not sent")
ErrChannelOff   = fmt.Errorf("%w: the channel is disabled", ErrNotSent)
```

`errors.Is(err, ErrNotSent)` đúng cho cả hai, nên `siemctl` (chỉ cần biết "không gửi được") không phải đổi; trang web hỏi thêm `errors.Is(err, ErrChannelOff)` để chọn câu tiếng Việt.

**`new(3)`** (Go 1.26): con trỏ tới giá trị 3. `ChannelForm.MinSeverity *int` cần phân biệt "không chọn" (`nil`) với "chọn 3".

## 4. Vì sao không làm cách khác

| Cách khác | Vì sao không |
|---|---|
| `api` tự gửi tin thử | Chứng minh mạng và khoá của `api`, không phải của `jobs`: thử xanh mà tin thật vẫn không đi |
| Cho `siem_api` đọc cả bảng kênh | Một lỗi ở trang (hay chiếm được `api`) là lộ mọi mật khẩu đang cất |
| `TextBlock` rồi tự thoát Markdown | Phải thoát đúng mọi cú pháp mà Microsoft có thể thêm; `RichTextBlock` không đọc cú pháp nào |
| Đòi địa chỉ Teams phải đuôi `logic.azure.com` | Microsoft đã đổi dạng địa chỉ một lần; đổi nữa là kênh hỏng vì một phép kiểm của ta |
| Cho `jobs` quyền `DELETE` rồi dọn hằng đêm | Ai chiếm được `jobs` xoá được dấu vết của tin đã gửi |
| Một câu `DELETE` cho tất cả | Bản cài nhiều năm có hàng trăm nghìn dòng: một giao dịch dài, giữ khoá, và hỏng giữa chừng thì mất công cả |

**Cái yếu hơn, nói thẳng:** Teams trả mã thành công **trước** khi đăng tin. Luồng Workflows bị tắt hay đăng hỏng thì siem-go vẫn ghi "đã gửi" (TD-60). Kênh này cũng chưa thử với Teams thật.

## 5. Thử phá

Mỗi dòng là một chỗ sửa sai đã chạy thật; test đứng tên phải đỏ.

| Sửa sai | Test đỏ |
|---|---|
| `GET /admin/channels` chỉ đòi quyền xem cảnh báo | `TestWeb_Channels_Page` |
| `notify.write` không đòi xem mọi nguồn | `TestRole_PublishNeedsAllSources_T56`, `TestWeb_Channels_Page` |
| `/me` mời chọn `notify.write` cho khoá API | `TestWeb_Me_Keys` |
| Mức ngoài 1 tới 5 vẫn nhận | `TestWeb_Channels_Refusals` |
| Tin thử không tới vẫn báo "xong" | `TestWeb_Channels_Refusals` |
| `app` quên đổi lỗi "thiếu bí mật" | `TestChannelAdmin_WebToJobs_T37` |
| Sửa không đổi gì vẫn ghi kiểm toán; tắt hai lần ghi hai dòng | `TestChannelAdmin_WebToJobs_T37` |
| Sửa mức của webhook đòi nhập lại địa chỉ | `TestChannelAdmin_WebToJobs_T37` |
| `Update` không ghi bí mật mới | `TestChannel_NewTargetNeedsSecret_Nano18` |
| Cấp cho `siem_api` quyền đọc `secret_sealed` | `TestNotify_APIRole` |
| Teams bỏ trần số khối, hay không cắt thân quá lớn | `TestWeb_Teams_TooLarge` |
| Teams dùng `TextBlock` | `TestWeb_Teams_T04` |
| Teams nhận `http`, hay bí mật trỏ máy khác đích | `TestTeamsSecret`, `TestNotify_ErrorsHideURL_T11` |
| Dọn xoá cả tin của sự cố còn mở, hay tin kênh khác còn nợ | `TestOutbox_Cleanup_TD40` |
| Dọn một câu cho tất cả, hay chỉ một lô | `TestOutbox_Cleanup_TD40` |
| Gửi được vẫn giữ lỗi cũ, hay hỏng không ghi lỗi của tin | `TestOutbox_MessageKeepsItsError` |
| `migrate up` không gọi dọn | `TestMigrate_CleansOutbox_TD40` |

Một phép **không** làm test nào đỏ: bỏ điều kiện "đã gửi hay đã bỏ" trong câu dọn. Lý do: tin đang chờ tự nó thoả `NOT EXISTS` thứ hai (có một tin cùng chuyện còn chờ, là chính nó). Giữ điều kiện đó lại vì nó nói thẳng điều cấm quan trọng nhất: không xoá tin chưa đi.

## 6. Tự kiểm

1. Vì sao `siem_api` được `INSERT` và `UPDATE (secret_sealed)` nhưng không được `SELECT (secret_sealed)`?
2. `QueueTest` chạy trong giao dịch kiểm toán, còn `Await` chạy ngoài. Đảo `Await` vào trong thì sao?
3. Một tin gửi cách đây 100 ngày về sự cố "đĩa sắp đầy" vẫn còn mở. Vì sao không được xoá?
4. Vì sao thân Teams cần cả trần số khối lẫn việc cắt đôi chữ?
5. `web` không import `notify`. Ai đổi kiểu giữa hai bên?

<details><summary>Đáp án</summary>

1. `api` cầm khoá bản cài; đọc được cột đó là mở được mọi bí mật. Ghi thì cần, để thêm và đổi kênh. Lỗi hay kẻ chiếm `api` vẫn ghi đè được kênh, nhưng không lấy được mật khẩu đang cất.
2. `jobs` không thấy tin chưa commit, nên không bao giờ gửi: chờ đủ 20 giây rồi báo "jobs chưa nhặt tin", và giao dịch giữ khoá suốt thời gian đó.
3. `jobs` xếp tin theo trạng thái ở mỗi lượt và dựa vào khoá duy nhất của dòng cũ để không gửi lại. Mất dòng là người trực nhận lại tin cũ.
4. Nhiều dòng ngắn làm khung JSON lớn dù chữ ít (cắt chữ không giúp bao nhiêu); một dòng rất dài thì chỉ một khối, trần số khối không giúp gì.
5. `app`: `channelAdmin` đổi `web.ChannelForm` thành `notify.Entry`, `notify.Channel` thành `web.Channel`, và lỗi của `notify` thành lỗi của `web`.

</details>
