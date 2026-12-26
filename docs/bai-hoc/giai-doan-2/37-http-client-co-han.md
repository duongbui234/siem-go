# Bài 37. Im lặng là tín hiệu

## 1. Ticket này làm gì

Mọi báo động của siem-go chạy trong siem-go. Máy mất điện thì không gì trong đó nói được nữa. Ticket thêm một nhịp chuông: mỗi phút `jobs` gõ cửa một dịch vụ ở ngoài (Healthchecks.io), và dịch vụ đó gửi thư khi **không** nghe thấy gì.

Phần khó không phải là gửi nhịp, mà là biết lúc nào phải ngừng. Tiến trình còn sống mà việc canh sự cố đã đứng, hay mọi kênh gửi cùng kẹt, thì siem-go đang im lặng một cách nguy hiểm, và nhịp phải tắt theo.

Phần thứ hai là tạm dừng chuông khi máy tắt theo ý bạn, để việc đó không thành báo động. Nó không có mã Go: một script shell và hai unit systemd.

## 2. Đi theo một đầu vào

Hộp thư đổi mật khẩu lúc 02:00. Kênh `mail`, kênh duy nhất, bắt đầu hỏng. Bây giờ 02:16.

```go
h.canSpeak(ctx)
// lease.ReadStatus("issues"): lượt tốt 20 giây trước → việc canh còn chạy
// anyOpen: có kênh đang bật → không phải "chưa khai kênh nào"
//          mail: failures = 7, và có một tin từ 02:00 chưa gửi, già hơn 15 phút → mail kẹt
//          không kênh nào khác → false
// → errAllStuck: không gửi nhịp
```

`Run` log đúng một dòng, rồi im. Healthchecks.io chờ hết thời gian ân hạn rồi gửi thư tới một địa chỉ khác, bằng máy chủ của họ. Không có luật này thì tiến trình vẫn sống khoẻ, nhịp vẫn đều, và sự cố nằm trong hộp thư chờ tới sáng.

## 3. Khái niệm mới

**`http.DefaultClient` không có hạn.** `http.Get(url)` dùng một `http.Client{}` mà `Timeout` là 0, nghĩa là chờ mãi. Bên kia nhận kết nối rồi im thì goroutine đứng đó tới khi tiến trình chết, và vòng nhịp không bao giờ tới nhịp kế. Với chuông canh thì hỏng kiểu này lại đúng: im lặng, chuông kêu. Với mọi chỗ khác thì là một rò rỉ. Trong repo này `forbidigo` cấm hẳn `http.Get` và `http.DefaultClient`; ai gọi ra ngoài thì đi qua `egress.Client`, vốn có hạn 20 giây, và mỗi nhịp có thêm `context.WithTimeout`.

**`NaN` là "chưa có số nào".** `siem_heartbeat_last_ok_age_seconds` ra `NaN` tới nhịp đầu tiên. Ra 0 thì trông như vừa gửi được.

**`GaugeFunc` tính lúc được hỏi.** Tuổi của nhịp cuối tăng từng giây. Dùng `Gauge` thì phải có ai đó cập nhật nó đều đặn, và khi vòng nhịp đứng thì con số cũng đứng theo, đúng lúc cần nó nhất.

**`atomic.Int64` cho một con số.** `Run` ghi, goroutine trả `/metrics` đọc. Một số nguyên thì không cần `Mutex`.

**Thứ tự bật quyết định thứ tự tắt.** systemd tắt các unit theo thứ tự ngược với lúc bật. Muốn lệnh tạm dừng chạy **sau** khi nhịp cuối đã đi, unit của nó phải bật **trước** Docker:

```ini
[Unit]
After=network-online.target                  # lúc tắt: unit này dừng trước mạng, nên còn gọi ra ngoài được
Before=docker.service siem-go.service        # lúc tắt: unit này dừng sau Docker, nên không còn nhịp nào bật chuông lại
[Service]
Type=oneshot
RemainAfterExit=yes                          # "đang chạy" suốt từ lúc bật, để có ExecStop mà gọi lúc tắt
ExecStart=/bin/true
ExecStop=.../heartbeat-pause.sh /etc/siem-go
```

Đảo thành `After=docker.service` thì lệnh tạm dừng đi trước, nhịp kế tiếp của siem-go còn sống bật chuông lại, và bạn nhận thư lúc máy đã tắt. Giống thứ tự `onModuleDestroy` của NestJS: thứ được dựng sau thì dọn trước.

**Bí mật không đi trên dòng lệnh.** `curl -H "X-Api-Key: ..."` thì ai gõ `ps` cũng đọc được. Script in cấu hình vào stdin, `curl --config -` đọc từ đó.

## 4. Vì sao không làm cách khác

- **Nhịp chỉ chứng minh tiến trình còn sống.** Đó là thứ dễ làm nhất và ít giá trị nhất. Người vận hành cần biết "tôi có được báo không".
- **Một máy thứ hai trong nhà canh máy thứ nhất.** Cùng mất điện, cùng mất mạng.
- **Gửi kèm số liệu cho đẹp bảng.** Bên ngoài khi đó biết quy mô, tên máy, đang có sự cố gì. Thân rỗng thì họ chỉ biết một địa chỉ IP còn sống.
- **Gửi `/fail` khi thấy mình hỏng.** Hỏng nặng nhất là lúc không gửi được gì. Dùng im lặng cho mọi kiểu hỏng thì chỉ có một đường phải đúng.

## 5. Thử phá

Đã tự thử ngày 26/12/2026.

| Đổi | Thấy gì |
|---|---|
| Tiến trình sống là có nhịp | `TestHeartbeat_StopsWhenBlind`: mọi kênh kẹt mà bên ngoài vẫn yên tâm |
| Không xét việc canh sự cố | Cùng bài: `issues` đã dừng ba phút mà nhịp vẫn đều |
| Chưa khai kênh nào cũng tính là kẹt | Cùng bài: chuông kêu từ ngày cài |
| Unit tắt máy đứng `After=docker.service` (27/12/2026) | `make single-config-check`: "sai thứ tự, hay dính vào siem-go.service" |
| Truyền khoá bằng `-H` trên dòng lệnh của `curl` (27/12/2026) | Cùng lệnh: "không gọi, gọi sai, hay để khoá trên dòng lệnh" |

## 6. Tự kiểm

1. Mất Internet mà máy vẫn chạy. Chuông có kêu không?
   <details><summary>Đáp</summary>Có. Nhìn từ ngoài thì không phân biệt được với mất điện, và cũng không cần: cả hai đều nghĩa là siem-go không báo được cho ai.</details>
2. Vì sao "chưa khai kênh nào" không làm ngừng nhịp?
   <details><summary>Đáp</summary>Đó là một lựa chọn, không phải một thứ vừa hỏng. Ngừng thì chuông kêu suốt từ ngày cài, và người ta học cách lờ nó đi. <code>siemctl notify list</code> nói thẳng là chưa ai được báo.</details>
3. Hai bản <code>jobs</code> cùng gửi nhịp. Một bản chết thì chuông có kêu không?
   <details><summary>Đáp</summary>Không, và đúng là không nên: bản còn lại vẫn canh và vẫn báo được. Câu hỏi của chuông là về cả bản cài.</details>
