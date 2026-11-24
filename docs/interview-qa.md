# Bộ câu hỏi phỏng vấn

Tích luỹ theo ngày. Cách dùng: đọc câu hỏi, **che đáp án, nói thành tiếng** trong 1–2 phút, rồi mới mở đáp án. Đáp án ở đây là khung ý chính; câu trả lời của bạn nên kèm ví dụ từ mini-siem ("trong dự án của tôi, tôi đã...").

Mức độ: ⭐ cơ bản (chắc chắn bị hỏi) · ⭐⭐ trung bình · ⭐⭐⭐ sâu (để ghi điểm)

---

## Ngày 1

### Domain SIEM

**1.1 ⭐ SIEM là gì? Pipeline log của SIEM gồm những khâu nào?**
<details><summary>Đáp án</summary>

SIEM gom log từ máy chủ, máy trạm, thiết bị mạng, ứng dụng, cloud về một chỗ để chuẩn hoá, lưu trữ, phát hiện tấn công và phục vụ điều tra. Các khâu: **thu thập** (agent, syslog) → **vận chuyển/đệm** (Kafka) → **parse và chuẩn hoá** (về schema chung như ECS) → **làm giàu** (GeoIP, threat intel, thông tin tài sản) → **lưu trữ** (ES cho dữ liệu nóng, ClickHouse/S3 cho lâu dài) → **phát hiện** (rule, tương quan) và **tìm kiếm/điều tra**. Mỗi khâu có thể mở rộng và hỏng độc lập; hàng đợi ở giữa tách chúng ra để một khâu chậm không kéo sập khâu trước.
</details>

**1.2 ⭐ Phân biệt log, event, alert, incident.**
<details><summary>Đáp án</summary>

Log là dòng văn bản thô. Event là log đã parse thành trường có cấu trúc. Alert là kết quả khi một rule khớp trên một hay nhiều event. Incident là alert (hoặc nhóm alert) đã được analyst xác nhận là sự cố thật cần ứng phó. Số lượng giảm dần như cái phễu: hàng tỷ log/ngày → hàng trăm alert → vài incident.
</details>

**1.3 ⭐ EPS là gì? Ước lượng dung lượng lưu trữ cho 100.000 EPS trong 90 ngày.**
<details><summary>Đáp án</summary>

EPS là số event mỗi giây, đơn vị đo tải (và thường là đơn vị tính tiền) của SIEM. Giả sử 500 byte/event: 100.000 × 500 B = 50 MB/s ≈ 4,3 TB/ngày thô ≈ 390 TB cho 90 ngày. Trên ES, cộng index và 1 replica có thể lên 1–2 lần dữ liệu thô. ClickHouse nén theo cột thường còn 1/5–1/10. Vì vậy hay giữ vài ngày đến vài tuần trên ES để tìm kiếm nhanh, còn lâu dài thì lưu ClickHouse hoặc object storage. Luôn nêu rõ giả định (kích thước event, số replica, tỉ lệ nén) khi ước lượng.
</details>

**1.4 ⭐⭐ Vì sao SIEM của một SOC dịch vụ phải đa tenant? Cô lập tenant ở những khâu nào?**
<details><summary>Đáp án</summary>

Một SOC phục vụ nhiều khách hàng trên cùng hạ tầng để tiết kiệm chi phí, nhưng dữ liệu bảo mật của khách là cực kỳ nhạy cảm và thường có ràng buộc pháp lý. Cô lập ở mọi khâu: **xác định tenant ngay lúc nhận** (theo cổng, chứng chỉ mTLS, token, không tin trường do nguồn tự khai), gắn tenant vào mọi event; hàng đợi (topic hoặc key theo tenant); lưu trữ (index hoặc bảng riêng, hay cột tenant kèm lọc bắt buộc); truy vấn (API luôn ép điều kiện tenant); **quota** để một tenant ồn không làm nghẽn tenant khác (vấn đề "noisy neighbor").
</details>

### Định dạng log

**1.5 ⭐ So sánh syslog RFC 3164 và RFC 5424. Khó khăn gì khi xử lý RFC 3164?**
<details><summary>Đáp án</summary>

Cả hai bắt đầu bằng `<PRI>`. RFC 3164 có timestamp dạng `Mmm dd hh:mm:ss`: **không năm, không múi giờ, chỉ tới giây**, định dạng lỏng (mỗi thiết bị một kiểu). RFC 5424 có VERSION, timestamp RFC 3339 đầy đủ, các trường header rõ ràng với NILVALUE `-`, và STRUCTURED-DATA cho metadata. Khó khăn với 3164: phải **đoán năm** (nhất là khi qua giao thừa), **giả định múi giờ** theo cấu hình nguồn, không sắp thứ tự được các sự kiện trong cùng giây, parser phải chịu nhiều biến thể.
</details>

**1.6 ⭐ PRI trong syslog là gì? `<86>` nghĩa là gì?**
<details><summary>Đáp án</summary>

PRI = Facility × 8 + Severity. 86 / 8 = 10 dư 6 → facility 10 (authpriv), severity 6 (info). Severity từ 0 (emergency) tới 7 (debug), số nhỏ hơn là nghiêm trọng hơn.
</details>

**1.7 ⭐⭐ Gửi syslog qua UDP, TCP và TLS khác nhau thế nào? Khi nào dùng cái nào?**
<details><summary>Đáp án</summary>

UDP: đơn giản, nhanh, nguồn không bao giờ bị chặn khi collector chậm, nhưng **mất gói âm thầm** và giới hạn kích thước gói. Hợp với thiết bị cũ chỉ hỗ trợ UDP, hoặc log không quan trọng. TCP: có xác nhận và backpressure, nhưng cần **framing** (LF hoặc octet counting), và khi collector chậm thì nguồn có thể bị chặn hoặc phải tự đệm. TLS (6514): như TCP cộng mã hoá và xác thực (mTLS để xác định nguồn hay tenant). Bắt buộc khi log đi qua Internet hoặc chứa dữ liệu nhạy cảm. Trong SIEM thương mại, mặc định nên dùng TLS.
</details>

**1.8 ⭐⭐ CEF là gì? Cấu trúc thế nào?**
<details><summary>Đáp án</summary>

Common Event Format, do ArcSight đặt ra, nhiều thiết bị bảo mật hỗ trợ. Dạng `CEF:Version|Vendor|Product|Version|SignatureID|Name|Severity|Extension`, với extension là cặp `key=value` dùng từ điển khoá chuẩn (`src`, `dst`, `spt`, `dpt`, `act`, `rt`...). Escape: header escape `\` và `|`; extension escape `\` và `=`. Thường được gửi bên trong phần MSG của syslog. Bản tương tự của IBM QRadar là LEEF.
</details>

**1.9 ⭐⭐ Vì sao phải chuẩn hoá log về một schema chung (ECS, OCSF)?**
<details><summary>Đáp án</summary>

Mỗi nguồn đặt tên trường một kiểu (`remote_addr`, `src`, `SourceIp`...). Không chuẩn hoá thì mỗi rule phát hiện, mỗi dashboard, mỗi truy vấn điều tra phải viết riêng cho từng nguồn, và không tương quan được giữa các nguồn (ví dụ cùng một IP xuất hiện ở firewall và ở web). Schema chung (ECS của Elastic, OCSF do AWS và Splunk cùng khởi xướng) cho phép viết rule một lần, chạy trên mọi nguồn, và giúp mapping kiểu dữ liệu nhất quán (IP là kiểu `ip`, cổng là số).
</details>

**1.10 ⭐⭐ Sysmon là gì? Kể vài Event ID quan trọng.**
<details><summary>Đáp án</summary>

Công cụ miễn phí của Microsoft (Sysinternals) ghi chi tiết hoạt động trên Windows vào Event Log. ID 1 Process Create (có command line, tiến trình cha, hash), ID 3 Network Connection, ID 10 ProcessAccess (truy cập LSASS là dấu hiệu đánh cắp mật khẩu), ID 11 FileCreate, ID 22 DNS Query. Ví dụ phát hiện: tiến trình cha là WINWORD.EXE sinh ra powershell.exe có `-enc` là dấu hiệu macro độc hại.
</details>

### Go (qua code loggen)

**1.11 ⭐ Goroutine khác thread của hệ điều hành và khác mô hình event loop của Node thế nào?**
<details><summary>Đáp án</summary>

Goroutine do runtime Go lập lịch (mô hình M:N: nhiều goroutine chạy trên ít thread OS), stack khởi đầu vài KB và tự giãn, tạo và chuyển rất rẻ, nên chạy hàng trăm nghìn cái được. Thread OS tốn khoảng MB stack và chuyển ngữ cảnh đắt. Node chạy JS trên một luồng với event loop; code bất đồng bộ phải dùng callback hay async/await, và CPU-bound sẽ chặn cả server. Go viết code đồng bộ, dễ đọc; khi goroutine chờ I/O, runtime tự chuyển sang goroutine khác; và tận dụng mọi nhân CPU. Đổi lại Go có data race thật, phải đồng bộ hoá cẩn thận.
</details>

**1.12 ⭐ Channel có bộ đệm và không bộ đệm khác nhau thế nào? Backpressure là gì?**
<details><summary>Đáp án</summary>

Không bộ đệm: gửi chặn cho tới khi có người nhận (điểm hẹn đồng bộ). Có bộ đệm N: gửi chỉ chặn khi đã có N phần tử chưa ai lấy. Backpressure là cơ chế để bên tiêu thụ chậm làm bên sản xuất chậm theo, thay vì để dữ liệu dồn lại vô hạn trong RAM. Trong loggen, channel đầy làm `send` chặn, generator dừng sinh; pipe đầy làm `Write` chặn. Bộ đệm chỉ hấp thụ dao động ngắn, không sửa được chênh lệch tốc độ kéo dài. Ở pipeline thật, khi không thể chặn nguồn (UDP, agent bên ngoài), phải chọn: đệm ra đĩa, lấy mẫu, hay bỏ có đếm số liệu.
</details>

**1.13 ⭐⭐ Goroutine leak là gì? Phòng tránh thế nào?**
<details><summary>Đáp án</summary>

Goroutine bị chặn mãi (chờ gửi hay nhận channel không ai phục vụ, chờ lock, chờ I/O không có timeout) nên không bao giờ kết thúc. Nó giữ bộ nhớ và mọi thứ nó tham chiếu, tích luỹ dần tới khi hết RAM. Phòng: mọi goroutine phải có đường dừng; mọi thao tác chặn `select` cùng `ctx.Done()`; I/O mạng đặt deadline; người tạo goroutine chịu trách nhiệm chờ nó kết thúc (WaitGroup, errgroup). Phát hiện: metric `runtime.NumGoroutine()`, pprof goroutine profile, thư viện `goleak` trong test, hoặc `testing/synctest` báo deadlock như trong `TestGenerator_HuyThiDungKhongRoRi`.
</details>

**1.14 ⭐⭐ `context.Context` dùng để làm gì? Quy ước dùng thế nào?**
<details><summary>Đáp án</summary>

Mang tín hiệu huỷ, deadline và giá trị theo phạm vi request xuống cây lời gọi và các goroutine con (giống AbortSignal). Quy ước: là tham số đầu tiên, tên `ctx`; không lưu vào struct; luôn gọi hàm cancel (thường bằng `defer cancel()`) để giải phóng tài nguyên; hàm chặn lâu phải tôn trọng `ctx.Done()`; chỉ dùng `ctx.Value` cho dữ liệu theo request (trace id, tenant), không dùng để truyền tham số tuỳ chọn.
</details>

**1.15 ⭐⭐ Ai nên đóng channel? Điều gì xảy ra khi gửi vào hoặc đóng một channel đã đóng?**
<details><summary>Đáp án</summary>

Bên gửi đóng, và chỉ khi chắc chắn không còn ai gửi nữa. Có nhiều bên gửi thì dùng WaitGroup chờ tất cả xong rồi mới đóng (đúng như `Run` trong loggen). Gửi vào channel đã đóng gây panic; đóng hai lần cũng panic. Nhận từ channel đã đóng trả ngay zero value với `ok == false`. Đóng channel là cách "phát sóng" cho mọi bên nhận rằng không còn dữ liệu.
</details>

**1.16 ⭐⭐ Graceful shutdown trong một service Go làm thế nào?**
<details><summary>Đáp án</summary>

Bắt SIGINT/SIGTERM bằng `signal.NotifyContext` → context bị huỷ → các thành phần ngừng nhận việc mới (đóng listener, ngừng poll Kafka) → làm nốt việc dở (flush buffer, gửi nốt batch, commit offset) → chờ mọi goroutine thoát (WaitGroup) với một thời hạn tối đa → đóng kết nối → thoát mã 0. Trên Kubernetes, SIGTERM được gửi trước SIGKILL một khoảng `terminationGracePeriodSeconds` (mặc định 30 giây); shutdown phải xong trong khoảng đó. Lỗi hay gặp: gọi `os.Exit` trong lúc còn defer chưa chạy, khiến buffer chưa flush thì mất log.
</details>

**1.17 ⭐⭐ Làm sao giảm cấp phát bộ nhớ ở đường nóng của pipeline? Vì sao điều đó quan trọng?**
<details><summary>Đáp án</summary>

Ở 100k EPS, mỗi cấp phát thừa nhân lên 100k lần/giây, làm GC chạy nhiều, tốn CPU và tăng độ trễ đuôi (p99). Cách làm: API kiểu append để tái dùng buffer (`Encode(dst []byte, ...)`, `strconv.AppendInt`, `time.AppendFormat`); cấp phát trước sức chứa (`make([]T, 0, n)`); `sync.Pool` cho đối tượng tạm lớn; tránh `fmt.Sprintf` và nối chuỗi trong vòng lặp nóng; tránh chuyển qua lại `[]byte` và `string`. Đo bằng `go test -bench -benchmem`, `testing.AllocsPerRun`, pprof heap profile. Trong loggen, encoder RFC 5424 đạt 0 cấp phát, khoảng 174 ns/dòng.
</details>

**1.18 ⭐⭐⭐ Interface trong Go khác interface trong TypeScript/Java ở điểm nào? Thiết kế interface thế nào cho tốt?**
<details><summary>Đáp án</summary>

Go thoả mãn interface **ngầm**: kiểu nào có đủ method là dùng được, không cần khai báo `implements`. Nhờ vậy interface có thể do **bên dùng** định nghĩa sau, rất nhỏ (1–3 method), ví dụ `io.Writer`, mà không phải sửa kiểu gốc. Nguyên tắc: "accept interfaces, return structs"; interface càng nhỏ càng tốt; đừng tạo interface khi chỉ có một cách cài đặt (trừ khi cần thay thế lúc test). Khác TS: interface của TS chỉ tồn tại lúc biên dịch, còn interface của Go tồn tại lúc chạy (một cặp kiểu cộng giá trị). Bẫy: interface chứa con trỏ nil thì khác nil.
</details>

**1.19 ⭐⭐⭐ Vì sao `*rand.Rand` trong loggen là riêng cho mỗi goroutine thay vì dùng chung?**
<details><summary>Đáp án</summary>

`*rand.Rand` có trạng thái nội bộ và không an toàn khi nhiều goroutine dùng chung: dùng chung là data race (`go test -race` bắt được). Có thể bọc bằng mutex, nhưng khi đó mọi goroutine tranh nhau một khoá, giết hiệu năng. Mỗi goroutine giữ một rng riêng thì không chia sẻ gì, không cần khoá, lại tái lập được (seed theo chỉ số tenant). Đây là nguyên tắc chung: **ưu tiên không chia sẻ trạng thái** ("share memory by communicating") hơn là chia sẻ rồi khoá.
</details>
