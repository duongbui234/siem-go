# Lộ trình phát triển nghề nghiệp của lập trình viên

*Từ Intern đến Principal Engineer và xa hơn · Ví dụ dành cho người làm backend*

Bạn có thể thiết kế một cụm Kafka nhưng vẫn phải tra cứu sự khác nhau giữa `docker compose start` và `docker compose up -d`. Hai điều này hoàn toàn có thể cùng đúng. Khi đánh giá năng lực, hãy nhìn cách bạn phát hiện khoảng trống kiến thức, kiểm tra giả định và bảo vệ dữ liệu trước khi chạy lệnh.

Tài liệu này giúp bạn trả lời ba câu hỏi. Mình đã tự làm được gì? Bước tiếp theo đòi hỏi trách nhiệm nào? Mình có thể chứng minh sự tiến bộ bằng kết quả nào trong công việc?

## Mục lục

1. [Hai hướng phát triển nghề nghiệp](#hai-huong)
2. [Bản đồ cấp bậc và số năm tham khảo](#cap-bac)
3. [Từng cấp độ cần học gì và làm được gì?](#tung-cap)
4. [Cùng một sự cố Docker qua mười góc nhìn](#tinh-huong)
5. [Tech Lead, Architect, Manager và CTO khác nhau thế nào?](#vai-tro)
6. [Năm bước chuyển quan trọng từ Junior đến Principal](#buoc-chuyen)
7. [Mười hai nhóm kiến thức cho Backend Engineer](#kien-thuc)
8. [Cách học một chủ đề từ cơ bản đến chuyên sâu](#cach-hoc)
9. [Bài tập gắn với bốn dự án đang làm](#du-an)
10. [Bảng tự đánh giá và cách chọn mục tiêu](#tu-danh-gia)
11. [Kế hoạch 90 ngày có thể thực hiện ngay](#ke-hoach)
12. [Mẫu ghi thành tích, trao đổi với quản lý và ôn tập](#mau)

**Nếu chỉ có 15 phút**, hãy đọc mục 2, chọn hai cấp liền nhau ở mục 3, rồi điền một dòng trong bảng ở mục 10. Để lập kế hoạch dài hạn, đọc thêm mục 7 và 11.

<a id="hai-huong"></a>

## 1. Hai hướng phát triển nghề nghiệp

Nhiều công ty có hai hướng phát triển sau khi kỹ sư đã có đủ kinh nghiệm làm việc độc lập. Thời điểm rẽ nhánh tùy công ty và cơ hội thực tế.

```text
Intern → Fresher → Junior → Middle → Senior
                                       │
              ┌────────────────────────┴───────────────────────┐
              ▼                                                ▼
    Chuyên sâu kỹ thuật                              Quản lý kỹ thuật
    Individual Contributor (IC)                     Engineering Management
              │                                                │
            Staff                                   Engineering Manager
              ↓                                                ↓
        Senior Staff                             Senior Engineering Manager
              ↓                                                ↓
          Principal                                 Director of Engineering
              ↓                                                ↓
        Distinguished                                 VP of Engineering
              ↓
            Fellow
```

Hai cột minh họa các hướng đi. Những chức danh nằm ngang hàng không mặc nhiên tương đương về quyền quyết định, thu nhập hay cấp bậc. CTO là một vai trò điều hành có thể đến từ nhiều con đường. Đi đến cuối một cột không tự động dẫn tới vị trí đó.

| Câu hỏi | Hướng chuyên sâu kỹ thuật | Hướng quản lý kỹ thuật |
| --- | --- | --- |
| Mình chịu trách nhiệm chính về điều gì? | Chất lượng quyết định kỹ thuật và kết quả của hệ thống | Khả năng phát triển, phối hợp và giao kết quả của đội ngũ |
| Công việc điển hình | Thiết kế, viết và review code, xử lý sự cố, hướng dẫn kỹ sư, thống nhất giải pháp | Tuyển dụng, trao đổi 1:1, phản hồi hiệu suất, phân bổ người, quản lý ưu tiên |
| Mình tạo ảnh hưởng bằng cách nào? | Phân tích, thử nghiệm, thuyết phục và xây năng lực kỹ thuật dùng chung | Xây đội ngũ, giao quyền, xử lý xung đột và tạo điều kiện cho người khác làm việc |
| Khó khăn thường gặp | Phải tạo đồng thuận cả khi không có quyền quản lý trực tiếp | Phải đưa ra quyết định khó về con người, thời gian và nguồn lực |

**Cách thử trước khi chọn.** Trong một dự án nhỏ, hãy thử dẫn dắt một quyết định kiến trúc. Ở dự án khác, thử điều phối kế hoạch, giao việc và hướng dẫn một đồng nghiệp trong phạm vi bạn được giao. Sau mỗi lần, ghi lại công việc nào bạn muốn tiếp tục làm kể cả khi nó trở nên khó khăn.

<a id="cap-bac"></a>

## 2. Bản đồ cấp bậc và số năm tham khảo

Các khoảng năm dưới đây giữ lại để bạn hình dung một hành trình có thể xảy ra. Chúng chỉ là ví dụ minh họa, không bắt nguồn từ khảo sát thị trường hay tiêu chí tuyển dụng chính thức. Khoảng năm có thể chồng lấn. Khi đánh giá công việc thật, ưu tiên khung năng lực của công ty.

| Cấp trong bài | Chức danh | Số năm minh họa | Phạm vi trách nhiệm tiêu biểu |
| --- | --- | --- | --- |
| 0 | Intern | Đang thực tập | Bài tập hoặc thay đổi nhỏ có hướng dẫn |
| 1 | Fresher | 0–1 | Nhiệm vụ đơn giản, có tiêu chí hoàn thành rõ |
| 2 | Junior Software Engineer | 1–2 | Một phần tính năng từ code tới kiểm thử |
| 3 | Middle / Mid-level Software Engineer | 2–5 | Tính năng hoặc module hoàn chỉnh |
| 4 | Senior Software Engineer | 5–8 | Một dịch vụ, một miền nghiệp vụ hoặc vấn đề phức tạp của team |
| 5 | Staff Engineer | 7–12 | Vấn đề kỹ thuật cần nhiều team cùng giải quyết |
| 6 | Senior Staff Engineer | 10–15 | Nhiều hệ thống hoặc chương trình kỹ thuật lớn |
| 7 | Principal Engineer | 12–20 | Chiến lược kỹ thuật cho một lĩnh vực quan trọng |
| 8 | Distinguished Engineer | 15–25 | Năng lực kỹ thuật có ảnh hưởng rộng trong công ty |
| 9 | Engineering Fellow | 20+ | Đóng góp kỹ thuật lâu dài, có thể ảnh hưởng đến ngành |

**Đọc bảng đúng cách.** Có công ty gộp Fresher và Junior, gọi Middle là Software Engineer, hoặc chuyển thẳng từ Senior sang Principal. Một số tổ chức dùng thứ tự chức danh khác. Khi đọc tin tuyển dụng, hãy hỏi người giữ vị trí ấy quyết định việc gì, chịu trách nhiệm với ai và được đánh giá theo kết quả nào.

Một kỹ sư có thể rất giỏi cơ sở dữ liệu nhưng mới học vận hành container. Tự đánh giá từng năng lực giúp chọn đúng việc cần luyện. Senior cũng có thể là một đích nghề nghiệp lâu dài nếu bạn muốn tiếp tục làm sâu trong một team.

<a id="tung-cap"></a>

## 3. Từng cấp độ cần học gì và làm được gì?

Đọc mỗi phần theo ba bước. Hình dung công việc thực tế, xác định phần mình tự quyết được, rồi tìm bằng chứng có người khác kiểm tra lại được. Các ví dụ dưới đây là bài tập hoặc tình huống giả định.

### 3.1. Intern — Làm quen với công việc phần mềm

**Câu hỏi cần trả lời.** Mình có thể làm theo hướng dẫn, quan sát kết quả và mô tả đúng nơi bị vướng không?

- Học cú pháp một ngôn ngữ, hàm, cấu trúc dữ liệu cơ bản, Git, HTTP, SQL và cách đọc lỗi.
- Tập chạy dự án theo README, phân biệt đầu ra mong đợi và đầu ra thực tế.
- Khi gặp lỗi, ghi môi trường, lệnh đã chạy, phần lỗi liên quan và điều đã thử. Che mật khẩu, token và dữ liệu khách hàng.

**Bài tập.** Dùng `docker compose config --services` để xem dịch vụ đã khai báo và `docker compose ps -a` để xem container thực tế trong cùng project. Giải thích tại sao hai danh sách có thể khác nhau.

**Bằng chứng tiến bộ.** Một đồng nghiệp có thể làm lại bài tập theo ghi chú của bạn và biết bước nào cần hỏi nếu gặp lỗi.

### 3.2. Fresher — Hoàn thành nhiệm vụ nhỏ có hướng dẫn

**Câu hỏi cần trả lời.** Mình có hiểu từng bước vừa làm và biết cách kiểm tra kết quả không?

- Học CRUD (tạo, đọc, cập nhật, xóa), khóa chính, khóa ngoại, kiểm tra đầu vào, xác thực và unit test.
- Phân biệt image, container, volume, tên service, địa chỉ host và cổng bên trong container.
- Biết đọc thay đổi của mình qua `git diff`, giải thích từng dòng trước khi gửi review.

**Bài tập.** Viết hướng dẫn kết nối PostgreSQL của mini-siem. Giải thích vì sao client trên Ubuntu dùng `127.0.0.1:5433` còn client trong cùng Docker network dùng `postgres:5432`.

**Bằng chứng tiến bộ.** Bạn có thể dự đoán kết quả khi đổi địa chỉ, nhận ra mình đang kết nối sai instance và sửa mà không cần xóa dữ liệu.

### 3.3. Junior — Tự hoàn thành một yêu cầu rõ ràng

**Câu hỏi cần trả lời.** Mình có thể nhận một nhiệm vụ, làm đúng yêu cầu và kiểm thử cả trường hợp lỗi không?

- Học API, ORM, xử lý lỗi, logging, unit test, integration test và quy trình CI.
- Tập chia nhiệm vụ thành các thay đổi nhỏ, chủ động hỏi khi hợp đồng dữ liệu chưa rõ.
- Biết tìm nguyên nhân trong log, kiểm tra cấu hình và báo sớm trở ngại.

**Bài tập.** Giả sử được giao API liệt kê nguồn log của một tenant. Hãy nêu cách phân trang, trường hợp danh sách rỗng, giới hạn kích thước trang và test để tenant A không đọc được dữ liệu của tenant B.

**Bằng chứng tiến bộ.** Có thay đổi nhỏ, test tự động, ví dụ yêu cầu và phản hồi, cùng giải thích được lý do chọn cách xử lý lỗi.

### 3.4. Middle — Sở hữu trọn một tính năng

**Câu hỏi cần trả lời.** Mình có thể đưa một tính năng từ yêu cầu đến lúc vận hành, kể cả khi một phụ thuộc bị lỗi không?

- Học transaction, isolation level, chỉ mục, concurrency, cache và hàng đợi.
- Hiểu vòng đời dữ liệu từ đầu vào đến nơi ghi cuối. Xác định điểm có thể bị trùng hoặc mất dữ liệu.
- Biết viết thiết kế ngắn, ước lượng, triển khai, theo dõi sau phát hành và chuẩn bị cách hoàn nguyên.

**Bài tập.** Consumer xử lý sự kiện E42, ghi vào kho đích rồi dừng trước khi commit offset. Vẽ lại lần đọc tiếp theo. Chọn cách để xử lý lại E42 mà kết quả nghiệp vụ vẫn đúng.

**Bằng chứng tiến bộ.** Có kiểm thử tái hiện tình huống lỗi, giải thích được giới hạn của cách chống trùng và chỉ số cho thấy tính năng hoạt động sau triển khai.

### 3.5. Senior — Chịu trách nhiệm về kết quả của hệ thống

**Câu hỏi cần trả lời.** Khi yêu cầu còn mơ hồ hoặc hệ thống gặp sự cố, mình có thể giúp cả team quyết định việc cần làm trước không?

- Học thiết kế hệ thống, mô hình lỗi, giới hạn tài nguyên, độ trễ, độ bền dữ liệu, khả năng phục hồi và an toàn thông tin.
- Làm rõ mục tiêu dịch vụ, thiết kế phép đo, điều tra sự cố, viết hướng dẫn vận hành và hỗ trợ đồng nghiệp.
- Biết lúc nào nên đơn giản hóa, hoãn thay đổi hoặc yêu cầu thêm bằng chứng.

**Bài tập có số liệu.** Giả sử nguồn gửi 100.000 sự kiện/giây và kho đích ngừng nhận 30 phút. Nếu đầu vào không đổi, backlog tăng thêm `100.000 × 1.800 = 180 triệu` sự kiện. Sau khôi phục, hệ thống xử lý 150.000 sự kiện/giây trong khi vẫn nhận 100.000. Tốc độ rút backlog là 50.000/giây, cần khoảng 60 phút để bắt kịp. Nếu chỉ xử lý được 100.000/giây thì backlog không giảm.

**Câu hỏi tiếp theo.** Kafka có đủ dung lượng và thời gian lưu không? Hệ thống phát tín hiệu gì khi không theo kịp? Nếu tốc độ đọc tăng làm kho đích quá tải trở lại thì giới hạn ở đâu?

**Bằng chứng tiến bộ.** Team có thể tự kiểm tra và phục hồi theo hướng dẫn của bạn. Kết luận có số đo, giả định và điều kiện làm nó không còn đúng.

### 3.6. Staff — Giải quyết một vấn đề xuyên team

**Câu hỏi cần trả lời.** Nếu mình nghỉ hai tuần, các team có tiếp tục phối hợp và tự vận hành giải pháp này được không?

- Học thiết kế hợp đồng API và sự kiện, tương thích ngược, chuyển đổi dữ liệu, quyền sở hữu và quản trị thay đổi.
- Tìm nguyên nhân chung của các lỗi lặp lại. Thử với một team trước khi đề nghị các team khác áp dụng.
- Rèn khả năng thuyết phục khi không có quyền quản lý trực tiếp và giúp Senior khác dẫn dắt từng phần.

**Bài tập.** Team ingestion muốn đổi schema Kafka, trong khi hai consumer chưa thể nâng cấp cùng lúc. Viết kế hoạch bổ sung trường mới, kiểm thử consumer cũ, chuyển đổi theo giai đoạn, đo mức sử dụng trường cũ và thống nhất điều kiện ngừng hỗ trợ.

**Bằng chứng tiến bộ.** Nhiều team chuyển đổi độc lập, hiểu trách nhiệm của mình và có dữ liệu cho thấy số lỗi tương thích hoặc thời gian phối hợp đã giảm.

### 3.7. Senior Staff — Điều phối thay đổi qua nhiều hệ thống

**Câu hỏi cần trả lời.** Đầu tư nào sẽ tháo gỡ một trở ngại lặp lại ở nhiều sản phẩm mà vẫn giữ được khả năng vận hành độc lập?

- Học kiến trúc nền tảng, quản lý phụ thuộc, phân bổ chi phí, lộ trình migration và ranh giới giữa các team.
- Đánh giá cả chi phí xây dựng, vận hành, hỗ trợ và ngừng hệ thống cũ.
- Xác định phần có thể chuẩn hóa và phần cần giữ riêng vì yêu cầu khách hàng hoặc độ tin cậy.

**Bài tập.** Hai sản phẩm cùng nhận sự kiện. So sánh ba lựa chọn gồm dùng chung thư viện, dùng chung dịch vụ ingestion và tiếp tục vận hành riêng. Xét khả năng cô lập sự cố, tốc độ thay đổi, chi phí trực vận hành và quyền sở hữu.

**Bằng chứng tiến bộ.** Có lộ trình theo giai đoạn, người chịu trách nhiệm từng phần, cách đo sự chấp nhận và điều kiện dừng đầu tư nếu lợi ích không xuất hiện.

### 3.8. Principal — Định hướng kỹ thuật cho một lĩnh vực lớn

**Câu hỏi cần trả lời.** Quyết định nào hôm nay sẽ giúp tổ chức đạt mục tiêu trong vài năm tới và vẫn còn đường thay đổi nếu giả định sai?

Principal cần chiều sâu để kiểm chứng một quyết định khó, đồng thời hiểu ảnh hưởng đến chi phí, sản phẩm và năng lực của đội ngũ. Không ai cần thông thạo mọi công nghệ ở cùng một mức.

| Nhóm năng lực | Ví dụ cần hiểu | Câu hỏi để tự kiểm tra |
| --- | --- | --- |
| Nền tảng máy tính | CPU, bộ nhớ, I/O, mạng, runtime, storage engine | Bằng chứng nào cho thấy nút thắt nằm ở CPU thay vì chờ đĩa? |
| Hệ phân tán | Đồng thuận, replication, tính nhất quán, phân vùng mạng, thứ tự và retry | Khi mất liên lạc giữa hai vùng, thao tác nào còn an toàn để tiếp tục? |
| Kiến trúc | Multi-tenancy, cô lập lỗi, vòng đời dữ liệu, nâng cấp và khôi phục | Một khách hàng tăng tải gấp 10 lần ảnh hưởng đến ai? |
| Kinh tế kỹ thuật | Chi phí trên mỗi TB, mỗi khách hàng, công sức bảo trì, tự xây hay mua | Lúc nào tự vận hành có lợi hơn thuê dịch vụ nếu tính cả chi phí nhân sự? |
| Lãnh đạo kỹ thuật | Viết đề xuất, giải quyết bất đồng, đào tạo Staff, đánh giá rủi ro | Ai đủ khả năng phản biện, tiếp quản và sửa quyết định khi bối cảnh đổi? |

**Bài tập.** Giả định một sản phẩm SIEM hướng tới 1.000 khách hàng và tải đỉnh 10 triệu sự kiện/giây. Trước khi chọn công nghệ, hỏi tải trung bình, thời gian duy trì đỉnh, kích thước sự kiện, độ lệch giữa khách hàng, thời gian lưu, yêu cầu vị trí dữ liệu và ngân sách. Với 1 KB mỗi sự kiện theo đơn vị thập phân, tải đỉnh là khoảng 10 GB/s trước nén và nhân bản. Chỉ khi tải đó duy trì đủ 24 giờ mới ra 864 TB/ngày. Không dùng tải đỉnh làm tải trung bình nếu chưa có bằng chứng.

**Bằng chứng tiến bộ.** Có quyết định đầu tư được các bên hiểu, thử nghiệm để bác bỏ giả định rủi ro nhất, tiêu chí chuyển hướng và kết quả được theo dõi sau khi triển khai.

### 3.9. Distinguished — Tạo năng lực dùng rộng trong công ty

**Câu hỏi cần trả lời.** Lĩnh vực nào đáng đầu tư nhiều năm để các đơn vị độc lập cùng tiến bộ?

Ví dụ, nhiều sản phẩm gặp sự cố khi nâng cấp hệ thống tại chỗ của khách hàng. Bạn cần tìm vấn đề chung, cùng các nhóm thiết kế quy trình tương thích và phục hồi, chọn nhóm thử nghiệm, rồi tạo điều kiện để từng đơn vị tự thực hiện. Một chuẩn hữu ích phải có chủ sở hữu, ngoại lệ hợp lý và đường nâng cấp chính nó.

**Bằng chứng tiến bộ.** Thay đổi bền vững qua nhiều chu kỳ sản phẩm, có số liệu về hiệu quả và có thế hệ kỹ sư kế tiếp đủ khả năng tiếp tục dẫn dắt.

### 3.10. Engineering Fellow — Đóng góp kỹ thuật có giá trị lâu dài

**Câu hỏi cần trả lời.** Có vấn đề nền tảng nào mà một cách tiếp cận mới sẽ mở ra khả năng trước đây chưa thực hiện được?

Tùy công ty, đóng góp có thể là phương pháp lưu trữ mới, hạ tầng điện toán dùng rộng rãi, thuật toán, công cụ hoặc tiêu chuẩn kỹ thuật. Công việc có thể bao gồm nghiên cứu, xây nguyên mẫu, đo độc lập, triển khai và hướng dẫn những người phát triển thế hệ tiếp theo.

**Bằng chứng tiến bộ.** Người khác có thể kiểm chứng kết quả, ứng dụng được công trình trong thực tế và tiếp tục phát triển nó. Đây là chức danh hiếm, có những công ty hoàn toàn không dùng.

<a id="tinh-huong"></a>

## 4. Cùng một sự cố Docker qua mười góc nhìn

**Tình huống.** Laptop thỉnh thoảng bị giật. Nhiều dự án Compose cùng chạy. Ba broker Kafka có lúc chạy healthcheck gần nhau, CPU tăng theo đợt. Dữ liệu Kafka được phát hiện nằm ngoài đường dẫn volume dự kiến. Chưa đủ bằng chứng để kết luận Kafka là nguyên nhân duy nhất.

| Cấp | Câu hỏi đặt ra | Kết quả công việc có thể kiểm tra |
| --- | --- | --- |
| Intern | Máy đang chạy container nào? | Danh sách container, trạng thái, giờ quan sát |
| Fresher | Dừng cách nào để sáng mai bật lại? | Phân biệt `stop/start` với `down/up` và hậu quả với lớp ghi |
| Junior | Tiến trình nào dùng tài nguyên đúng lúc máy giật? | Mẫu CPU, RAM, I/O và log cùng mốc giờ |
| Middle | Có tải theo chu kỳ hay nhiều công việc vô tình chạy cùng lúc? | So thời điểm probe với tiến trình Java và thử tái hiện |
| Senior | Thay đổi nào giảm giật mà vẫn giữ dữ liệu và phát hiện lỗi kịp thời? | Thử nghiệm có đối chứng, đánh giá rủi ro mất dữ liệu, kế hoạch hoàn nguyên |
| Staff | Các team khác có lặp lại lỗi cấu hình này không? | Phép kiểm tự động so thư mục ghi thật với mount và hướng dẫn chung |
| Senior Staff | Có nên chuẩn hóa môi trường dev giữa nhiều sản phẩm? | Thử cấu hình nhẹ ở hai dự án, đo thời gian khởi động và độ sát môi trường thật |
| Principal | Khi nào môi trường local, từ xa hay hạ tầng dùng chung đem lại hiệu quả tốt nhất? | So tổng chi phí, năng suất, độ trễ, dữ liệu nhạy cảm và khả năng làm việc ngoại tuyến |
| Distinguished | Vấn đề này có phản ánh trở ngại chung của toàn công ty không? | Nếu có đủ bằng chứng, chiến lược nền tảng và cách đánh giá qua nhiều đơn vị |
| Fellow | Phần nào của bài toán còn thiếu lời giải nền tảng? | Chỉ đầu tư nghiên cứu nếu các phương án hiện có đã được thử và giới hạn được chứng minh |

**Điểm cần nhớ.** Người có kinh nghiệm vẫn có thể trực tiếp gõ `docker stats`. Biết giữ phạm vi giải pháp vừa đủ cũng là một kỹ năng cấp cao. Nếu một người chỉ cần dừng lab sau giờ làm và không ai khác gặp vấn đề, tạo cả nền tảng phát triển mới sẽ khó biện minh.

### Tự luyện cách phân biệt dữ kiện và suy luận

- **Dữ kiện** có ba healthcheck gần thời điểm nhau và một mẫu CPU cao.
- **Giả thuyết** các tiến trình kiểm tra chạy cùng lúc gây giật giao diện.
- **Giả thuyết cạnh tranh** laptop bị giới hạn nhiệt hoặc chờ I/O khiến giao diện và healthcheck cùng chậm.
- **Phép thử** giữ thao tác người dùng giống nhau và so sánh nhiều khoảng có lab chạy, lab dừng, rồi lab chạy lại khi được phép gián đoạn.
- **Giới hạn** nếu tắt cả lab làm máy mượt hơn, kết quả chỉ thu hẹp vấn đề về nhóm dịch vụ. Muốn kết luận riêng probe cần phép thử cô lập khác.
- **Quyết định tạm thời** giữ lại container cũ có dữ liệu cần bảo toàn. Chỉ thử thao tác thay container trên bản thử có đường phục hồi.

<a id="vai-tro"></a>

## 5. Tech Lead, Architect, Manager và CTO khác nhau thế nào?

**Cấp bậc** cho biết mức độ trách nhiệm kỳ vọng ở một kỹ sư. **Vai trò** diễn tả việc người đó được giao trong một tổ chức hoặc giai đoạn cụ thể. Một Senior có thể được giao làm Tech Lead cho một dự án. Một Staff có thể phụ trách một sáng kiến liên nhóm mà không quản lý nhân sự.

| Vai trò | Trọng tâm | Ví dụ quyết định |
| --- | --- | --- |
| Tech Lead | Dẫn dắt cách team giải quyết vấn đề kỹ thuật | Chia giai đoạn chuyển schema và tổ chức review |
| Team Lead | Điều phối một đội, có thể kiêm quản lý tùy công ty | Phân công, tháo gỡ phụ thuộc, theo dõi tiến độ |
| Software Architect | Cấu trúc phần mềm và ranh giới module | Quy định phần nào của domain được phụ thuộc vào phần khác |
| Solution Architect | Giải pháp khớp nhu cầu khách hàng và ràng buộc tích hợp | Chọn phương án triển khai tại chỗ hay trên cloud |
| System Architect | Tương tác giữa các thành phần của hệ thống | Thiết kế luồng dữ liệu, lưu trữ, mạng và phục hồi |
| Enterprise Architect | Sự phù hợp giữa hệ thống và chiến lược doanh nghiệp | Quyết định năng lực nào nên dùng chung giữa các đơn vị |
| Engineering Manager | Con người, hiệu quả và tính bền vững của team | Phát triển năng lực, giao trách nhiệm, tuyển dụng, xử lý quá tải |
| Senior Engineering Manager | Nhiều team hoặc đội có phạm vi lớn | Xử lý phụ thuộc và phát triển các quản lý mới |
| Director / Head of Engineering | Định hướng tổ chức kỹ thuật trong một phạm vi | Phân bổ ngân sách và nhân sự giữa các chương trình |
| VP of Engineering | Khả năng thực thi ở quy mô tổ chức | Chọn cấu trúc tổ chức để đạt mục tiêu tăng trưởng |
| CTO | Chiến lược công nghệ gắn với mục tiêu doanh nghiệp | Hướng đầu tư, rủi ro dài hạn và lợi thế công nghệ |

**Khi cân nhắc một vị trí mới**, hỏi cụ thể ai quyết định cuối cùng về thiết kế, ai đánh giá hiệu suất nhân sự, ai chịu trách nhiệm khi có sự cố, và sau sáu tháng công ty mong nhìn thấy kết quả gì. Cùng một chức danh có thể dẫn đến hai công việc rất khác nhau.

<a id="buoc-chuyen"></a>

## 6. Năm bước chuyển quan trọng từ Junior đến Principal

| Bước chuyển | Việc cần tập thêm | Dấu hiệu dễ nhầm với sự tiến bộ |
| --- | --- | --- |
| Junior → Middle | Tự làm rõ đầu vào, chia nhỏ việc, xử lý nhánh lỗi và theo tới sau phát hành | Hoàn thành nhiều ticket nhưng người khác phải xử lý mọi tình huống ngoài dự kiến |
| Middle → Senior | Xác định đúng vấn đề, cân nhắc rủi ro và giúp team tự vận hành | Tự xử lý mọi sự cố khiến cả nhóm luôn phải đợi mình |
| Senior → Staff | Tạo đồng thuận và kết quả dùng được qua nhiều team | Viết tiêu chuẩn rất dài nhưng chưa ai tự áp dụng thành công |
| Staff → Senior Staff | Sắp xếp thứ tự nhiều sáng kiến và phát triển người dẫn dắt ở từng nhóm | Tham gia mọi cuộc họp nhưng các quyết định vẫn bị tắc |
| Senior Staff → Principal | Nối lựa chọn công nghệ với mục tiêu dài hạn, chi phí và khả năng thay đổi hướng | Đề xuất kiến trúc quy mô lớn khi chưa chứng minh vấn đề đáng đầu tư |

### Cách thực hành khi chưa có chức danh mới

1. Hỏi quản lý hoặc người hướng dẫn về một vấn đề có thật trong phạm vi bạn được phép xử lý.
2. Chốt kết quả mong đợi, ranh giới quyết định và một thời điểm xem lại.
3. Đưa ra ít nhất hai lựa chọn, kể cả giữ nguyên hiện trạng nếu hợp lý. So bằng cùng tiêu chí.
4. Thử thay đổi nhỏ nhất giúp phân biệt hai lựa chọn. Ghi cả kết quả trái với dự đoán.
5. Nhờ người khác dùng thử, bàn giao hoặc phản biện. Kiểm tra sau vài tuần xem tác dụng còn duy trì không.

Nếu đang làm dự án cá nhân, bạn vẫn luyện được thiết kế, đo tải, viết tài liệu và phục hồi. Để có bằng chứng về phối hợp giữa người thật, hãy tìm cơ hội review chéo, làm dự án chung hoặc hướng dẫn đồng nghiệp. Bốn repository của một người chưa đủ chứng minh ảnh hưởng tới bốn team.

<a id="kien-thuc"></a>

## 7. Mười hai nhóm kiến thức cho Backend Engineer

Mỗi dòng đi từ một câu hỏi cơ bản tới một thử thách khó hơn. Chọn nhóm phục vụ vấn đề đang giải quyết. Không cần học xong cả bảng rồi mới bắt đầu dự án.

| Nhóm | Nền tảng cần nắm | Câu hỏi nâng cao và bài tập |
| --- | --- | --- |
| 1. Khoa học máy tính | Tiến trình, luồng, RAM, filesystem, TCP, DNS | Dùng số liệu để phân biệt thiếu CPU, chờ I/O và nghẽn mạng. Giải thích tác động của page cache. |
| 2. Ngôn ngữ và runtime | Go, TypeScript, quản lý lỗi, vòng đời đối tượng | Đo cấp phát bộ nhớ, thời gian chờ, goroutine hoặc event loop. Chứng minh một tối ưu bằng profile. |
| 3. Cấu trúc dữ liệu và thuật toán | Mảng, map, cây, hàng đợi, độ phức tạp | So bộ nhớ và độ trễ khi phân phối dữ liệu lệch. Chọn cấu trúc cho bài đếm top K với dung lượng hữu hạn. |
| 4. Cơ sở dữ liệu | SQL, khóa, chỉ mục, transaction | Đọc kế hoạch truy vấn, hiểu MVCC và WAL. Chứng minh thay đổi chỉ mục có lợi cả khi tính chi phí ghi. |
| 5. Cache và Redis | TTL, cache hit, cache miss, eviction | Phân loại dữ liệu được phép mất, thử khi cache hết hạn đồng loạt và xác định hành vi khi hết RAM. |
| 6. Hàng đợi và streaming | Kafka, RabbitMQ, producer, consumer, offset | Mô phỏng crash giữa ghi và xác nhận. Đo lag, xử lý trùng và tính thời gian bắt kịp. |
| 7. Hệ phân tán | Replication, quorum, thứ tự sự kiện, mô hình nhất quán | Giải thích Raft qua tình huống mất đa số. Phân tích thao tác nào phải dừng khi mạng phân vùng và vì sao. |
| 8. Hạ tầng | Linux, Docker, network, volume, CI/CD | Chứng minh dữ liệu sống qua thay container trên lab thử. Học Kubernetes khi đã hiểu nhu cầu điều phối. |
| 9. Kiến trúc phần mềm | Module, interface, phân tách trách nhiệm | Vẽ ranh giới nghiệp vụ, so monolith với dịch vụ riêng và ghi rõ khi nào nên tách. |
| 10. Độ tin cậy | Log, metric, trace, độ trễ, tỷ lệ lỗi | Chọn chỉ số người dùng cảm nhận, đặt mục tiêu, thử khôi phục và viết báo cáo sau sự cố. |
| 11. An toàn thông tin | Xác thực, phân quyền, bảo vệ bí mật và dữ liệu | Vẽ ranh giới tin cậy, viết test cách ly tenant, kiểm tra quyền tối thiểu và quy trình thu hồi quyền. |
| 12. Lãnh đạo kỹ thuật | Review, viết đề xuất, hướng dẫn và phản hồi | Dẫn dắt một lựa chọn có đánh đổi, thống nhất người chịu trách nhiệm và đo hiệu quả sau khi áp dụng. |

### Từ điển nhanh cho người mới

| Thuật ngữ | Nghĩa thực dụng |
| --- | --- |
| CI/CD | Tự động hóa kiểm tra, đóng gói và đưa thay đổi tới môi trường sử dụng. |
| ORM | Công cụ ánh xạ dữ liệu giữa đối tượng trong code và bảng trong cơ sở dữ liệu. |
| MVCC | Cơ chế dùng nhiều phiên bản dữ liệu để các giao dịch có góc nhìn phù hợp khi chạy đồng thời. |
| WAL | Nhật ký ghi trước của cơ sở dữ liệu, phục vụ phục hồi thay đổi khi cần. |
| TTL / eviction | Thời gian sống của một mục dữ liệu và việc loại bớt dữ liệu theo chính sách khi thiếu bộ nhớ. |
| Idempotency | Thực hiện lại cùng một yêu cầu vẫn giữ đúng kết quả nghiệp vụ mong muốn. |
| Backpressure | Khi bên xử lý chậm, hệ thống truyền tín hiệu hoặc giới hạn đầu vào để tránh tích lũy vô hạn. |
| p99 | Phân vị 99. Nếu p99 là 250 ms, khoảng 99% quan sát trong tập đo có giá trị không quá mức đó. |
| SLI / SLO | Chỉ số mức dịch vụ và mục tiêu đặt cho chỉ số đó trong một khoảng thời gian xác định. |
| RPO / RTO | Mức mất dữ liệu tối đa chấp nhận theo thời gian và thời gian mục tiêu để khôi phục dịch vụ. |
| RFC / ADR | Tài liệu đề nghị góp ý trước quyết định và bản ghi bối cảnh, lựa chọn, hệ quả của một quyết định kiến trúc. |
| Rollback | Quay về trạng thái trước. Cần xem riêng mã ứng dụng, cấu hình và dữ liệu có tương thích hay không. |
| Trade-off | Khi chọn một phương án, mình được lợi gì, phải trả giá gì và ai chịu phần chi phí đó? |

<a id="cach-hoc"></a>

## 8. Cách học một chủ đề từ cơ bản đến chuyên sâu

Ví dụ với Docker Compose. Hãy học theo bốn tầng, tuỳ chỗ đang vướng mà đi sâu hoặc quay lại.

| Tầng | Điều cần làm được | Ví dụ |
| --- | --- | --- |
| Nền tảng, Fresher–Junior | Giải thích thuật ngữ và từng tham số | `-d` chạy tách khỏi terminal. `exec -T` tắt cấp terminal giả, hữu ích khi truyền dữ liệu qua pipe. |
| Trung cấp, Middle | Hiểu cơ chế và dự đoán kết quả | Giải thích vì sao sửa cổng rồi `start` vẫn thấy cổng cũ. |
| Nâng cao, Senior | Nhận diện rủi ro, đo và phục hồi | Xác nhận đường dẫn dữ liệu thật, thử phục hồi và kiểm tra trước khi thay container. |
| Chuyên sâu, Staff–Principal | Quyết định có nên áp dụng giải pháp rộng hơn | Tính chi phí duy trì lab, tần suất lỗi, ảnh hưởng người dùng và phương án triển khai qua nhiều nhóm. |

### Tám câu hỏi để học bất kỳ công nghệ nào

1. **Đó là gì?** Giải thích bằng một câu đủ rõ cho người chưa làm dự án.
2. **Vì sao cần?** Mô tả vấn đề xảy ra khi chưa có nó.
3. **Hoạt động thế nào?** Vẽ đường đi của một đầu vào cụ thể qua từng bước.
4. **Khi nào dùng?** Nêu một trường hợp phù hợp và một trường hợp nên chọn cách khác.
5. **Nếu thay đổi thì sao?** Dự đoán tác động trước khi chạy.
6. **Người mới hay nhầm gì?** Viết ví dụ có thể kiểm tra lại.
7. **Vận hành thực tế cần chú ý gì?** Tính chi phí, rủi ro, cách đo và cách hoàn nguyên.
8. **Tự chứng minh được chưa?** Làm bài tập không nhìn đáp án, giải thích kết quả và giới hạn của phép thử.

**Ví dụ một chi tiết nhỏ đáng hỏi.** Trong Compose, `restart: "no"` biểu thị chuỗi tên chính sách. Dấu nháy giữ rõ kiểu chuỗi, tránh cách một số trình đọc YAML có thể hiểu `no` thành giá trị logic. Sau khi đọc, tự kiểm tra bằng `docker compose config` ở một lab mẫu. Không chia sẻ toàn bộ kết quả nếu có biến môi trường nhạy cảm.

<a id="du-an"></a>

## 9. Bài tập gắn với bốn dự án đang làm

Đây là gợi ý thực hành. Hãy kiểm tra mã nguồn và trạng thái hiện tại trước khi chọn. Dùng dữ liệu mẫu, chỉ thử lỗi trong môi trường riêng được phép gián đoạn.

### Mini-SIEM — Độ bền dữ liệu và vận hành

- **Cơ bản.** Vẽ đường đi từ nguồn log đến Kafka và kho sự kiện. Đánh dấu rõ phần thiết kế và phần đã chạy được.
- **Trung cấp.** Đối chiếu thư mục ghi thật của từng broker với danh sách mount. Giải thích vì sao khởi động lại thành công chưa chứng minh dữ liệu sống qua thay container.
- **Nâng cao.** Trên lab độc lập, thử phục hồi một sự kiện có ID biết trước. Đo thời gian phục hồi và đối soát số bản ghi.
- **Mở rộng.** Đề xuất phép kiểm dùng lại cho nhiều dự án. Ghi rõ ai sẽ bảo trì và điều kiện nào khiến phép kiểm báo sai.

**Sản phẩm có thể bàn giao.** Một hướng dẫn kiểm tra lưu trữ, một bảng kết quả trước và sau, cùng một quyết định về điều kiện cho phép thay broker.

### Flash Sale — Tính đúng đắn khi có nhiều yêu cầu đồng thời

- **Cơ bản.** Vẽ luồng mua hàng. Phân biệt dữ liệu có thể tạo lại từ nguồn gốc với dữ liệu mất đi sẽ làm sai tồn kho hoặc trạng thái đơn.
- **Trung cấp.** Giả sử chỉ còn một sản phẩm và có hai yêu cầu mua cùng lúc. Viết tiêu chí để không bán quá số lượng cho phép.
- **Nâng cao.** Giả lập client gửi lại cùng yêu cầu sau timeout. Kiểm tra số lần trừ kho, số đơn tạo ra và trạng thái sau phục hồi.
- **Mở rộng.** So các phương án giữ tính nhất quán bằng cùng một tải thử, cùng quy tắc nghiệp vụ và cùng cách đo lỗi.

**Sản phẩm có thể bàn giao.** Kịch bản kiểm thử đồng thời, bảng thông lượng và độ trễ, số đơn sai nếu có, cùng giải thích tại sao chọn phương án cuối.

### EXT EDR — Tương thích hợp đồng và khả năng vận hành

- **Cơ bản.** Dùng dữ liệu giả để vẽ một lần trao đổi giữa agent mô phỏng và backend. Gọi tên bên gửi, bên nhận và phiên bản hợp đồng.
- **Trung cấp.** Lập ma trận client cũ/mới kết nối server cũ/mới. Xác định trường nào được phép thiếu và hành vi mặc định.
- **Nâng cao.** Viết kế hoạch nâng cấp từng phần và cách phát hiện client gặp lỗi tương thích mà không ghi nội dung nhạy cảm.
- **Mở rộng.** Thống nhất với bên phụ trách client về thời gian hỗ trợ, người quyết định ngừng phiên bản và cơ chế thông báo.

**Sản phẩm có thể bàn giao.** Ma trận tương thích bốn ô, một bộ test hợp đồng và kế hoạch hoàn nguyên có người phụ trách.

### DBX — Đo hiệu năng trên nhiều nguồn dữ liệu

- **Cơ bản.** Chọn một truy vấn chỉ đọc trên dữ liệu mẫu. Tách thời gian kết nối, thực thi, truyền kết quả và hiển thị.
- **Trung cấp.** Với cùng bộ dữ liệu, tăng số dòng trả về theo từng bước. Đo RAM và thời gian xuất hiện trang đầu.
- **Nâng cao.** So sánh phân trang với đọc theo luồng. Kiểm tra hành vi khi người dùng hủy truy vấn hoặc đóng màn hình.
- **Mở rộng.** Xác định hành vi chung nên chuẩn hóa giữa driver và những khác biệt phải giữ theo từng hệ quản trị.

**Sản phẩm có thể bàn giao.** Báo cáo benchmark tái lập được, dữ liệu mẫu, phiên bản môi trường và một đề xuất cải tiến có ngưỡng chấp nhận.

<a id="tu-danh-gia"></a>

## 10. Bảng tự đánh giá và cách chọn mục tiêu

Chọn công việc trong ba tháng gần nhất. Cho từng dòng một mức dựa trên bằng chứng, để trống nếu chưa có cơ hội trải nghiệm.

| Mức | Cách nhận biết |
| --- | --- |
| 0 | Đã gặp nhưng chưa giải thích được hoặc chưa biết bắt đầu từ đâu. |
| 1 | Làm được khi có hướng dẫn từng bước. |
| 2 | Tự hoàn thành trường hợp thông thường và kiểm tra kết quả. |
| 3 | Xử lý tình huống khó, giải thích đánh đổi và hỗ trợ người khác làm lại. |
| 4 | Giúp nhiều người tự giải quyết vấn đề tương tự, theo dõi được hiệu quả qua thời gian. |

| Năng lực | Mức hiện tại | Bằng chứng gần nhất | Việc tiếp theo |
| --- | --- | --- | --- |
| Viết code và kiểm thử | … | … | … |
| Đọc code và debug | … | … | … |
| Database và mô hình dữ liệu | … | … | … |
| Concurrency và tính đúng đắn | … | … | … |
| Hệ phân tán và messaging | … | … | … |
| Linux, Docker và triển khai | … | … | … |
| Quan sát, độ tin cậy và phục hồi | … | … | … |
| Quyền truy cập và an toàn dữ liệu | … | … | … |
| Thiết kế và diễn giải đánh đổi | … | … | … |
| Làm rõ yêu cầu và ưu tiên | … | … | … |
| Hướng dẫn, phối hợp và bàn giao | … | … | … |
| Đánh giá tác động tới người dùng và chi phí | … | … | … |

**Không cộng điểm để suy ra chức danh.** Một bài lab tốt có thể chứng minh kiến thức kỹ thuật. Chứng minh khả năng dẫn dắt còn cần quan sát cách bạn làm việc với người khác trong nhiều tình huống.

### Ví dụ điền một dòng

| Năng lực | Mức | Bằng chứng | Việc tiếp theo |
| --- | --- | --- | --- |
| Docker và triển khai | 2, ví dụ giả định | Tự phân biệt `start` và `up`, biết xem kế hoạch trước khi chạy và xác minh mount | Nhờ một người khác làm theo hướng dẫn trên lab thử, ghi lại điểm họ hiểu sai và bổ sung phép kiểm phục hồi |

### Chọn một mục tiêu cho tháng tới

1. Liệt kê ba việc mất nhiều thời gian hoặc gây rủi ro nhất trong công việc.
2. Đánh dấu việc nào có thể tự thử an toàn và có người phản hồi.
3. Chọn **một năng lực kỹ thuật và một kỹ năng phối hợp** cùng phục vụ vấn đề đó.
4. Viết kết quả mong đợi theo mẫu “Trước ngày …, tôi sẽ …, kiểm chứng bằng …, nhờ … phản biện”.
5. Đặt lịch xem lại sau hai tuần. Nếu không có tiến triển, thu nhỏ phạm vi hoặc thay bài tập.

<a id="ke-hoach"></a>

## 11. Kế hoạch 90 ngày có thể thực hiện ngay

Ví dụ này chọn mini-siem vì một tình huống nhỏ đã chạm vào nhiều kỹ năng quan trọng. Có thể thay bằng bài tập tương ứng ở mục 9. Mục tiêu là xây được một bộ bằng chứng về năng lực, không cam kết thăng cấp trong ba tháng.

| Thời gian | Trọng tâm | Việc cần làm | Điều kiện hoàn thành |
| --- | --- | --- | --- |
| Ngày 1–7 | Xác định điểm xuất phát | Điền bảng mục 10, chọn người phản biện và một vấn đề | Viết được mục tiêu, phạm vi, giới hạn và cách đo trong một trang |
| Ngày 8–14 | Hiểu hệ thống | Vẽ luồng dữ liệu, network, cổng và mount | Giải thích được một lần ghi và một lần đọc từ đầu đến cuối |
| Ngày 15–30 | Đo hiện trạng | Thu mẫu tài nguyên, so sánh các giả thuyết, ghi cách tái hiện | Người khác lặp lại được phép đo và biết giới hạn của nó |
| Ngày 31–45 | So phương án | Viết RFC ngắn, so giữ nguyên với ít nhất một thay đổi | Có tiêu chí lựa chọn và ý kiến phản biện đã xử lý |
| Ngày 46–60 | Thử nghiệm | Dùng lab cách ly, chạy trường hợp bình thường và trường hợp lỗi | Có kết quả trước và sau, phép kiểm dữ liệu và cách quay lại |
| Ngày 61–75 | Bàn giao | Viết hướng dẫn vận hành, mời người khác làm thử | Ghi được bước gây nhầm, điều chỉnh tài liệu và thử lại |
| Ngày 76–90 | Đánh giá tác động | So kết quả với mục tiêu ban đầu, thu phản hồi và ghi bài học | Có một bản tóm tắt thành tích, một giới hạn còn tồn tại và một mục tiêu mới |

### Nếu chỉ có ba giờ mỗi tuần

- **Buổi 1, 45 phút.** Đọc đúng phần liên quan và dự đoán kết quả.
- **Buổi 2, 90 phút.** Thực hành, lưu dữ liệu và ghi điều khác dự đoán.
- **Buổi 3, 45 phút.** Viết lại kết quả, giải thích cho người khác và chọn bước tiếp theo.

Nếu hết thời gian, hãy giảm số công nghệ thử trong tuần, giữ lại bước kiểm tra kết quả và ghi chép.

<a id="mau"></a>

## 12. Mẫu ghi thành tích, trao đổi với quản lý và ôn tập

### Nhật ký thành tích hằng tuần

Sao chép mẫu này vào ghi chú cá nhân. Có thể ghi cả quyết định dừng một hướng tốn kém khi thử nghiệm cho thấy nó không phù hợp.

```text
Tuần / dự án:
Người gặp vấn đề và tác động:
Số liệu ban đầu, thời gian và cách đo:
Trách nhiệm của tôi:
Ai khác đã đóng góp và đóng góp gì:
Các lựa chọn đã cân nhắc:
Quyết định và lý do:
Kết quả đo được sau thay đổi:
Điều còn chưa chứng minh được:
Liên kết bằng chứng đã loại bỏ thông tin nhạy cảm:
Phản hồi nhận được:
Bước tiếp theo và ngày xem lại:
```

### Ví dụ ghi thành tích có thể kiểm chứng

**Mô tả còn thiếu thông tin.** “Đã tối ưu Docker và cải thiện hiệu năng máy.”

**Mô tả tốt hơn.** “Trong lần kiểm tra môi trường phát triển, ghi nhận 22 container đang chạy ở ba dự án. Sau khi điều chỉnh chính sách khởi động và dừng các dịch vụ chưa dùng, chỉ còn Redis chạy và trả lời PING. Không tạo lại container Kafka đang lưu dữ liệu ngoài volume. Chưa đo lại độ trễ giao diện trong cùng điều kiện nên chưa kết luận mức cải thiện.”

Khi dùng ví dụ cho hồ sơ cá nhân, ghi đúng phần bạn trực tiếp thực hiện, phần công cụ hỗ trợ và phần đồng đội đóng góp. Nếu muốn báo cáo giảm CPU hay tăng tốc, bổ sung số đo trước và sau trên cùng tải.

### Mẫu ghi quyết định kỹ thuật một trang

```text
Tên quyết định / ngày / người phụ trách:
Vấn đề và người chịu ảnh hưởng:
Kết quả mong đợi và giới hạn không được vượt:
Các giả định quan trọng:
Phương án A — giữ nguyên:
Phương án B — thay đổi nhỏ nhất:
Phương án C — nếu thật sự có lựa chọn thứ ba:
So sánh cùng tiêu chí về chi phí, độ tin cậy và thời gian:
Điều gì có thể làm nhóm thay đổi quyết định:
Phương án được chọn và hệ quả chấp nhận:
Kế hoạch thử, tiêu chí dừng, cách hoàn nguyên:
Ai đo kết quả và khi nào xem xét lại:
```

### Năm câu hỏi cho buổi trao đổi 1:1

1. Trong khung năng lực của công ty, hai hành vi nào phân biệt cấp hiện tại với cấp tiếp theo?
2. Công việc nào gần đây của tôi đã thể hiện được một phần kỳ vọng đó? Bằng chứng còn thiếu là gì?
3. Có vấn đề nào trong quý tới mà tôi có thể chịu trách nhiệm từ lúc làm rõ yêu cầu đến lúc đánh giá kết quả?
4. Tôi có thể chủ động quyết định những gì và khi nào cần xin ý kiến?
5. Chúng ta có thể hẹn ngày xem lại kết quả và thống nhất ai sẽ phản hồi không?

### Tự kiểm tra sau khi đọc

<details>
<summary>1. Làm việc 10 năm có đồng nghĩa đã đạt Staff không?</summary>

Chưa thể kết luận. Cần xem phạm vi trách nhiệm, vấn đề đã giải quyết, mức tự chủ, ảnh hưởng thực tế và khung năng lực của tổ chức. Số năm chỉ mô tả thời gian.

</details>

<details>
<summary>2. Mình chưa biết một cờ Docker cơ bản. Có thể suy ra mình là Junior không?</summary>

Không. Đây là một khoảng trống cụ thể. Hãy kiểm tra mình có thể tra cứu, giải thích, dự đoán tác động và thao tác an toàn hay chưa. Muốn đánh giá cấp bậc cần thêm bằng chứng ở nhiều năng lực và qua thời gian.

</details>

<details>
<summary>3. Staff có phải quản lý nhân sự hoặc ngừng viết code không?</summary>

Không bắt buộc. Staff thường làm việc thông qua thiết kế, code có tác động lớn, review, hướng dẫn và phối hợp. Tỷ lệ cụ thể tùy vai trò. Trách nhiệm đánh giá hiệu suất nhân sự cần được xác định riêng.

</details>

<details>
<summary>4. Tại sao một giải pháp đơn giản vẫn có thể thể hiện năng lực Principal?</summary>

Nếu người đưa ra quyết định đã xác định đúng vấn đề, cân nhắc chi phí dài hạn, kiểm tra rủi ro và chứng minh tổ chức có thể đạt mục tiêu với ít phức tạp hơn, đó là một quyết định kỹ thuật có giá trị. Cần xem cả phạm vi ảnh hưởng và hiệu quả thực tế.

</details>

<details>
<summary>5. Khi chưa có cơ hội làm việc xuyên team, nên bắt đầu từ đâu?</summary>

Hãy chọn một trở ngại lặp lại trong team, đo tần suất, thử cải tiến nhỏ và mời người khác áp dụng. Khi có kết quả, tìm team thứ hai có cùng nhu cầu và hỏi họ cần thay đổi gì. Ghi rõ đâu là kết quả đã đạt và đâu mới là kế hoạch.

</details>

**Việc đầu tiên sau khi đóng tài liệu.** Viết lại một tình huống bạn vừa xử lý bằng [mẫu nhật ký](#mau). Nếu chưa có số đo, ghi câu hỏi cần kiểm chứng. Đó là điểm bắt đầu cho lần thực hành tiếp theo.
