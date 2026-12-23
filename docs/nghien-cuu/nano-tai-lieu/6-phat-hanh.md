# 6. Phát hành: nano đã xây gì, hỏng gì, đổi kho và nâng cấp ra sao

Nguồn: mọi trang `releases*.md` (46 tệp). Số như `2.0.26` trỏ tới trang `releases__v2-0-26.md`. Cột "bài học" và mọi nhận xét về siem-go là **suy luận của người viết**. Số đo là lời nano tự báo.

## 0. Đọc nhanh

1. "200 nghĩa là đã bền" được nano sửa ở **sáu bản** (2.0.6, .15, .23, .32, .35, .36). Mỗi lần thủng một chỗ khác trên đường từ cửa nhận tới kho. Kiểm một chỗ là không đủ.
2. Lỗi đáng sợ nhất cho siem-go là GHSA-x5wv-wr6v-4fvx (2.0.26): một ký tự U+0000 trong log làm luật ngừng cảnh báo mà màn hình sức khoẻ vẫn xanh.
3. nano **bỏ Sigma** ở 2.0.13, vì luật dịch ra không bao giờ khớp trên OCSF. siem-go đang định làm bộ dịch Sigma (3B.7).
4. Rời ClickHouse vì vận hành ba hệ và RAM, không vì ClickHouse sai. ClickHouse vẫn được hỗ trợ.
5. Migration chỉ đi tới. Hỏng thì sửa tiến lên; muốn về bản cũ chỉ còn cách phục hồi bản sao lưu.

## 1. Dòng thời gian

Trang mục lục chỉ ghi **tháng**: 2.0.30–2.0.38 là 11/2026; 2.6.0–2.7.1 là 12/2026. Từ 2.0.29 về trước không ghi ngày. Không có trang 2.0.0: tìm kiếm, luật, cảnh báo, vụ việc, SOAR không rõ ra đời khi nào.

| Bản | Tính năng lớn | Bản quyền |
|---|---|---|
| 2.0.1 | Kiểm parser nháp theo OCSF; token HEC dẫn tới parser | Không nói rõ |
| 2.0.4–2.0.5 | Gói cài có chữ ký; cài bằng một lệnh; sao lưu PostgreSQL và cấu hình | Không nói rõ |
| 2.0.6 | Báo nhận sau khi vào đệm đĩa; sao lưu theo lịch (mỗi ngày, giữ 7); kéo CrowdStrike FDR | Không nói rõ |
| 2.0.7 | HA: nhiều máy app, `/readyz`, PostgreSQL Patroni 3 máy, Valkey Sentinel, nâng cấp cuốn chiếu | Self-run |
| 2.0.8 | Tạm dừng nhận log có hiệu lực ngay ở cửa nhận; token cài đặt cho quản trị đầu tiên; test parser ở tiến trình riêng | Không nói rõ |
| 2.0.12 | Prometheus, Grafana (5 dashboard), luật báo động; sức khoẻ nguồn đếm riêng "rơi về mặc định" và "tự khai sai nguồn" | Self-run |
| 2.0.13 | OCSF mặc định cho bản cài mới; SCIM; bỏ Sigma | SCIM: không nói rõ ở trang này |
| 2.0.15 | 2xx sau khi fsync; làm giàu và collector tuỳ biến chạy trong sandbox WASM; parser mới phải có mẫu qua cổng OCSF; deploy chạy nền | Không nói rõ |
| 2.0.17 | Chọn mức bền của báo nhận; bật nguồn hai pha trên nhiều máy | Không nói rõ |
| 2.0.20 | Che thông tin xác thực trong chữ thô; giới hạn mạng vào ClickHouse; tính cỡ máy theo EPS; dòng parse hỏng tìm được (`class_uid=0`, lý do ở `unmapped.parse_error`) | Không nói rõ |
| 2.0.23 | Agent Lane: cổng SQL chỉ đọc cho agent (8444, tắt mặc định, không nhận `/0`, token có hạn, kiểm toán từng câu) | Self-run |
| 2.0.25 | Evidence Pack (JSON, CSV, PDF, chỉ siêu dữ liệu; SOC 2, ISO 27001, NIS2, DORA); SBOM mỗi bản | Pack: Self-run |
| 2.0.26 | Khoảng hở độ phủ và sức khoẻ từng luật (`consecutive_failures`, `failing_since`, `last_error`) | Mọi bản |
| 2.0.27 | Dừng nhận trước khi đầy đĩa; sàn lưu trữ; dự báo giờ đầy; `audit_archive`; tầng lạnh S3/GCS/Azure | Tầng lạnh: Self-run |
| 2.0.28 | Mỗi loại việc một user ClickHouse, giới hạn riêng | Không nói rõ |
| 2.0.30 | mTLS bắt buộc ở cổng 6000, mỗi người gửi một chứng chỉ, thu hồi riêng; trình cài có màn hình xem lại | Không nói rõ |
| 2.0.32 | Hunts (agent AI săn theo lịch); `dataset=signals`; thư mục dead-letter; xả hết đệm rồi mới nâng cấp | Hunts: Self-run |
| 2.0.33–2.0.34 | Trần và cầu dao cho SOAR; chặn truy vấn theo chi phí ước tính; trần sự kiện mỗi lần chạy luật; SOAR thao tác vụ việc | SOAR: Self-run |
| 2.0.35 | Múi giờ cho từng nguồn; trang độ phủ MITRE ba lớp (luật, hunt, dữ liệu) | Bản mở chỉ có lớp luật và dữ liệu |
| 2.0.36–2.0.38 | Dựng nguồn kéo bằng một lần gửi; Actors; sao lưu gồm cả TLS, CA; AI chỉ cần khoá API; "Add Feed" lưu tiến độ 14 ngày | Actors: Self-run |
| 2.6.0 | **`nano/spool` và `nano/etch`**; OTLP/HTTP và OCSF dựng sẵn nhận thẳng; chuyển kho tại chỗ | Một máy: Open; nhiều máy: Self-run |
| 2.6.1–2.6.2 | Độ hiếm 8 loại thực thể; join qua DuckDB; danh bạ thực thể theo thời gian; tính ảnh hưởng khi parser đổi; BulkFeeds; ngân sách RAM theo cgroup | Không nói rõ |
| 2.6.4–2.6.8 | Trường hãng gõ tên trần, nhãn `raw` khi trùng tên OCSF; tách rõ Save và Deploy; vá deadlock | Không nói rõ |
| 2.7.0–2.7.1 | MSSP nhiều khách; điều hướng mới; việc tự động bằng AI **bật mặc định** nếu có nhà cung cấp AI; vá | MSSP: Enterprise |

Thứ tự thật: đóng gói và sao lưu → HA → độ bền → đúng OCSF → siết bảo mật → đĩa đầy → nâng cấp không mất log → AI → thay kho. Độ bền, đĩa đầy và nâng cấp đều được **vá sau** khi đã phát hành. 17 trên 43 bản có nhãn sửa bảo mật.

## 2. Con số và giới hạn

| Việc | Số | Nguồn |
|---|---|---|
| Đĩa (đường ClickHouse) | Dừng nhận ở 92%, tự mở dưới 80%. Chỉ còn ngày trong sàn thì dừng ở 90%. Báo ở 90% hoặc còn 24 giờ; 95% báo lại mỗi giờ | 2.0.27 |
| Sàn lưu trữ | 7 ngày, hoặc ít hơn dữ liệu cũ nhất một ngày. Cài mới bị từ chối nếu đĩa chứa dưới 7 ngày | 2.0.27 |
| Mức bền `page_cache` | Nhanh 1,7–2,2 lần; mất điện có thể mất khoảng 500 ms đã báo nhận. Mặc định `fsync` | 2.0.17 |
| CPU parse mỗi TB/ngày | 300 B: ~41 vCPU; 1.000 B: ~13; 2.000 B: ~7; OCSF sẵn: ~0,5. **Tính theo sự kiện, không theo byte** | 2.0.20 |
| HEC | Thân 8 MiB, 50 yêu cầu/giây, 16 kết nối mỗi địa chỉ, có dư địa cho đợt dồn | 2.0.10, .29 |
| Luật trả sự kiện | 2.000 sự kiện mới nhất **cộng** sự kiện mới nhất của mỗi thực thể; lần chạy ghi PARTIAL. Dòng khớp tối đa 512 KiB | 2.0.34 |
| Luật gộp | Cùng trần đó, tính trên dòng kết quả; dữ liệu vào không bị cắt | 2.0.35 |
| Dead-letter | 256 MiB mỗi đích, đầy thì **bỏ lô cũ nhất**; phát lại bằng tay | 2.0.32 |
| Máy tối thiểu | 2 vCPU, 8 GB RAM, 40 GB trống; 16 GB nếu ClickHouse ở chung và bật feed làm giàu | 2.0.30 |
| RAM tiến trình | API ≥ 384 MiB (Open), 640 (Self-run); jobs ≥ 512 MB; jobs có 45 giây để tắt | 2.0.30, .35, .37 |
| Chuyển PostgreSQL | 20–25 giây, sau tối ưu ~19 giây; Valkey ~7 giây; IP nổi ~3 giây | 2.0.7, .10, .15 |
| Bản sao ClickHouse trễ | Quá 30 giây thì tìm kiếm và luật không dùng | 2.0.37 |
| spool, nhiều máy | 18,84 TB/ngày (222.916 EPS) trên 64 vCPU, GCS; nén 84–86% | 2.6.0 |

## 3. Lỗi nặng đã sửa

### 3.1 Mất hoặc trùng log

| # | Triệu chứng | Nguyên nhân (nếu nói) | Bài học |
|---|---|---|---|
| 1 | Nhận log đứng hẳn, **không báo động** tới khi khởi động lại ClickHouse (2.0.17) | Nhóm `ingest` bị giới hạn 4 luồng; hai lần flush async-insert cộng materialized view chiếm hết rồi chờ nhau | Không đặt trần luồng cho việc ghi. Báo động theo **tuổi của bản ghi chưa vào kho**, đo từ ngoài ClickHouse. nano báo khi flush quá 5 phút |
| 2 | Log đã báo nhận bị vứt khi ClickHouse từ chối đăng nhập hoặc ghi (2.0.23) | Không nói (suy luận: lỗi quyền bị coi là lỗi dữ liệu) | Lỗi quyền, mật khẩu, hạn mức là lỗi hạ tầng: giữ offset (INV-07). Test: đổi mật khẩu ClickHouse khi đang ghi |
| 3 | Nạp lại cấu hình làm mất log đã báo nhận (2.0.35) | Log tới trong lúc dựng cấu hình mới | Đổi parser bằng thay con trỏ, không dựng lại đường ống. Test đổi parser liên tục dưới tải, đếm đủ |
| 4 | Bị giết giữa lô thì mất bản ghi đầu lô sau khi bật lại (2.0.36) | Lỗi đệm đĩa của Vector | Giết ở điểm ngẫu nhiên, nhiều lần, ở cả bước sau 200 (INV-01) |
| 5 | Mất điện là mất tới 500 ms đã báo nhận (2.0.15) | Đệm fsync theo chu kỳ | Kiểu một máy: Kafka phải fsync trước khi báo nhận. Test phải cắt máy thật hoặc giả lập mất page cache; `kill -9` không lộ lỗi này |
| 6 | Một sự kiện có cả `"a.b"` và `{"a":{"b"}}` làm rớt **cả lô**, kể cả log nguồn khác (2.0.35) | Kho coi hai trường là một | Chuẩn hoá khoá trùng trước khi ghi; chia đôi lô hỏng; thêm ca này vào fuzz |
| 7 | Dữ liệu bị xoá sớm, không cứu được (2.0.27) | Đặt tầng lạnh làm hạn xoá của ba bảng tụt còn 30 ngày | Đổi hạn lưu là lệnh xoá. So hạn đang áp với hạn đã khai mỗi ngày; rút ngắn phải xác nhận |
| 8 | Bận thì từ chối nhận, `QUOTA_EXCEEDED` (2.0.28) | Mọi user chung hạn mức 100.000 câu/giờ | User ghi không có hạn mức; tách user cho ghi, luật, tìm kiếm |
| 9 | Đĩa đầy vì đệm (2.0.27) hoặc vì tệp tạm của `GROUP BY` lớn (2.0.33), nhận log dừng | Không trần | Trần tệp tạm mỗi câu và cả máy; dừng nhận trước khi đầy |
| 10 | OTLP mất lô khi PostgreSQL chuyển máy hoặc khi nâng cấp cuốn chiếu (2.0.11, .12) | Trả 500 hoặc 401; OpenTelemetry thử lại với 503, bỏ với 500 | Lỗi tạm luôn là 503 kèm `Retry-After`, kể cả ở cân bằng tải (502, 504 cũng đổi thành 503 ở 2.0.36). Không trả 401 khi chưa tra được token |
| 11 | Máy bật lại, ổ dữ liệu chưa gắn, Docker chạy trên thư mục rỗng và báo khoẻ (2.0.10) | Không khai phụ thuộc mount | Ghi `install_id` vào mỗi kho; lệch hoặc trống thì không khởi động |
| 12 | Một parser hỏng, hoặc một nguồn thiếu cấu hình, chặn log của **mọi** nguồn (2.0.32, .35) | Không nói (suy luận: chung một cấu hình) | Cô lập theo nguồn; kiểm lúc lưu, trả 400 |
| 13 | Trên cụm nhiều máy, collector kéo và sao lưu theo lịch **không bao giờ chạy** (2.0.7) | Không nói | Mỗi việc nền có "lần chạy gần nhất" và báo khi quá hạn. Chạy bộ test ở cả hai kiểu cài |
| 14 | Sự kiện HEC dạng object chỉ còn `message` (2.0.19); giờ và host của vỏ đè lên của bản ghi (2.0.36, mới sửa cho parser khai `nano:input=json`) | Bóc vỏ mất dữ liệu | Giữ cả bản ghi gốc; vỏ là siêu dữ liệu riêng |
| 15 | Địa chỉ người chuyển tiếp đè `client_ip` của hãng (2.0.35) | Dùng chung tên | Không gian tên riêng cho trường hệ thống; người gửi dùng trùng thì đổi tên và giữ |
| 16 | Base Event trong lô OCSF trộn bị bỏ im lặng (2.7.0) | Không nhận lớp 0 | Trả lời của cửa nhận: nhận + cách ly + từ chối = tổng gửi |
| 17 | Kéo FDR đứt giữa chừng thì trùng; nhiều pod vẫn trùng vì sổ tệp nằm trên từng pod (2.0.8) | Trạng thái kéo cục bộ | `event_id` tính từ (tệp, vị trí); mốc kéo ở PostgreSQL |
| 18 | Khoá chết trong nhóm luồng đọc đĩa, kẹt luôn làn của luật (2.6.7) | Việc trong nhóm chờ việc khác xếp sau trong cùng nhóm | Không chờ kết quả của chính worker pool đang giữ mình. Test với pool một worker |

### 3.2 Luật bỏ sót, cảnh báo sai, kết quả tìm sai

| # | Triệu chứng | Nguyên nhân | Bài học |
|---|---|---|---|
| 1 | Giá trị chứa U+0000 làm mọi luật xuất trường đó hỏng: có luật kẹt mãi, có luật mất khớp; sức khoẻ vẫn "ok" (2.0.26, CVSS 6.5) | Giá trị không an toàn khi lưu kèm cảnh báo | Kẻ tấn công tắt được luật bằng một byte. PostgreSQL không nhận U+0000: làm sạch ở **một** chỗ trước khi ghi, một sự kiện hỏng không chặn lô, luật hỏng liên tiếp phải đỏ |
| 2 | ClickHouse chết hoặc khởi động lại thì luật bỏ qua khoảng đó (2.0.26) | Không nói (suy luận: mốc vẫn tiến) | Chỉ tiến mốc khi chạy xong (INV-07) |
| 3 | `sort \| head 10` không phải top 10 của cả khoảng (2.0.34); `where` trên mảng sau `table` trả 0 dòng suốt 2.0.18–2.0.19; bước giữa trong truy vấn con bị bỏ qua (2.0.32); so khớp boolean và mảng trong `unmapped` hụt (2.7.0) | Không nói (suy luận: nhiều đường thực thi, mỗi đường một nghĩa) | INV-08: so hai đường trên dữ liệu ngẫu nhiên, gồm mảng, thiếu trường, boolean dạng chữ. Lệnh không hỗ trợ thì từ chối, không lờ đi |
| 4 | Luật dùng tên trường cũ không khớp gì và không báo (2.0.20); luật dịch từ Sigma cũng vậy (2.0.13) | Trường lạ được coi là rỗng | Trường lạ là **lỗi khi lưu**, kèm gợi ý tên đúng. Luật Sigma phải khớp một mẫu thật mới được bật |
| 5 | Truy vấn hỏng trả về "không có gì" (2.0.13) | Lỗi bị đổi thành rỗng | Lỗi là 4xx/5xx, không bao giờ là trang rỗng (INV-06) |
| 6 | Luật độ hiếm hỏng khi danh sách dài: lỗi ở vị trí 262145 (2.0.32) | Nhét danh sách vào câu SQL (suy luận: chạm `max_query_size`) | Danh sách tra cứu đi bằng bảng ngoài hoặc tham số |
| 7 | Luật làm sập `jobs`, bật lại chạy tiếp, sập tiếp (2.0.34) | Không nhớ luật nào đang chạy lúc sập | Ghi "đang chạy" trước khi chạy; lần sau thấy dấu đó thì lùi dần. Luật chạy cùng lúc không bị tính lỗi |
| 8 | Luật theo lịch lưu thiếu lịch thì không bao giờ chạy (2.0.35) | Không kiểm | Từ chối khi lưu; sức khoẻ có mục "chưa từng chạy" |
| 9 | Một sự kiện hỏng giữ cả hàng luật tức thời (2.0.26) | Không cô lập | Bỏ qua từng sự kiện, có dấu vết |
| 10 | `dc()` đếm trường thiếu là một giá trị, ngưỡng lệch 1 (2.0.19) | Rỗng bị đếm | Chốt nghĩa trước khi có người viết luật; sửa sau làm đổi ngưỡng của họ |
| 11 | Thời gian nguội hỏng với thực thể dài (2.0.27) | Không nói | Khoá chống trùng là băm, không là chuỗi gốc |
| 12 | Gần như mọi tên miền là "hiếm" (2.0.33) | Đếm máy proxy là máy duy nhất | Khai rõ trường "máy" cho từng lớp OCSF |
| 13 | Khớp thử đếm trùng, 3 thành 9 (2.0.18); khung thử vẫn chạy câu cũ khi luật đã sửa (2.0.30) | Cửa sổ gối nhau | Đếm theo `event_id` khác nhau |
| 14 | Báo động giả: nguồn thưa im ban đêm (2.0.17), bản cài rảnh bị báo "đứng" (2.0.24), luật đã khỏi vẫn đỏ 24 giờ (2.0.33) | Ngưỡng cố định | Ngưỡng theo nền của từng nguồn (2.6.0; trước đó nguồn thưa được 12–24 giờ); chỉ đỏ với lỗi **đang** xảy ra |

### 3.3 Lỗ hổng bảo mật

| # | Triệu chứng | Bài học |
|---|---|---|
| 1 | Giải nén gói mới làm ClickHouse nhận kết nối từ mọi dải mạng nội bộ và mất giới hạn cỡ (2.0.29); trước 2.0.20 nhận từ mọi địa chỉ | Cấu hình sinh ra nằm ngoài thư mục của gói; thiếu thì không khởi động |
| 2 | Token cài đặt mặc định công khai vẫn dùng được (2.0.6) | Không có giá trị mặc định; gặp giá trị từng in trong tài liệu thì từ chối |
| 3 | Cổng 6000 (≤ 2.0.29) và OTLP trong cụm (≤ 2.0.10) không cần thông tin xác thực, chỉ dựa vào mạng | Mọi cửa nhận có danh tính (INV-03) |
| 4 | Người gửi tự chọn nguồn bằng `sourcetype` trong bản ghi (2.0.36), giả địa chỉ gửi, tự đặt múi giờ (2.0.35) | Ba đường lách của INV-03; mỗi đường một test |
| 5 | Mật khẩu, cookie nằm **trong chuỗi** không được che (2.0.20); log cũ không được dọn | Che ở cửa nhận theo cả tên trường lẫn mẫu trong chữ, trước Kafka |
| 6 | Đổi địa chỉ webhook mà vẫn dùng bí mật cũ (2.0.8) | Đổi đích thì bắt nhập lại bí mật |
| 7 | Tải bảng tra từ URL: danh sách cho phép chỉ có tác dụng khi được đặt (2.0.26) | Kiểm trước DNS và ở mỗi lần chuyển hướng (T-37) |
| 8 | AI tự sửa cấu hình nhận log, tự đóng vụ việc sau khi đọc log có thể chứa lời dụ (2.0.27, .32) | AI chỉ đề xuất; người bấm, chạy bằng quyền của người đó |
| 9 | Phiên đã thu hồi có thể sống lại khi cache chết hoặc chuyển máy (2.0.7, .8) | Hỏi PostgreSQL; không hỏi được thì 503 |
| 10 | Cảnh báo gộp từ nhiều nguồn lộ cho người bị cấm một nguồn (2.0.8, .34) | Cảnh báo mang **tập** nguồn; phải được xem đủ |
| 11 | Biên dịch parser lạ trong tiến trình API (2.0.24); URL lồng sâu làm sập tiến trình (2.0.35) | Chạy thử ở tiến trình con có trần; fuzz mọi bộ đọc |
| 12 | Tự khoá tài khoản mình, mất quản trị cuối; 403 làm lộ là vật tồn tại; huỷ được truy vấn của người khác (2.0.34) | Chặn "quản trị cuối cùng"; 404 thay 403; huỷ phải kiểm chủ |
| 13 | Tin một tổ chức GitHub chưa ai đăng ký (2.0.37) | Danh sách tin cậy chỉ chứa tên mình sở hữu |

### 3.4 Nâng cấp, vận hành

| # | Triệu chứng | Bài học |
|---|---|---|
| 1 | Hết kết nối PostgreSQL sau khi lên 2.0.36: kênh nghe lâu giữ kết nối của pool | `LISTEN` dùng kết nối riêng ngoài `pgxpool`; tổng các pool phải nhỏ hơn `max_connections`, kiểm lúc khởi động |
| 2 | Nâng cấp xong vẫn chạy cấu hình cũ (2.0.12, .23) | Băm cấu hình vào nhãn container; gắn thư mục, không gắn tệp lẻ |
| 3 | Bước kiểm trước báo hỏng giả, chặn nâng cấp (2.0.11, .23) | Bộ kiểm lấy từ **gói mới**; CI chạy nâng cấp thật từ hai bản trước |
| 4 | Kiểm sau nâng cấp hỏng vì lỗi do chính việc khởi động lại (2.0.31, .37), hoặc so báo cáo cũ với chính nó (2.0.12) | Ghi khung giờ bảo trì; bắt buộc báo cáo mới sinh sau nâng cấp |
| 5 | Trình cài cài lại bản **cũ** rồi báo thành công (2.0.28) | Cuối cùng phải đọc phiên bản đang chạy |
| 6 | Phục hồi bị ngắt vẫn báo thành công; bản sao thiếu TLS, CA (2.0.37); kiểm chỗ trống hỏng vì `awk` của Debian (2.0.26) | Diễn tập phục hồi sang máy trống trong CI |
| 7 | Mất `.env` nhưng còn dữ liệu, cài lại sinh mật khẩu mới (2.0.30) | Thấy dữ liệu cũ mà không có khoá thì dừng |
| 8 | Migration khoá bảng cảnh báo (2.0.32); treo vô hạn khi thiếu bản sao đồng bộ (2.0.12) | Chỉ mục `CONCURRENTLY`; `lock_timeout`; hạn 10 phút |
| 9 | Chờ parser lớn quá 45 giây thì quay lui cấu hình **đúng** (2.0.18, .22) | Còn tiến triển thì chờ tiếp; chỉ bỏ khi bị từ chối hoặc im |
| 10 | Kho chớp tắt làm API bị khởi động lại (2.0.22); một lần kiểm chậm loại máy duy nhất (2.0.31) | `/livez` không hỏi phụ thuộc; ba lần hỏng liền mới loại; không loại máy cuối |

## 4. Từ ClickHouse sang `nano/spool`

**Vì sao** (trang `getting-started__spool-and-etch.md`): ba hệ phải nuôi (ClickHouse, Keeper, Vector); RAM cho gộp nền và từ điển (từ 6 GB chỉ cho từ điển IP, IOC), một lần săn rộng làm luật đói; đổi parser phải nạp lại Vector, hãng đổi khoá thì trường rơi im lặng; Parquet lạnh chậm và lớn gấp đôi; chỉnh tay cho từng cỡ máy.

**Làm thế nào.** Lên 2.6.1+ (khuyên 2.6.8+) trước, việc này **không** đổi kho.

1. Kiểm trước, chỉ đọc, 9 mục: parser VRL riêng; bảng tra trong ClickHouse; SQL thô trong luật và dashboard; từ điển; token; thời gian nạp nền; đĩa đủ cho hai kho; giấy phép và hạn lưu; bảng cũ. Mã thoát 0 đạt, 2 bị chặn, 1 lỗi chạy.
2. Ngừng ghi bảng tra, chép bảng tra sang PostgreSQL (có chạy thử).
3. Chuyển: kiểm lại 9 mục, bật spool, đóng nhận, xả đệm Vector về 0, tắt Vector, giữ nguyên cổng 8080, 8088, 4318, gửi một sự kiện thử, rồi mới ghi `.env`.
4. Chép dữ liệu cũ **từ mới về cũ**, ClickHouse chỉ đọc. 24 giờ gần nhất có trước. Tạm dừng và ưu tiên một khoảng được.
5. Chỉ tắt ClickHouse khi `completed` **và** `decommission_verified` (số dòng mỗi ngày UTC bằng nhau).
6. Đổi việc sao lưu sang ảnh chụp mới; kiểm từng bản trước khi xoá bản cũ (giữ 7).

**Lùi:** một lệnh, tới trước khi xoá dữ liệu ClickHouse. Khôi phục `.env`, bật lại ClickHouse và Vector, giữ dữ liệu spool trên đĩa. **Không nói** log nhận vào spool sau khi chuyển có được chép ngược hay không; theo mô tả thì sau khi lùi chúng không tìm được ở ClickHouse.

**Giới hạn:**

- Chỉ mô tả cho một máy; cụm nhiều máy: không nói.
- Hạn lưu tụt từ 365 còn **90 ngày** nếu không tự đặt.
- Không chuyển tiếp OTLP/gRPC 4317, Vector 6000, làn làm giàu 8090.
- Người gửi HEC phải tắt chờ xác nhận chỉ mục (ghi cho đích spool, 2.6.0).
- Đối chiếu chỉ bằng **số dòng**, không bằng nội dung.
- Hai kho cùng sống nên lỗi phải sửa hai nơi (2.6.8 và 2.7.0 đều vá cho cả hai).

## 5. Quy tắc nâng cấp và lùi

- Migration chạy trước; thành công mới bật dịch vụ mới; hỏng thì bản cũ chạy tiếp. **Chỉ đi tới**, không hạ qua một lần đổi lược đồ. `helm rollback` cũng hỏng thật: về 2.0.27 mất user từ điển (2.0.28).
- **2.0.20 là chặng bắt buộc** với bản cũ hơn (nêu từ 2.0.23); công cụ từ chối nhảy qua. Lý do: không nói.
- Đọc ghi chú của mọi bản ở giữa.
- Lệnh nâng cấp Self-run: kiểm chữ ký → sao lưu mã hoá (đóng nhận) → kéo image theo digest → migration → tạo lại dịch vụ (đóng nhận lần nữa, xả đệm trước) → gửi sự kiện thử tới khi **tìm thấy** → so báo cáo sức khoẻ trước và sau. Có chạy thử, `--resume`, nhật ký từng bước. Bản Open chạy lại trình cài và **tự** sao lưu.
- Không xả được đệm thì không tắt bộ nhận: mở lại cửa, trả `.env` như cũ, dừng (2.0.36).
- Lúc đóng, cửa nhận trả 503 và `Retry-After: 5`. Người gửi phải thử lại; Fluent Bit mặc định thử một lần, phải chỉnh `Retry_Limit` (2.0.29).
- Nhiều máy: từng máy một, rút khỏi cân bằng tải, chờ vào lại; PostgreSQL nâng bản sao trước rồi chuyển vai.
- Mất khoá mã hoá trong `.env` là mất mọi bí mật đã lưu. Khoá giải mã bản sao lưu để ngoài máy.
- Đổi hành vi thì bản cài cũ giữ hành vi cũ: 2.0.13 ghi `udm` vào `.env` cũ; 2.0.33 miễn trần cho luồng SOAR cũ. Ngoại lệ xấu: 2.0.38 và 2.7.0 tự bật AI.

## 6. Mâu thuẫn

**Trong tài liệu nano**

- 2.0.22 nói không có chặng bắt buộc; từ 2.0.23 nói có 2.0.20. Trang hướng dẫn nâng cấp **không nhắc** chặng này ở đâu cả.
- Nhãn "không sửa bảo mật" không đáng tin hẳn: 2.0.36 (tự chọn nguồn), 2.0.37 (tổ chức GitHub lạ, dùng lại token phiên cũ) và 2.6.2 (CVE của Vite) đều ghi No.
- 2.0.6 nói log đã báo nhận sống qua việc **mất** máy nhận; 2.0.7 nói log đó chờ tới khi máy quay lại.
- Thời gian đóng nhận: "vài giây" (2.0.29), 2,5 phút (2.0.36), 5–7 phút tổng cộng (hướng dẫn).
- Không giải thích vì sao thiếu 2.0.21, 2.1–2.5, 2.6.3. (2.0.14 và 2.0.16 hỏng ở khâu phát hành.)

**So với báo cáo cũ**

- Bản mới nhất là 2.7.1, không phải 2.7.0.
- Etch: tài liệu ghi `SEM001`–`SEM009`; báo cáo ghi sáu luật ngữ nghĩa. Thêm số: độ phủ thực thể tối thiểu 55%; tự sửa khi ≥ 10 sự kiện và ≥ 3 mẫu.
- Etch dùng AI: tài liệu ghi mặc định **không** (`use_ai_provider=false`), AI phải tự bật; báo cáo (theo CHANGELOG) ghi có khoá là dùng. 2.7.0 nói mập mờ ("thông báo tự sửa" bật mặc định).
- "Giữ nguyên toàn bộ bản gốc" (2.6.0), trong khi báo cáo thấy mã cắt ở 256 KiB.
- Ngưỡng đĩa 80/90% trong báo cáo là của spool; 92/80% ở đây là của đường ClickHouse.

## 7. Lấy gì, bỏ gì

**Nên lấy** (theo thứ tự)

1. Test "đếm đủ" chạy xuyên mọi biến cố ở 3.1: giết giữa lô, đổi parser, đổi mật khẩu kho, đĩa đầy, nâng cấp.
2. Làm sạch giá trị trước khi ghi PostgreSQL, và sức khoẻ từng luật có `failing_since`, `last_error`.
3. Trường lạ là lỗi khi lưu luật; mỗi luật Sigma phải qua mẫu khớp và mẫu không khớp.
4. Sự kiện thử đi hết đường cho tới khi tìm thấy: dùng cho sức khoẻ, sau khi cài và sau nâng cấp.
5. Trần kiểu "mới nhất cộng mỗi thực thể một", có nhãn PARTIAL.
6. Tách user ClickHouse; trần tệp tạm; bỏ qua bản sao trễ.
7. Múi giờ theo nguồn, kèm cảnh báo khi giờ lệch từ 30 phút.
8. Một lệnh nâng cấp có chạy thử, sao lưu, đóng cửa, xả, kiểm. Kafka giúp siem-go nhẹ hơn: log chờ ở Kafka, chỉ `ingest` cần đổi nhanh.

**Không đáng làm trên một máy cho một người**

- Tự viết kho để thay ClickHouse trong sản phẩm: năm lý do của nano đến từ nhiều TB/ngày và nhiều khách. Lý do RAM thì có thật trên máy nhỏ: giới hạn từ điển và tách user trước.
- Hunts, SOAR, Actors, MSSP, Agent Lane, Evidence Pack, SCIM, cấp phép, Helm nhiều cloud.

## 8. Tệp đã đọc

**Đọc đủ:** cả 46 tệp: `releases.md`, `releases__upgrading.md`, `releases__spool-cutover.md`, 33 trang `v2-0-*`, 8 trang `v2-6-*`, 2 trang `v2-7-*`. Đọc thêm trọn `getting-started__spool-and-etch.md` để lấy lý do ở mục 4.
**Chỉ dò chữ:** các trang khác, để tìm chỗ nhắc lùi phiên bản.
