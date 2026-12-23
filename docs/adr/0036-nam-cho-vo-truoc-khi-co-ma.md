# ADR-0036. Tám chỗ hở của ADR-0021 đến 0034, vá trước khi có mã

- **Trạng thái:** Đề xuất. ddevtk đã đồng ý từng mục ở vòng 1 của lần grill giai đoạn 0 (23/12/2026); chờ đọc lại bản sửa này
- **Ngày:** 23/12/2026
- **Người quyết định:** ddevtk
- **Thay thế:** không. Bổ sung ADR-0021, 0022, 0024, 0032, 0033, 0034

## Bối cảnh và vấn đề

ddevtk duyệt ADR-0020 đến 0035 ngày 23/12/2026. Trước đó, khi đọc tài liệu AiSOC, bốn chỗ hở đã lộ ra ([báo cáo](../nghien-cuu/2026-12-23-aisoc-tai-lieu.md) mục 5). Khi viết kế hoạch chi tiết thì thấy thêm chỗ thứ năm. ADR đã duyệt không sửa nội dung, nên phần vá nằm ở đây.

Vòng 1 của lần grill giai đoạn 0 sửa năm mục đó và thêm ba mục nữa (6, 7, 8). Tên tệp giữ nguyên để không gãy liên kết.

Cả tám chỗ đều là hợp đồng dữ liệu: có dữ liệu rồi mới sửa thì phải viết lại dữ liệu, hoặc phá luật người dùng đã viết.

## Yếu tố quyết định

- INV-11: một sự kiện tính một lần.
- INV-06, INV-10: thiếu hay bị cắt thì phải thấy được.
- INV-08: một câu truy vấn có một nghĩa.
- Sửa bây giờ là sửa chữ; sửa sau giai đoạn 1 là sửa dữ liệu.

## Phương án đã cân nhắc

1. Vá hết trước khi có mã.
2. Để từng chỗ tới giai đoạn cần nó.

## Quyết định

Chọn **phương án 1**.

### 1. `event_id` cho connector, HEC và OTLP (bổ sung ADR-0024)

ADR-0024 mới có công thức cho HTTP và syslog.

| Kênh | Các phần, ghép theo độ dài như ADR-0024 |
|---|---|
| Connector | `siem-v2`, `connector`, `install_id`, `source_id`, mã bản ghi, băm nội dung bản ghi |
| HEC, OTLP | Công thức HTTP. Mã lô lấy từ `Idempotency-Key`, không có thì cổng tự sinh. Số thứ tự dòng là số thứ tự sự kiện trong lô |
| Sự kiện con, khi parser tách một dòng thành nhiều sự kiện (ADR-0032) | `siem-v2`, `split`, `event_id` của dòng, số thứ tự phần tử |
| Dòng kiểm toán (ADR-0020) | `siem-v2`, `audit`, `install_id`, số thứ tự trong bảng kiểm toán |
| Tín hiệu (mục 5) | Không băm lại: `event_id` chính là `signal_id` |

**Mã bản ghi** của connector là mã sự kiện do hãng đặt. Hãng không đặt mã thì dùng tên đầy đủ của đối tượng (ví dụ khoá tệp S3) cộng số thứ tự bản ghi trong đó. Băm nội dung tính trên JSON đã sắp khoá và bỏ phần vỏ đổi theo mỗi lần tải (ví dụ `etag`).

- Một log thường thành một sự kiện; parser có thể tách nó thành nhiều.
- Được: connector đọc gối lại một đoạn cho chắc mà không đếm hai lần. Tín hiệu và dòng kiểm toán ghi lại sau khi `jobs` chết cũng không nhân đôi.
- **Cái mất:** phần lớn bên gửi HEC và OTLP không gửi mã lô, nên gửi lại vẫn thành trùng. Trang nguồn đếm và hiện "nguồn này gửi không có mã lô".

### 2. Thực thể rỗng thì không áp thời gian nguội (bổ sung ADR-0034)

Nguội tính theo (luật, thực thể). Trường làm thực thể bị thiếu thì giá trị là rỗng, và mười máy khác nhau cùng thiếu trường sẽ chung một thực thể rỗng: cảnh báo đầu tiên làm chín máy kia im trong lúc nguội.

- Thực thể rỗng: vẫn ra tín hiệu và cảnh báo, không áp nguội. Luật khai hai trường thì chỉ coi là rỗng khi **cả hai** rỗng.
- Bỏ nguội chưa đủ với **luật tức thời**. Khoá cảnh báo của nó gồm thực thể và đầu khoảng gộp, nên mười máy cùng rỗng vẫn dồn vào một cảnh báo. Vì vậy ở luật tức thời, thực thể rỗng được thay bằng `event_id` của sự kiện: mỗi sự kiện một cảnh báo.
- Trang sức khoẻ của luật hiện tỉ lệ tín hiệu có thực thể rỗng.
- **Cái mất:** nhiều cảnh báo hơn. Luật cửa sổ 5 phút trên một nguồn cứ thiếu trường ra tối đa 288 cảnh báo mỗi ngày. Luật tức thời viết quá rộng ra một cảnh báo mỗi sự kiện, cho tới khi chạm trần mỗi phút của ADR-0022.

### 3. Con số bị thiếu là lỗi, danh sách bị cắt thì có cờ (bổ sung ADR-0033)

ADR-0033 cho mọi trần cùng một cách: trả kết quả kèm cờ "chưa đủ". LLD 01 cũ nói ngược lại: chạm trần là lỗi. Chia theo loại kết quả:

| Kết quả | Chạm trần thì |
|---|---|
| Số do `stats`, `timechart`, `top`… tính ra, khi **chưa đọc hết** dữ liệu vào | **Lỗi**, nói rõ trần nào và cách thu hẹp câu: mọi số đều sai |
| Như trên, đã đọc hết nhưng **quá số nhóm** | Trả các nhóm giữ được, kèm cờ "chưa đủ". Số của mỗi nhóm trả ra phải đúng |
| Danh sách: bảng sự kiện, `values`, `head` | Trả phần đã có, kèm cờ "chưa đủ" |

- Kết quả mang cờ mà đi tiếp vào một lệnh tính số thì thành lỗi.
- **Trong luật**, quá số nhóm thì vẫn ra tín hiệu và cảnh báo cho các nhóm giữ được, và ghi khoảng hở có lý do. Nếu coi là lỗi, kẻ tấn công thử mật khẩu với hơn 100.000 tên giả sẽ làm luật `stats count() by user` không ra gì.
- **Phải chọn khoá trước rồi mới gom.** Chế độ có sẵn của ClickHouse (`group_by_overflow_mode='any'`) cho số sai khi chạy nhiều luồng: đo ngày 23/12/2026, 262.774 trên 272.251 nhóm bị đếm thiếu ([số đo](../nghien-cuu/2026-12-23-do-truoc-giai-doan-0.md#6-chạm-trần-số-nhóm)). Nhóm nào được giữ thì chốt ở LLD của bộ tính; ưu tiên nhóm lớn.
- Kho và bộ tính Go được phép giữ các nhóm khác nhau; INV-08 chỉ so kết quả không mang cờ.
- Được: không ai đọc nhầm một con số thiếu thành số thật, và luật không bị làm mù bằng cách đẻ thêm nhóm.
- **Cái mất:** câu `stats` quá rộng không có số tạm. Chạm trần nhóm thì phải đọc dữ liệu hai lần. Nhóm bị cắt vẫn có thể là nhóm quan trọng.

### 4. GeoIP ghi thêm toạ độ (bổ sung ADR-0032)

Ghi kinh độ và vĩ độ của `src_endpoint` và `dst_endpoint` cùng lúc với quốc gia, thành phố.

- Được: sau này tính được khoảng cách giữa hai lần đăng nhập bằng vị trí **của lúc đó**. Tra lại sau thì sai, vì địa chỉ IP đổi chủ.
- **Cái mất:** bốn cột số thực. Toạ độ của GeoIP bản miễn phí chỉ đúng cỡ thành phố.

### 5. Khoá và đường đi của tín hiệu (bổ sung ADR-0021, 0022, 0024, 0034)

Ba ADR chưa khớp nhau. ADR-0022 lấy khoá cảnh báo của luật tức thời là băm(luật, `event_id`); ADR-0024 lấy theo thực thể và khoảng gộp. ADR-0034 thêm **tín hiệu** ghi vào kho sự kiện nhưng không nói ai ghi và ghi bằng đường nào.

| Thứ | Khoá, ghép theo độ dài |
|---|---|
| Tín hiệu của luật tức thời | `signal-v1`, `install_id`, `rule_id`, `event_id` |
| Tín hiệu của luật theo lịch | `signal-v1`, `install_id`, `rule_id`, thực thể, đầu cửa sổ |
| Cảnh báo, luật theo lịch | `alert-v1`, `install_id`, `rule_id`, thực thể, đầu cửa sổ |
| Cảnh báo, luật tức thời | `alert-v1`, `install_id`, `rule_id`, thực thể, đầu khoảng gộp |

**Thực thể** trong khoá là một hoặc hai cặp (tên trường, giá trị), **xếp theo tên trường**, không theo thứ tự trong tệp luật. Đảo hai dòng trong tệp luật rồi tính lại cửa sổ cũ thì vẫn ra đúng khoá cũ (INV-05). "Loại thực thể" trong ADR-0024 đọc là tên trường.

`install_id` nằm trong cả bốn khoá, dù ADR-0024 không ghi: sau này nối nhiều bản cài thì cùng luật, cùng IP, cùng cửa sổ không trùng mã.

```text
luật tức thời:  matcher khớp → topic alert (tín hiệu) → jobs
luật theo lịch: jobs tính xong một cửa sổ
từ đây hai loại đi chung một đường:
1. jobs xét ngoại lệ                             → khớp thì tín hiệu mang cờ "bị ngoại lệ chặn" (ADR-0034)
2. jobs ghi tín hiệu vào events.norm, nguồn "findings", chờ Kafka xác nhận
3. jobs mở một giao dịch PostgreSQL: nguội, upsert cảnh báo, số lần ngoại lệ chặn, outbox, mốc
4. commit; với luật tức thời thì commit offset của topic alert
   chết giữa 2 và 3: chạy lại, tín hiệu cùng khoá nên không nhân đôi
event-sink ghi tín hiệu vào kho như mọi sự kiện, và đối soát phủ luôn cả tín hiệu
```

- **Một tín hiệu có thể có nhiều dòng trong kho.** Cửa sổ đang mở được tính nhiều lần, số đếm lớn dần mà mã không đổi. Người đọc lấy dòng mới nhất. Ghi lại dày tới đâu thì chốt ở 3A.5.
- `matcher` bỏ qua nguồn `findings`, trừ luật khai `dataset: signals`. Vì vậy không luật nào tự nuôi mình.
- **Cái mất:** `jobs` thành người ghi thứ hai của `events.norm`, nên cũng phải dừng ở mức 90% như `normalizer` (ADR-0021). Kafka chết thì luật theo lịch giữ mốc, không ra cảnh báo cho tới khi Kafka sống lại. Số trên tín hiệu có thể cũ hơn số trên cảnh báo.

### 6. `alert_id` và token khối ghi dài 32 byte (bổ sung ADR-0024)

ADR-0024 ghi mọi định danh là 16 byte đầu của SHA-256. Hai thứ này lấy đủ 32 byte, viết ra 64 ký tự hex, đúng như mã đang có. Định danh khác giữ 16 byte.

- Được: không phải sửa ràng buộc PostgreSQL và API đã có.
- **Cái mất:** mã cảnh báo trong địa chỉ trang và email dài gấp đôi.

### 7. Log syslog không có khoá Kafka (bổ sung ADR-0021)

ADR-0021 lấy mã kết nối làm khoá của `ingest.raw` với syslog, để giữ thứ tự trong một kết nối. Bỏ khoá đó: bản ghi syslog rải đều 12 partition như HTTP.

- Một tường lửa giữ một kết nối dài sẽ dồn hết vào một partition. Khi đó chỉ một `normalizer` xử lý được nó, và 72 giờ còn khoảng 6 giờ.
- Không phần nào trong mã hay kế hoạch cần thứ tự này. Tìm kiếm và luật xếp theo `time`; số thứ tự trong kết nối đã nằm trong `event_id`.
- **Cái mất:** `normalizer` không ghép được nhiều dòng thành một sự kiện. Ví dụ auditd ghi một lần chạy lệnh thành vài dòng cùng số hiệu; muốn ghép thì làm ở phía gửi, hoặc gom theo số hiệu lúc truy vấn.

### 8. Bản ghi mang `install_id` khác (bổ sung ADR-0024)

ADR-0024 cho tiến trình từ chối chạy khi cấu hình và PostgreSQL lệch nhau, nhưng không nói gì về bản ghi **đã nằm trong Kafka** với mã khác.

- Bên đọc dừng, giữ offset, lỗi nêu cả hai mã. Không đẩy vào topic lỗi: một `normalizer` cấu hình sai sẽ đổ hết log tốt vào đó.
- Sửa cấu hình bên ghi xong thì bản ghi cũ vẫn còn, nên phải có lối ra: `install.accept_ids`, danh sách mã lạ mà người vận hành cho qua. Bản ghi mang mã trong danh sách được xử lý bình thường, giữ nguyên `event_id`, có số đếm riêng.
- Không bao giờ bỏ các bản ghi này, vì chúng có thể đã được trả 200 (INV-01).
- **Cái mất:** cả đường xử lý đứng chờ người. Kafka đệm được theo thời gian giữ của nó; trước 2.2 chưa có mức dừng ghi 90%. Từ 1.2, `ingest` tự từ chối trước khi ghi nên ca này hiếm.

### Hệ quả

- Tốt: các giai đoạn sau viết trên một bộ hợp đồng không mâu thuẫn.
- Xấu: người đọc ADR-0024 hay 0034 phải đọc thêm trang này. Bảng chỉ mục ghi "bổ sung bởi ADR-0036".

### Xác nhận

- `_INV11`: connector đọc lại cùng một trang ba lần; số `event_id` khác nhau không đổi.
- Test: mười máy cùng thiếu trường thực thể trong một cửa sổ nguội; số cảnh báo không bị gộp qua cửa sổ khác. Với luật tức thời: mười cảnh báo.
- `_INV10`: `stats` chưa đọc hết thì lỗi; quá số nhóm thì có cờ, và số của từng nhóm trả ra khớp với bản gom không trần, chạy nhiều luồng; bảng sự kiện chạm trần thì có cờ.
- Test: 150.000 tên giả và một tên thật bị thử 1.000 lần; luật vẫn ra cảnh báo và có khoảng hở.
- Test mẫu cố định cho công thức tín hiệu, cảnh báo, kiểm toán; đảo thứ tự hai trường thực thể thì khoá không đổi (`_INV05`).
- Giết `jobs` giữa bước 2 và 3, một tín hiệu và một cảnh báo.
- Test: bản ghi mang mã lạ thì `normalizer` dừng; thêm mã vào `install.accept_ids` rồi chạy lại thì mọi bản ghi vào kho.

## Ưu nhược của từng phương án

### Vá trước khi có mã

- Ưu: chưa có dữ liệu nào phải chuyển.
- Nhược: chốt vài thứ sớm hơn lúc cần.

### Để tới lúc cần

- Ưu: biết nhiều hơn khi quyết.
- Nhược: chỗ 3 và chỗ 5 chạm ngay giai đoạn 1; chỗ 1, 4, 6 và 7 chạm dữ liệu đã ghi.
