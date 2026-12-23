# ADR-0036. Năm chỗ hở của ADR-0021 đến 0034, vá trước khi có mã

- **Trạng thái:** Đề xuất. Chờ ddevtk chốt ở vòng grill đầu tiên của giai đoạn 0
- **Ngày:** 23/12/2026
- **Người quyết định:** ddevtk
- **Thay thế:** không. Bổ sung ADR-0021, 0022, 0024, 0032, 0033, 0034

## Bối cảnh và vấn đề

ddevtk duyệt ADR-0020 đến 0035 ngày 23/12/2026. Trước đó, khi đọc tài liệu AiSOC, bốn chỗ hở đã lộ ra ([báo cáo](../nghien-cuu/2026-12-23-aisoc-tai-lieu.md) mục 5). Khi viết kế hoạch chi tiết thì thấy thêm chỗ thứ năm. ADR đã duyệt không sửa nội dung, nên phần vá nằm ở đây.

Cả năm chỗ đều là hợp đồng dữ liệu: có dữ liệu rồi mới sửa thì phải viết lại dữ liệu, hoặc phá luật người dùng đã viết.

## Yếu tố quyết định

- INV-11: một sự kiện tính một lần.
- INV-06, INV-10: thiếu hay bị cắt thì phải thấy được.
- INV-08: một câu truy vấn có một nghĩa.
- Sửa bây giờ là sửa chữ; sửa sau giai đoạn 1 là sửa dữ liệu.

## Phương án đã cân nhắc

1. Vá cả năm trước khi có mã.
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

**Mã bản ghi** của connector là mã sự kiện do hãng đặt. Hãng không đặt mã thì dùng tên đầy đủ của đối tượng (ví dụ khoá tệp S3) cộng số thứ tự bản ghi trong đó. Băm nội dung tính trên JSON đã sắp khoá và bỏ phần vỏ đổi theo mỗi lần tải (ví dụ `etag`).

- Được: connector đọc gối lại một đoạn cho chắc mà không đếm hai lần.
- **Cái mất:** phần lớn bên gửi HEC và OTLP không gửi mã lô, nên gửi lại vẫn thành trùng. Trang nguồn đếm và hiện "nguồn này gửi không có mã lô".

### 2. Thực thể rỗng thì không áp thời gian nguội (bổ sung ADR-0034)

Nguội tính theo (luật, thực thể). Trường làm thực thể bị thiếu thì giá trị là rỗng, và mười máy khác nhau cùng thiếu trường sẽ chung một thực thể rỗng: cảnh báo đầu tiên làm chín máy kia im trong lúc nguội.

- Thực thể rỗng: vẫn ra tín hiệu và cảnh báo, không áp nguội. Luật khai hai trường thì chỉ coi là rỗng khi **cả hai** rỗng.
- Trang sức khoẻ của luật hiện tỉ lệ tín hiệu có thực thể rỗng.
- **Cái mất:** nhiều cảnh báo hơn. Luật cửa sổ 5 phút trên một nguồn cứ thiếu trường ra tối đa 288 cảnh báo mỗi ngày.

### 3. Con số bị thiếu là lỗi, danh sách bị cắt thì có cờ (bổ sung ADR-0033)

ADR-0033 cho mọi trần cùng một cách: trả kết quả kèm cờ "chưa đủ". LLD 01 cũ nói ngược lại: chạm trần là lỗi. Chia theo loại kết quả:

| Kết quả | Chạm trần thì |
|---|---|
| Số do `stats`, `timechart`, `top`… tính ra, khi chưa đọc hết dữ liệu vào hoặc quá số nhóm | **Lỗi**, nói rõ trần nào và cách thu hẹp câu |
| Danh sách: bảng sự kiện, `values`, `head` | Trả phần đã có, kèm cờ "chưa đủ" |

- Được: không ai đọc nhầm một con số thiếu thành số thật.
- **Cái mất:** câu `stats` quá rộng không có số tạm.

### 4. GeoIP ghi thêm toạ độ (bổ sung ADR-0032)

Ghi kinh độ và vĩ độ của `src_endpoint` và `dst_endpoint` cùng lúc với quốc gia, thành phố.

- Được: sau này tính được khoảng cách giữa hai lần đăng nhập bằng vị trí **của lúc đó**. Tra lại sau thì sai, vì địa chỉ IP đổi chủ.
- **Cái mất:** bốn cột số thực. Toạ độ của GeoIP bản miễn phí chỉ đúng cỡ thành phố.

### 5. Khoá và đường đi của tín hiệu (bổ sung ADR-0021, 0022, 0024, 0034)

Ba ADR chưa khớp nhau. ADR-0022 lấy khoá cảnh báo của luật tức thời là băm(luật, `event_id`); ADR-0024 lấy theo thực thể và khoảng gộp. ADR-0034 thêm **tín hiệu** ghi vào kho sự kiện nhưng không nói ai ghi và ghi bằng đường nào.

| Thứ | Khoá, ghép theo độ dài |
|---|---|
| Tín hiệu của luật tức thời | `signal-v1`, `rule_id`, `event_id` |
| Tín hiệu của luật theo lịch | `signal-v1`, `rule_id`, loại thực thể, giá trị thực thể, đầu cửa sổ |
| Cảnh báo, cả hai loại luật | Như bảng của ADR-0024 |

```text
luật tức thời:  matcher khớp → topic alert (tín hiệu) → jobs
luật theo lịch: jobs tính xong một cửa sổ
từ đây hai loại đi chung một đường:
1. jobs ghi tín hiệu vào events.norm, nguồn "findings", chờ Kafka xác nhận
2. jobs mở một giao dịch PostgreSQL: ngoại lệ, nguội, upsert cảnh báo, outbox, mốc
3. commit; với luật tức thời thì commit offset của topic alert
   chết giữa 1 và 2: chạy lại, tín hiệu cùng khoá nên không nhân đôi
event-sink ghi tín hiệu vào kho như mọi sự kiện, và đối soát phủ luôn cả tín hiệu
```

- `matcher` bỏ qua nguồn `findings`, trừ luật khai `dataset: signals`. Vì vậy không luật nào tự nuôi mình.
- **Cái mất:** `jobs` thành người ghi thứ hai của `events.norm`, nên cũng phải dừng ở mức 90% như `normalizer` (ADR-0021). Kafka chết thì luật theo lịch giữ mốc, không ra cảnh báo cho tới khi Kafka sống lại.

### Hệ quả

- Tốt: các giai đoạn sau viết trên một bộ hợp đồng không mâu thuẫn.
- Xấu: người đọc ADR-0024 hay 0034 phải đọc thêm trang này. Bảng chỉ mục ghi "bổ sung bởi ADR-0036".

### Xác nhận

- `_INV11`: connector đọc lại cùng một trang ba lần; số `event_id` khác nhau không đổi.
- Test: mười máy cùng thiếu trường thực thể trong một cửa sổ nguội; số cảnh báo không bị gộp qua cửa sổ khác.
- `_INV10`: `stats` chạm trần thì lỗi; bảng sự kiện chạm trần thì có cờ.
- Test mẫu cố định cho hai công thức tín hiệu; giết `jobs` giữa bước 1 và 2, một tín hiệu và một cảnh báo.

## Ưu nhược của từng phương án

### Vá trước khi có mã

- Ưu: chưa có dữ liệu nào phải chuyển.
- Nhược: chốt vài thứ sớm hơn lúc cần.

### Để tới lúc cần

- Ưu: biết nhiều hơn khi quyết.
- Nhược: chỗ 3 và chỗ 5 chạm ngay giai đoạn 1; chỗ 1 và 4 chạm dữ liệu đã ghi.
