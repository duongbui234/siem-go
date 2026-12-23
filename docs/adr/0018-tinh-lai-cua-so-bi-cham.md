# ADR-0018. Luật theo lịch tính lại các cửa sổ có dữ liệu mới; cảnh báo ghi lặp được

- **Trạng thái:** Bị thay bởi ADR-0027 (ddevtk, 23/12/2026). Trước đó: Chấp nhận (ddevtk, 22/12/2026)
- **Ngày:** 22/12/2026
- **Người quyết định:** ddevtk

## Bối cảnh và vấn đề

Luật "ít nhất 10 lần đăng nhập hỏng từ một IP trong 5 phút" cần biết khi nào tính một cửa sổ. Tính đúng lúc cửa sổ đóng thì sót log tới muộn. Chờ thật lâu thì cảnh báo trễ. Thiết kế cũ dùng watermark do bộ ghi kho công bố qua Kafka; Kafka không còn.

## Yếu tố quyết định

- NFR-04: từ lúc nhận log tới cảnh báo p95 ≤ 2 phút.
- INV-05: chạy lại không sinh cảnh báo thứ hai. INV-06: mất độ phủ phải thấy được. INV-07: lỗi hạ tầng giữ mốc.
- Đúng cả khi `ingest` và `jobs` chạy ở hai tiến trình.

## Phương án đã cân nhắc

1. Mỗi nhịp hỏi kho "dòng mới vào thuộc những cửa sổ nào", tính lại đúng các cửa sổ đó, đọc lùi một khoảng cố định.
2. Như trên, nhưng mốc lấy từ bộ theo dõi các lô đang ghi trong tiến trình (`watermark.Tracker` hiện có).
3. Tính mỗi cửa sổ một lần sau khi nó đóng cộng thời gian chờ.

## Quyết định

Chọn **phương án 1**.

- Mốc của luật là một thời điểm theo `ingest_time`, tức **giờ của ClickHouse** lúc ghi dòng. Mỗi nhịp xét khoảng `[mốc − 2 phút, giờ kho)`.
- Khoảng lùi 2 phút bù cho dòng đã có `ingest_time` mà chưa nhìn thấy được vì INSERT chưa xong. Tài khoản ghi bị giới hạn 30 giây mỗi câu, nên 2 phút là dư.
- Khoá cảnh báo là băm của (luật, thực thể, đầu cửa sổ). Phiên bản luật **không** nằm trong khoá: sửa luật rồi tính lại cùng cửa sổ không được sinh cảnh báo thứ hai.
- Ghi cảnh báo bằng upsert, số đếm chỉ tăng. Tính lại một cửa sổ mười lần cho cùng kết quả như một lần.
- Mốc chỉ tiến khi mọi cửa sổ của nhịp đã xong. Lỗi tạm thời thì mốc đứng yên, nhịp sau làm lại.
- Cửa sổ quá cũ (đóng hơn 72 giờ trước) và khoảng ngừng dài hơn 24 giờ không được tính, và được ghi vào bảng **khoảng hở**.

Vì tính lại không hại gì, ta chọn đọc thừa thay cho theo dõi chính xác. Đó là lý do phương án 1 không cần `Tracker`.

### Hệ quả

- Tốt: log đúng giờ và log tới muộn đi chung một đường.
- Tốt: cảnh báo xuất hiện ngay khi vượt ngưỡng, không chờ cửa sổ đóng; số đếm tăng dần.
- Xấu: cửa sổ đang mở cũng được tính, nên luật dạng "ít hơn N" sẽ báo sai. Lát cắt đầu không hỗ trợ loại luật này (TD-16).
- Xấu: cửa sổ không gối nhau, nên một đợt tấn công vắt qua ranh giới có thể thành hai cảnh báo hoặc không cảnh báo nào (TD-15, bước 3).
- Xấu: mỗi nhịp tính lại vài cửa sổ đã tính. Chi phí nhỏ, có metric để theo dõi.

### Xác nhận

- Test `_INV05`: chạy cùng cửa sổ hai lần, một cảnh báo; thêm log muộn, số đếm tăng.
- Test `_INV07`: PostgreSQL lỗi giữa nhịp, mốc không đổi; nhịp sau ra đủ cảnh báo.
- Test `_INV06`: mốc cũ hơn 24 giờ, có một khoảng hở đúng biên.

## Ưu nhược của từng phương án

### Hỏi kho và đọc lùi

- Ưu: không có trạng thái chung giữa bộ ghi và bộ lập lịch; một đồng hồ duy nhất.
- Nhược: dựa vào một cận trên của thời gian INSERT.

### Mốc từ bộ theo dõi lô

- Ưu: chính xác, không đọc thừa.
- Nhược: chỉ đúng khi hai phần ở chung một tiến trình; lệch giờ giữa tiến trình và ClickHouse phải tự xử lý.

### Chờ cửa sổ đóng

- Ưu: mỗi cửa sổ tính một lần, đúng cả với luật "ít hơn N".
- Nhược: hoặc trễ, hoặc sót log muộn.
