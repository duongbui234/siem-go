# ADR-0006. Luật tức thời bằng bộ khớp Go đọc Kafka, bỏ MV gom luật

- **Trạng thái:** Bị thay bởi ADR-0015 (ddevtk, 22/12/2026). Trước đó: Chấp nhận (ddevtk, 12/12/2026). Thay đề xuất "một materialized view gom mọi luật tức thời" của HLD 0.1 (chưa từng thành ADR).
- **Ngày:** 12/12/2026
- **Người quyết định:** ddevtk

**Thay đổi 12/12/2026 (3):** Chấp nhận; ghi rõ ngưỡng quay về phương án B. Sửa theo: ticket `.scratch/phase-0/issues/12-duyet-adr-0005-0009.md` Q9.

**Thay đổi 12/12/2026 (2):** thêm dẫn chứng từ nano vào phần MV gom luật và yêu cầu bộ khớp không có watermark chung. Quyết định không đổi. Sửa theo: [báo cáo nano](../nghien-cuu/2026-12-12-nano-kien-truc-va-y-tuong.md) mục 4.7.

## Bối cảnh và vấn đề

Luật tức thời khớp từng sự kiện một (một tiến trình PowerShell mã hoá, một IoC) và cần cảnh báo trong vài giây. HLD 0.1 đề xuất một materialized view (MV) của ClickHouse gắn vào bảng `events`, gom điều kiện của mọi luật tức thời, ghi dòng khớp vào bảng `signals`. Nghiên cứu (NC-3 mục 1.5) chỉ ra MV nằm trên đường ghi: INSERT không nguyên tử với MV, MV lỗi làm INSERT lỗi, MV chỉ thấy một khối đang chèn, và mỗi luật thêm làm chậm đường ghi của mọi tenant. Đổi luật là DDL qua Keeper.

## Yếu tố quyết định

- NFR-17: một luật hỏng không làm chậm nhận và ghi.
- T-16: luật độc hoặc lỗi không được dừng ghi kho của mọi tenant.
- Độ trễ sự kiện tới cảnh báo vài giây.
- Bật, tắt, đổi luật theo tenant không cần DDL (ADR-0008).

## Phương án đã cân nhắc

1. Bộ khớp Go (target `detection-matcher`) đọc `events.norm` bằng nhóm tiêu thụ riêng.
2. Một MV gom mọi luật (HLD 0.1).
3. Bộ xử lý luồng riêng (Flink hoặc tương tự).

## Quyết định

Chọn **bộ khớp Go đọc `events.norm`**:

- Nhóm tiêu thụ riêng, cùng phân vùng theo `tenant_id|source_id`; tập luật biên dịch thành chỉ mục theo `(tenant_id, class_uid)`.
- Mỗi luật có giới hạn thời gian mỗi sự kiện; vượt nhiều lần thì tạm tắt luật đó cho tenant, `rule_health = matcher_disabled` (06-10 mục 7).
- Đầu ra là tín hiệu trên topic `signals` (ADR-0007), đi qua cùng `Emitter` với luật theo lịch.
- MV giữ làm phương án B nếu bộ khớp không theo kịp 100k EPS (VM-4). Nếu phép đo VM-4 ở Phase 5 cho thấy Matcher không đạt 50k EPS với 200 luật trên một số bản hợp lý, viết ADR mới thay ADR-0006 thay vì sửa ADR này.

### Hệ quả

- Tốt: đường ghi kho không biết gì về luật; luật lỗi chỉ làm chậm phát hiện, không làm mất hay chậm ghi.
- Tốt: đổi luật là nạp lại trong RAM, áp ở ranh giới lô, không DDL.
- Tốt: chạy được trên cùng dữ liệu cho chế độ Chạy thử, backfill bằng cách đọc lại offset.
- Xấu: thêm một nhóm tiêu thụ đọc toàn bộ `events.norm`: thêm tải đọc Kafka và giải mã protobuf.
- Xấu: phải chứng minh thông lượng: 50k EPS với số luật mục tiêu trên một số bản hợp lý (VM-4).
- Xấu: hai đường đánh giá luật (Go cho tức thời, SQL cho theo lịch) phải cho cùng kết quả trên cùng điều kiện; cần test đối chiếu.

### Xác nhận

- Test quét `migrations/clickhouse/` từ chối `CREATE MATERIALIZED VIEW` đọc từ `events` trừ các MV có tên trong danh sách cho phép (ví dụ `events_raw` → `events`).
- Test T-16: một luật panic hoặc chạy quá giờ trong Matcher không làm giảm thông lượng của Event Sink.
- Benchmark F-06 cho Matcher; test đối chiếu: cùng luật biên dịch sang Go và SQL cho cùng tập khớp trên bộ dữ liệu cố định.
- Matcher không có watermark chung cho mọi luật: tiến độ là offset Kafka theo partition, bản ghi làm luật lỗi vì dữ liệu (`Data`, quy-tac-code mục 3) đi DLQ riêng bản đó. Test: một bản ghi độc với một luật không làm chậm luật khác trên cùng partition quá một lô.

## Ưu nhược của từng phương án

### Bộ khớp Go

- Ưu: cách ly lỗi; không DDL; cùng ngôn ngữ, cùng binary (ADR-0005).
- Nhược: thêm tải đọc; phải tự viết trình đánh giá điều kiện.

### MV gom luật

- Ưu: không thêm thành phần; khớp ngay khi ghi.
- Nhược: nằm trên đường ghi; lỗi MV làm lỗi INSERT; đổi luật là DDL qua Keeper; một luật nặng làm chậm mọi tenant.
- Dẫn chứng thực tế: nano (SIEM Rust trên ClickHouse) chạy luật tức thời đúng theo cách này, MV ghi bảng `signals` rồi một tiến trình đọc theo **một watermark chung**. Mã của chính nano ghi lại rằng một tín hiệu lỗi giữ watermark của mọi luật tức thời, và trước khi sửa thì tín hiệu lỗi bị bỏ qua sau khoảng 5 phút mà không có cảnh báo; luật tức thời của nano cũng không gom, không join được. Ngoài ra dictionary làm giàu dùng trong MV trên đường ghi từng làm hỏng flush insert.

### Bộ xử lý luồng riêng

- Ưu: mạnh cho tương quan có trạng thái.
- Nhược: thêm một runtime (JVM) phải vận hành tại chỗ; quá nặng cho luật một sự kiện. Xét lại cho Correlation sau 1.0 (ĐH#10).

## Thông tin thêm

- [NC-3 mục 1.5, 5.2](../nghien-cuu/2026-12-11-nen-tang-du-lieu-va-phat-hien.md), [báo cáo nano](../nghien-cuu/2026-12-12-nano-kien-truc-va-y-tuong.md) mục 4.7, HLD mục 4, 8.4, VM-4; [06-6](../06-thiet-ke-chi-tiet/06-6-phat-hien.md) (chưa sửa theo).
