# 35: Chưa vào kho, sắp đầy, chạy trễ

**Status:** done
**Loại:** feat
**Khu vực:** monitor, kafkax, detect
**Thiết kế:** mục 3.4, 3.5, 3.11, 3.12 của [LLD 06](../../../docs/thiet-ke/06-bao-dong-va-thong-bao.md)
**Bài học:** `docs/bai-hoc/giai-doan-2/35-do-doc.md`, tính độ dốc từ mẫu thưa, `NaN` để nói "chưa đo"

**What to build:** Bốn thứ được báo trước khi thành mất log: bản ghi nằm chờ quá 5 phút, đĩa sẽ đầy trong 7 ngày, hàng đợi sẽ đầy trong 6 giờ, và luật chạy trễ hay bị ngắt.

**Blocked by:** 28 (Máy tắt không phải là sự cố)

**Kiểm nhanh:** dừng ClickHouse của lab, có sự cố sau 5 phút

- [x] `TestAge_ClickHouseDown_Nano8`: kho chết vẫn báo được, vì đo từ Kafka
- [x] `TestDiskForecast`: ba hàng của kế hoạch; thiếu mẫu thì in "chưa đo"
- [x] `queue-check`: 50%, 80%, dự báo 6 giờ, không đo được 5 phút
- [x] `rule-late`, `rule-disabled`, `rule-gap`; từ 4 luật cùng trễ thì gom một

## Comments

**26/12/2026, Claude:** xong. Đo thật: ClickHouse chết thì `store-late` mở sau 6 phút, sống lại thì đóng sau 1 phút.

- Tuổi của log chờ xét cả chặng `normalizer`, không chỉ `event-sink`: thiếu nó thì ticket 36 đổ oan cho nguồn khi `normalizer` chết.
- `siemctl retention show` có thêm một dòng về đĩa. Cần một ngày số liệu mới có tốc độ.

**26/12/2026, Claude, sau rà soát mã:** không đo được hàng đợi hay ổ của Kafka thì sự cố đang mở giữ nguyên; trước đó nó tự đóng đúng lúc Kafka chết. Tuổi của bản ghi ở `events.norm` tính từ lúc cửa nhận nhận nó. `rule-gap` bỏ qua luật đã gỡ hay tạm dừng.
