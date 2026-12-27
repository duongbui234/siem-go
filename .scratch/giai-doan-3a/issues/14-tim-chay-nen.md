# 14: Tìm kiếm chạy nền qua REST

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** search, api, storage, siemctl, app, ops
**Thiết kế:** mục 3A.4 (chạy nền) của [kế hoạch 3A](../../../docs/ke-hoach/giai-doan-3a.md), [ADR-0046](../../../docs/adr/0046-tai-khoan-rieng-cho-api.md). [LLD 08](../../../docs/thiet-ke/08-tim-kiem.md) mục 3.2, 4
**Bài học:** `docs/bai-hoc/giai-doan-3a/14-may-trang-thai-bang-kieu.md`, máy trạng thái bằng kiểu: chỉ `Running` có hàm `Finish`; semaphore bằng channel; vì sao phạm vi nguồn phải nằm trong câu SQL

**What to build:** `POST /v1/searches` trả một mã. Hỏi lại thì thấy trạng thái và số dòng đã đọc, rồi lấy kết quả từng trang. `siemctl query` đi qua đó bằng khoá API. Ngôn ngữ vẫn là của giai đoạn 1.

**Blocked by:** 13 (khoá API)

**Kiểm nhanh:** `siemctl query -from -15m '* | stats count() by source_id'` bằng khoá API, rồi `siemctl audit list -last 1`

- [ ] `TestSearch_ScopeInPlan_Nano16`: câu SQL gửi đi có điều kiện nguồn; người xem bị thu bớt nguồn thì kết quả cũ thành 404. Xem mọi nguồn mà thiếu `audit.read` thì không thấy nguồn `audit`
- [ ] Câu sai: 400 kèm vị trí byte. Quá số câu chạy cùng lúc thì xếp hàng; quá 20 câu chờ thì 429
- [ ] Mỗi lần tìm một dòng kiểm toán `events.search`, có nguyên câu, không có kết quả
- [ ] Tài khoản `siem_search` chỉ `SELECT`, trần bộ nhớ và số câu của riêng nó. Chạm trần thì `failed` và nêu tên trần
- [ ] `TestSearch_DoesNotStarveRules`: bốn câu nặng cùng lúc, luật vẫn đúng hạn (NFR-17)
- [ ] Kho chết giữa chừng: `failed` kèm lý do, không bao giờ là bảng rỗng (INV-06)
- [ ] PostgreSQL sập làm rỗng bảng kết quả `UNLOGGED`: câu đã `done` nói "kết quả đã mất, chạy lại", không nói 0 dòng (INV-06)
- [ ] `now` tính một lần lúc tạo; trang hai lấy từ cùng kết quả với trang một; quá 10.000 dòng hay 16 MiB thì có cờ "chưa đủ"
- [ ] `siemctl query` không còn cầm mật khẩu ClickHouse; `deploy/single/up.sh`, `scripts/single-daily-check.sh` và README sửa theo
