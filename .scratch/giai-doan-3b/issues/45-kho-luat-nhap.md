# 45: Kho luật nháp trên web, mang tên tác giả; `content import`

**Status:** done
**Loại:** feat
**Khu vực:** content, web, alert
**Thiết kế:** mục 3B.7; DRL 1.1; T-13 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/45-tac-gia-di-theo.md`, một trường đi suốt từ tệp tới cảnh báo

**What to build:** Luật dịch được vào kho ở trạng thái nháp; cảnh báo của chúng mang tên tác giả và liên kết; `siemctl content import` cho nội dung của mình.

**Blocked by:** 44

**Kiểm nhanh:** bật một luật Sigma, gửi log khớp: cảnh báo có tên tác giả

- [x] `TestSigma_AuthorOnAlert`
- [x] Không có nút bật tất cả
- [x] `content import` cần quyền quản trị và có dòng kiểm toán

## Comments

**30/12/2026, làm xong.**

- Trang ở `/library` và `/library/{id}`; REST `GET /v1/library`, `GET` và `POST /v1/library/{id}`. Cổng rời nháp ở `api.RuleDesk` (`Create` và `SetMode`), xét theo mã `sigma-…`.
- `siemctl content import` chạy được qua `siemctl -dir` và `deploy/single/siemctl.sh`; cả hai gắn thư mục chỉ đọc vào container. Chưa chạy trên một bản cài thật.
- Chưa bật một luật Sigma rồi gửi log thật qua cả chuỗi ("Kiểm nhanh"): bài tích hợp gieo tín hiệu khớp vào `detect`, không đi qua `matcher` và Kafka.
- Chưa nhìn trang bằng trình duyệt; bài thử đọc HTML.

**Còn phải làm sau khi ghép ticket 50:** trang việc cần làm của ticket 50 (nhánh `t3/3b-nang-cap-doctor-demo`, commit `26f111f`, chưa lên `main`) đang dùng mục `idle-rules` thay cho "chưa thêm luật nào từ kho" vì lúc đó chưa có kho (LLD 13 mục 3.10). Kho nay đã có: thêm điều kiện của kho vào trang đó.
