# 37: Thử luật trên log của những ngày trước

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** detect, search, api
**Thiết kế:** mục 3A.5 (thử trên dữ liệu cũ) của [kế hoạch 3A](../../../docs/ke-hoach/giai-doan-3a.md). Chi tiết: [LLD 09](../../../docs/thiet-ke/09-vong-doi-luat.md) mục 3.7
**Bài học:** `docs/bai-hoc/giai-doan-3a/37-ham-thuan-dung-chung.md`, tách phần tính thành hàm thuần để chạy thật và chạy thử là một; một test khoá cả hai

**What to build:** Trước khi bật, biết luật sẽ ra bao nhiêu cảnh báo mỗi ngày trên log 30 ngày qua, sau khi trừ ngoại lệ và nguội.

**Blocked by:** 15 (tiến độ và huỷ); 31 (ngoại lệ); 34 (cửa sổ gối nhau); 36 (luật khớp từng sự kiện)

**Kiểm nhanh:** `POST /v1/rules/do-mat-khau/test` với 7 ngày, so với số cảnh báo thật của 7 ngày đó

- [ ] `TestBacktest_SameAsLive`: thử trên dữ liệu cũ ra cùng tập cảnh báo với chạy thật
- [ ] Chạy qua `internal/search` bằng `siem_search`, trong phạm vi nguồn của người bấm; huỷ được
- [ ] Không ghi tín hiệu, cảnh báo, tin hay số lần chặn nào
- [ ] Quá 30 ngày thì từ chối; quá 5 phút thì trả phần đã chạy và nói tới đâu
- [ ] Kết quả: mỗi ngày bao nhiêu tín hiệu, bao nhiêu thực thể, bao nhiêu cảnh báo; luật mới ghi nhận dưới 7 ngày thì nhắc, không chặn
- [ ] Là câu tìm loại `backtest`; `search` không import `detect`, `app` nối hàm vào; nhận thêm `source` là YAML chưa lưu
- [ ] Tính ngày mới nhất trước, quyết định theo thời gian tăng dần; TD-56 vào sổ
