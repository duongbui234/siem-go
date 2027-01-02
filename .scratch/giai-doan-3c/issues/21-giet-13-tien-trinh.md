# 21: Giết từng tiến trình trong 13 khi đang có tải, rồi đặt `v0.3.0-rc.1`

**Status:** ready-for-agent
**Loại:** test
**Khu vực:** e2e, ops, ci
**Thiết kế:** mục 3C.4, bài thoát 1, câu G3C-4 của [kế hoạch 3C](../../../docs/ke-hoach/giai-doan-3c.md); F-15; INV-01, INV-05
**Bài học:** `docs/bai-hoc/giai-doan-3c/21-giet-co-hat-giong.md`, kịch bản ngẫu nhiên mà chạy lại được đúng một điểm

**What to build:** `make chaos` biết `LAB=multi`, và biết giết `matcher` và `api`. Xong và xanh thì đặt tag `v0.3.0-rc.1` để ticket 24 có bản cũ.

**Blocked by:** 05, 17, 18, 19, 20

**Kiểm nhanh:** `make chaos LAB=multi POINTS=130 SEED=3`

- [ ] Mỗi tiến trình trong 13 bị giết 10 lần: 0 dòng đã nhận 200 bị mất, 0 cảnh báo trùng; yêu cầu HTTP có gửi lại đều thành công
- [ ] Hỏng ở điểm nào thì in đúng dòng lệnh chạy lại điểm đó
- [ ] Lượt đêm đang có giết thêm `matcher` và `api`. Thêm target làm đổi kịch bản của các hạt giống cũ: ghi vào thân commit
- [ ] Tag `v0.3.0-rc.1` đặt trên commit có CI xanh. Nó chỉ là mốc thử, không phải bản phát hành
