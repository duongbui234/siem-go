# 35: Luật "ít hơn N" chờ cửa sổ đóng

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** detect, query
**Thiết kế:** mục 3A.5 (luật "ít hơn N") của [kế hoạch 3A](../../../docs/ke-hoach/giai-doan-3a.md); TD-16. Chi tiết: [LLD 09](../../../docs/thiet-ke/09-vong-doi-luat.md) mục 3.3
**Bài học:** `docs/bai-hoc/giai-doan-3a/35-don-dieu.md`, một điều kiện có "đơn điệu" không, và vì sao điều đó quyết lúc nào được báo

**What to build:** Viết được luật "máy chủ sao lưu ghi dưới 5 dòng trong một giờ". Nó chỉ kêu khi giờ đó đã đóng và đã chờ thêm `wait`.

**Blocked by:** 34 (cửa sổ gối nhau)

**Kiểm nhanh:** viết một luật `where lan < 5` với `wait: 5m`, dừng nguồn, chờ

- [ ] `TestRule_LessThan_ClosedOnly`: cửa sổ đang mở không báo; đóng và chờ xong mới báo
- [ ] Bộ biên dịch tự nhận ra `<`, `<=`, `=`, `!=`, so trên `avg` hay phân vị; người viết không phải khai
- [ ] Log tới muộn hơn nữa: cảnh báo giữ nguyên và ghi thêm "tính lại ra 12"
- [ ] Lưu luật loại này thì câu trả lời nói rõ: máy có 0 sự kiện không nhìn thấy được
- [ ] Khai `wait` cho luật "nhiều hơn N" bị từ chối, kèm vì sao; TD-16 cập nhật
- [ ] Điều kiện "chỉ lớn lên" đúng như LLD liệt kê; `sum` luôn là "ít hơn N" vì giá trị có thể âm
