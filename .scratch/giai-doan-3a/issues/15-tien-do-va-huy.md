# 15: Thấy tiến độ, huỷ được, `api` chết thì chạy lại

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** search, api, storage
**Thiết kế:** mục 3A.4 (chạy nền), 3A.6 (SSE), 6 của [kế hoạch 3A](../../../docs/ke-hoach/giai-doan-3a.md). [LLD 08](../../../docs/thiet-ke/08-tim-kiem.md) mục 3.2, 3.3
**Bài học:** `docs/bai-hoc/giai-doan-3a/15-sse-va-huy.md`, SSE và `http.ResponseController`; `context.WithCancelCause`; quyền chạy có hạn cho một câu tìm

**What to build:** Trong lúc chờ thấy đã đọc bao nhiêu dòng. Huỷ thì ClickHouse dừng thật. `api` chết giữa chừng thì câu tìm chạy lại, không treo. Lưu được câu hay dùng.

**Blocked by:** 14 (tìm chạy nền)

**Kiểm nhanh:** chạy một câu nặng, `DELETE /v1/searches/{id}`, rồi xem `system.processes` của ClickHouse

- [ ] `TestSearch_CancelReachesClickHouse_T08`: 3 giây sau khi huỷ, kho không còn truy vấn đó
- [ ] `TestSearch_CancelOwnerOnly_Nano17`: huỷ câu của người khác ra 404 và câu đó vẫn chạy, trừ khi có `searches.cancel_any`
- [ ] `TestSearch_APIKilled`: giết `api` khi đang chạy; quyền chạy hết hạn sau 30 giây, câu xong ở bản khác. Chết hai lần thì `failed`
- [ ] PostgreSQL chết giữa lúc chạy: không gia hạn được quyền chạy thì tự huỷ sau 30 giây
- [ ] `TestSSE_SlowReader`: trình duyệt không đọc thì luồng bị cắt, goroutine không rò. Mỗi luồng tự đóng sau 5 phút để kiểm lại phiên; luồng thứ 201 nhận 503
- [ ] `TestSearch_ExpiryAndCap_INV10`: kết quả quá 24 giờ, hay tổng quá 2 GB, thì xoá cái cũ nhất trước; đồng hồ giả
- [ ] Câu đã lưu: chỉ lưu câu, không lưu kết quả; của ai người nấy thấy
