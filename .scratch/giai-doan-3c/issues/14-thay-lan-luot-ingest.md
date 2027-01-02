# 14: Thay lần lượt ba `ingest`, người gửi không thấy lỗi nào

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** loggen, e2e, ops
**Thiết kế:** mục 3C.3 của [kế hoạch 3C](../../../docs/ke-hoach/giai-doan-3c.md); NFR-26
**Bài học:** `docs/bai-hoc/giai-doan-3c/14-dem-loi-khong-gui-lai.md`, tách "gửi lại thì được" khỏi "không lỗi" trong một chương trình gửi tải

**What to build:** `make drill-rolling-ingest` thay lần lượt ba `ingest` ở 1.000 EPS. `loggen` có chế độ **không** tự gửi lại và đếm mọi yêu cầu lỗi.

**Blocked by:** 05, 12

**Kiểm nhanh:** `make drill-rolling-ingest` in "yêu cầu lỗi 0" ba lần liên tiếp

- [ ] Ba lượt liên tiếp: yêu cầu lỗi 0, đối soát đủ
- [ ] Cố ý đặt khoảng chờ lúc tắt về 0 giây: bài **phải đỏ**. Bài chưa từng đỏ thì chưa biết nó bắt được gì
- [ ] Chế độ không gửi lại không đổi hành vi có sẵn của `loggen`

## Comments

02/01/2027: `loggen -no-retry` đã có: mỗi lô đúng một yêu cầu, `failed` trong dòng `loggen stopped`, mã thoát 3 khi có yêu cầu lỗi. Còn `make drill-rolling-ingest`.
