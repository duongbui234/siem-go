# 06: Migration kho và `chquery`

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** storage

**What to build:** Một lệnh áp lược đồ ClickHouse và PostgreSQL của Phase 1 lên lab, với đúng tài khoản, quyền và row policy của thiết kế; mọi truy vấn ClickHouse đi qua `chquery` có tenant bắt buộc, và CI chặn đường vòng (F-01, F-02).

**Blocked by:** 02

- [ ] Migration ClickHouse theo 06-1 mục 6.2, 6.4 bản một node (đã chạy thử trên 26.8, 12/12/2026); cấu hình máy chủ mục 6.1 (cụm `siem`, `access_control_improvements`) nạp vào lab
- [ ] Migration PostgreSQL theo ADR-0010: database `siem`, schema `detection`, `alertcase`, role `svc_detection`, `svc_alertcase`, `siem_migrate`; `goose` (tạm); mỗi tệp chạy hai lần không lỗi
- [ ] `chquery`: hàm đọc nhận `tenant.ID` sau `ctx`, tự đặt `SQL_siem_tenants`, chỉ SQL tham số; `forbidigo` cấm `fmt.Sprintf` trong gói
- [ ] depguard: gói khác import driver ClickHouse thì CI đỏ (F-02); ranh giới gói theo F-01. Điểm hỏng ghi vào Comments
- [ ] Test `integration` row policy: phiên `acme` chỉ thấy `acme`; không đặt tenant thấy 0 dòng; tài khoản không có policy thấy 0 dòng
- [ ] Test quyền PostgreSQL: `svc_alertcase` đọc bảng `detection` bị từ chối (ADR-0010)
- [ ] `testkit` thêm ClickHouse (database tên ngẫu nhiên) và schema PostgreSQL tên ngẫu nhiên
