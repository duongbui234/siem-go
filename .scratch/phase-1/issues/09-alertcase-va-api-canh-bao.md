# 09: Alert & Case và `GET /v1/alerts`

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** alertcase

**What to build:** Cảnh báo trên topic `alert` được lưu vào PostgreSQL với số lần khớp đúng sự thật (bản phát lại không làm tăng), và analyst đọc được cảnh báo của tenant qua `GET /v1/alerts`.

**Blocked by:** 03, 06

- [ ] Một giao dịch: chèn `alertcase.alert_signals` `ON CONFLICT DO NOTHING`; chỉ khi chèn được mới upsert `alertcase.alerts` và tăng `hit_count`; commit offset sau giao dịch (06-7 mục 3)
- [ ] KT-09: cùng `alert_id` với 3 `signal_id` khác nhau → 1 dòng, `hit_count = 3`; cùng `signal_id` 3 lần → `hit_count = 1`
- [ ] Mọi truy vấn có `tenant_id = $1`; role `svc_alertcase`
- [ ] `GET /v1/alerts`: token tĩnh gắn một tenant (ghi TD-04 vào sổ nợ), trang theo con trỏ, mới nhất trước, JSON `snake_case`, thời gian RFC 3339 UTC; token sai → 401, không lộ cảnh báo tenant khác
- [ ] Test `integration`: produce `Alert` → đọc qua API
