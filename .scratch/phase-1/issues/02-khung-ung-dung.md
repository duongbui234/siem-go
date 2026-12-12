# 02: Khung ứng dụng: target, platform, tenant, ids, kafkax, pgx

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** platform

**What to build:** Một binary `mini-siem` khởi động được với `-target=all` hoặc từng target, có cấu hình, log có che, metric, cổng quản trị và tắt êm dùng chung; có `tenant.ID`, định danh tất định, client Kafka và PostgreSQL mà mọi target Phase 1 dựng lên trên. Làm thành hai commit: (1) khung, `tenant`, `ids`; (2) `kafkax`, `pgx`.

**Blocked by:** None (can start immediately)

- [ ] Registry target theo ADR-0005; `-target=all` và từng target; target lạ thì dừng với danh sách target hợp lệ. Phase 1 đăng ký sẵn tên năm target (thân rỗng tới ticket của nó)
- [ ] Cấu hình koanf (`SIEM_*` rồi tệp), kiểm hợp lệ trước khi mở cổng; mỗi trường có comment (quy-tac-code mục 6)
- [ ] Cổng quản trị `/healthz`, `/readyz`, `/metrics`; SIGTERM: `/readyz` 503 → ngừng nhận việc → làm xong việc dở → đóng phụ thuộc, trong hạn 30 s; test bằng `synctest`
- [ ] slog JSON; kiểu `RawLine`, `Secret` tự che khi log (`LogValue`); test chứng minh giá trị không ra đầu ra log
- [ ] `tenant.ID` chỉ tạo qua các hàm `From…` (quy-tac-code mục 8); linter hoặc test chặn chuyển kiểu từ chuỗi
- [ ] `ids`: `event_id`, `signal_id` (16 byte đầu SHA-256), `alert_id` (hex 64); `TestEventIDFixtures`, `TestSignalIDFixtures` khớp fixture của 06-1 mục 3.1 và 06-10 mục 2.4
- [ ] `kafkax` (franz-go): produce chờ xác nhận `acks=all`, consume theo partition, commit tới offset đã xử lý; test `integration` produce rồi consume khứ hồi trên lab với topic tên ngẫu nhiên
- [ ] `pgx`: pool có timeout kết nối, đóng êm; `testkit` bắt đầu với Kafka và PostgreSQL của lab (tạo và dọn bằng `t.Cleanup`)
- [ ] F-10 thêm kiểm: mỗi target đăng ký có container cùng tên trong DSL
