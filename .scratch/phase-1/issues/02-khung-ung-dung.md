# 02: Khung ứng dụng: target, platform, tenant, ids, kafkax, pgx

**Status:** done
**Loại:** feat
**Khu vực:** platform

**What to build:** Một binary `mini-siem` khởi động được với `-target=all` hoặc từng target, có cấu hình, log có che, metric, cổng quản trị và tắt êm dùng chung; có `tenant.ID`, định danh tất định, client Kafka và PostgreSQL mà mọi target Phase 1 dựng lên trên. Làm thành hai commit: (1) khung, `tenant`, `ids`; (2) `kafkax`, `pgx`.

**Blocked by:** None (can start immediately)

- [x] Registry target theo ADR-0005; `-target=all` và từng target; target lạ thì dừng với danh sách target hợp lệ. Phase 1 đăng ký sẵn tên năm target (thân rỗng tới ticket của nó)
- [x] Cấu hình koanf (`SIEM_*` rồi tệp), kiểm hợp lệ trước khi mở cổng; mỗi trường có comment (quy-tac-code mục 6)
- [x] Cổng quản trị `/healthz`, `/readyz`, `/metrics`; SIGTERM: `/readyz` 503 → ngừng nhận việc → làm xong việc dở → đóng phụ thuộc, trong hạn 30 s; test bằng `synctest`
- [x] slog JSON; kiểu `RawLine`, `Secret` tự che khi log (`LogValue`); test chứng minh giá trị không ra đầu ra log
- [x] `tenant.ID` chỉ tạo qua các hàm `From…` (quy-tac-code mục 8); linter hoặc test chặn chuyển kiểu từ chuỗi
- [x] `ids`: `event_id`, `signal_id` (16 byte đầu SHA-256), `alert_id` (hex 64); `TestEventIDFixtures`, `TestSignalIDFixtures` khớp fixture của 06-1 mục 3.1 và 06-10 mục 2.4
- [x] `kafkax` (franz-go): produce chờ xác nhận `acks=all`, consume theo partition, commit tới offset đã xử lý; test `integration` produce rồi consume khứ hồi trên lab với topic tên ngẫu nhiên
- [x] `pgx`: pool có timeout kết nối, đóng êm; `testkit` bắt đầu với Kafka và PostgreSQL của lab (tạo và dọn bằng `t.Cleanup`)
- [x] F-10 thêm kiểm: mỗi target đăng ký có container cùng tên trong DSL

## Comments

- 12/12/2026: phần khung không có LLD nên viết LLD 06-12 trước mã (`d950164`), ddevtk duyệt cùng sáu seam và job CI integration (`b525138`).
- Commit 1 (`18d441e`): `internal/app`, `platform/config`, `logging`, `health`, `tenant`, `ids`, `cmd/mini-siem`. Tên target lấy từ `workspace.dsl`, nên Alert & Case là `alert-case`. Hàm dựng định danh tên `NewSignalID`, `NewAlertID` vì `SignalID` đã là tên kiểu.
- Commit 2: `kafkax`, `pgdb`, `testkit`, `make test-integration`, job CI `integration`.
- Lỗi do test hoặc chạy thử bắt được, đã sửa:
  - `slog.Any` của struct có `Secret`, `RawLine` đi qua `encoding/json`, bỏ qua `LogValue`: DSN lộ nguyên văn, `RawLine` lộ dạng base64. Thêm `MarshalJSON` che (test đỏ trước).
  - `siem_build_info` có giá trị 0 (chạy thử binary thấy; test cũ chỉ kiểm tên). Test siết lại, sửa `Set(1)`.
  - Probe đăng ký xen kẽ với lúc chạy target: target đầu sẵn sàng sớm làm `/readyz` bật trước khi target sau có probe. Sửa: đăng ký mọi probe trước.
  - `kafkax.Consumer.Close` treo ở `LeaveGroup` khi còn chặn rebalance (test integration timeout 60 s, stack goroutine chỉ ra). Sửa: gỡ chặn trước khi rời nhóm.
- Điểm hỏng đã thử:
  - F-10: đổi tên target `alert-case` thành `alertcase` thì `scripts/c4-check.sh` đỏ, nêu đúng tên lệch.
  - depguard: một tệp không phải test import `tenanttest` thì lint đỏ (luật `testonly`).
  - `-target=nope` thoát mã 2 kèm danh sách target hợp lệ; cấu hình sai thoát mã 2 trước khi mở cổng.
- Benchmark `SyslogEventID`: khoảng 288 ns, 4 lần cấp phát mỗi `event_id` (máy dev).
- 13/12/2026, code-review hai trục (Standards, Spec) trên `d950164^..10eb4ee`, sửa ở commit sau `10eb4ee`. Lỗi thật, mỗi lỗi có test đỏ trước khi sửa:
  - `SIEM_KAFKA_BROKERS=a:9092,b:9092` thành một phần tử (koanf không tự tách); gói `config` chưa có test nào.
  - Khoá `target` lặp hai lần trong mỗi dòng log của target.
  - Mốc `stopped` ghi thời gian sống của tiến trình thay vì thời lượng tắt.
  - `Close` của target không có hạn, chạy sau khi hạn tắt đã hết; nay `Close(ctx)` nằm trong hạn.
  - Cổng quản trị chết thì tiến trình chạy tiếp mà không có `/readyz`; nay tắt với lỗi. Goroutine `Serve` có chủ chờ.
  - `process.run` vừa log ERROR vừa trả lỗi (quy-tac-code mục 3).
  - `kafkax.Poll` bỏ cả lô khi một partition lỗi, kể cả bản ghi tốt đã qua vị trí đọc (F-04). Chưa có test tự động: lab không tạo được lỗi fetch một partition theo ý muốn.
- Điểm hỏng depguard sau khi tổng quát hoá: `internal/normalize` import `internal/sink` bị chặn (luật `normalize`); `internal/platform/...` import `internal/app` bị chặn (luật `platform`).
- Để lại cho ticket sau: đọc theo từng partition (ticket 07), kiểu riêng cho `alert_id` (ticket 08), test trùng metric khi target thật đăng ký metric (ticket 04).
