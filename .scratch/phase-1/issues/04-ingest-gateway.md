# 04: Ingest Gateway syslog TLS

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** ingest

**What to build:** Nguồn log gửi syslog qua TLS có chứng chỉ client tới Ingest Gateway; bản ghi vào `ingest.raw` với tenant và nguồn lấy từ chứng chỉ đã xác minh, chỉ được đếm là đã nhận sau khi Kafka xác nhận.

**Blocked by:** 02, 03

- [ ] Listener TLS + mTLS bằng CA ingest của lab; chứng chỉ lạ, hết hạn hoặc không có trong Registry bị từ chối (test điểm hỏng)
- [ ] Registry YAML theo 06-4 mục 5.1 sau interface `Resolver`; ghi TD-01 vào sổ nợ
- [ ] Framing octet-counting và LF; bản ghi quá 64 KiB bị cắt và gắn cờ; test thuần cho bộ tách khung, có benchmark
- [ ] Envelope `RawRecord` có `received_at`, `ingest_attempt_id` (UUIDv7), `event_id` theo công thức kênh syslog; khoá `tenant_id|source_id`; tenant trong nội dung log bị bỏ qua (test T-01: nội dung ghi `globex`, chứng chỉ `acme` → bản ghi thuộc `acme`)
- [ ] Publisher `acks=all`; bộ đếm đã nhận theo (tenant, giờ) chỉ tăng sau khi Kafka xác nhận
- [ ] Kafka dừng thì gateway ngừng đọc socket, không đệm vô hạn, không bỏ bản ghi (test `integration`)
- [ ] Test `integration`: `loggen` → gateway → đọc `ingest.raw` thấy đúng số bản ghi và đúng tenant
- [ ] Topic Phase 1 (`ingest.raw`, `events.norm`, DLQ, `signals`, `alert`, `sink.watermark`) tạo bằng một bước của lab theo HLD mục 9
