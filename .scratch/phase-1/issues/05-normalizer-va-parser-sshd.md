# 05: Normalizer và parser `sshd`

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** normalize

**What to build:** Bản ghi thô trên `ingest.raw` thành sự kiện OCSF trên `events.norm`: dòng `sshd` thành Authentication, bản ghi không parse được thành Base Event, bản ghi làm parser panic vào DLQ; không mất bản ghi khi sập giữa lô.

**Blocked by:** 02, 03

- [ ] Parser `syslog3164`, `syslog5424`, `sshd` bằng Go; ghi TD-09 vào sổ nợ
- [ ] Map OCSF 1.10.0 Authentication (3002): `user_name`, `src_ip`, `src_port`, `status_id`, `metadata.version = "1.10.0"`, `metadata.tenant_uid` từ khoá Kafka (`tenant.FromRecordKey`)
- [ ] Golden test 20 dòng `sshd` mẫu; bản ghi hỏng thành Base Event (`class_uid = 0`, `siem.parse_error`, giữ `raw_data`)
- [ ] Parser panic → DLQ `ingest.raw.dlq` với `stage = "normalize-panic"`, tiến trình chạy tiếp
- [ ] Tính `storage_class`, `cold_at`, `expires_at` theo tenant; `time_suspect` khi thời gian ngoài khoảng hợp lý
- [ ] Commit offset chỉ tới bản ghi cuối đã được xác nhận ở `events.norm`; giữ khoá `tenant_id|source_id`
- [ ] Benchmark parser `sshd` làm số nền cho F-05
- [ ] Test `integration`: produce vào `ingest.raw` → đọc `events.norm` thấy OCSF đúng
