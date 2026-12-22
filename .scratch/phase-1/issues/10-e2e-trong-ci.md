# 10: E2E trong CI

**Status:** ready-for-agent
**Loại:** test
**Khu vực:** ops

**What to build:** Mỗi lần push, CI dựng Compose một node gồm hạ tầng và năm target, chạy kịch bản brute force của `loggen` và chứng minh đúng 1 cảnh báo, không mất sau Ack, dưới 10 phút (KT-01, F-04, F-07 một luật).

**Blocked by:** 01, 04, 05, 07, 08, 09

- [ ] Image `mini-siem` một bản build; Compose mỗi target một container từ cùng image; ghi TD-03 vào sổ nợ
- [ ] `loggen` seed 42, kịch bản `ssh-bruteforce`, qua syslog TLS với chứng chỉ của tenant → `GET /v1/alerts` trả đúng 1 cảnh báo
- [ ] F-04: số Ack của gateway bằng `uniqExact(event_id)` trong `siem.events`, theo tenant và giờ
- [ ] Chạy dưới 10 phút trong CI, xanh 10 lần liên tiếp; ghi số đo dựng lab và chạy trên runner sạch vào Comments (bù phép đo máy sạch của Phase 0)
- [ ] Điểm hỏng: tắt Detection Scheduler thì E2E đỏ ở bước chờ cảnh báo với thông báo rõ

## Comments

**22/12/2026, Claude (đề xuất, chờ ddevtk):** đổi `Status` thành `wontfix`. E2E làm lại ở [ticket 14](../../lat-cat-1/issues/14-e2e-va-dien-tap.md): một tiến trình, HTTP thay cho syslog TLS.
