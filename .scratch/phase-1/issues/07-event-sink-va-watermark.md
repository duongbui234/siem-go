# 07: Event Sink và watermark

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** storage

**What to build:** Sự kiện trên `events.norm` vào ClickHouse đúng một lần trong kho dù sink sập và chạy lại, bản ghi hỏng không chặn lô, và Event Sink công bố watermark để phát hiện biết dữ liệu đã đủ tới đâu.

**Blocked by:** 05, 06

- [ ] Gom lô theo partition (tới 50 nghìn dòng hoặc 2 giây); INSERT `events_raw_local` bằng `siem_sink`, token `events.norm|{partition}|{offset đầu}|{offset cuối}|{shard}`
- [ ] Commit offset sau INSERT thành công; INSERT lại cùng lô sau sập không sinh trùng (test `integration`)
- [ ] Lỗi dữ liệu → chia đôi tới bản hỏng → DLQ `events.norm.dlq` kèm toạ độ → commit sau khi cả hai xong; ca bắt buộc 06-5 mục 3.2 (KT-03): lô 2 hỏng giữa lô 1 và 3 → offset đúng, đúng 1 bản DLQ
- [ ] Watermark lên `sink.watermark` sau mỗi lô và ít nhất mỗi 5 s; test `synctest`: watermark không vượt mốc bắt đầu của INSERT đang chạy
- [ ] Benchmark mã hoá lô INSERT
- [ ] Tắt êm: INSERT dở xong rồi mới commit và thoát
