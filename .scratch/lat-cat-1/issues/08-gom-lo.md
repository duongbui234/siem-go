# 08: Gom lô, trần, tắt êm

**Status:** needs-triage
**Loại:** feat
**Khu vực:** ingest
**Bài học:** `docs/bai-hoc/lat-cat-1/08-channel-va-gom-lo.md`, "Channel, `select`, và một goroutine sở hữu trạng thái"

**What to build:** Nhiều yêu cầu dùng chung một INSERT mà mỗi yêu cầu vẫn chỉ nhận 200 khi log của nó đã bền. Quá tải thì từ chối sớm, và tắt không làm rơi yêu cầu nào.

**Blocked by:** 06

- [ ] `Batcher` theo LLD mục 5; ba điều kiện cắt lô, mỗi cái một ca, chạy trong `testing/synctest`
- [ ] Transient hai lần rồi thành công: cùng `batchID` cả ba lần, client nhận 200; hết lượt: mọi yêu cầu trong lô nhận 503
- [ ] Yêu cầu huỷ trước khi lô gửi: không ghi. Huỷ khi INSERT đang chạy: INSERT không bị huỷ, yêu cầu khác trong lô vẫn 200
- [ ] Giữ chỗ: 8 MiB mỗi nguồn, 32 MiB tổng; nguồn A đầy, nguồn B vẫn 200 (`_T03`); chỗ được trả cả khi handler panic
- [ ] SIGTERM khi có yêu cầu đang chờ: mọi yêu cầu nhận câu trả lời, tiến trình thoát mã 0 trong 30 s; ca kho đang chết cũng thoát đúng hạn
- [ ] `-race` xanh; `goleak` hoặc `synctest` chứng minh không còn goroutine sau `Close`
- [ ] Đo và ghi vào LLD mục 4.4, 18: bộ nhớ khi giữ đủ 32 MiB; số part sau 10 phút gửi đều; số dòng mỗi giây với gom và không gom

## Comments

Kế hoạch chứa ticket này đã ngừng ngày 22/12/2026 (ADR-0020, 0021). Không làm theo bản này. Nội dung sẽ được xét lại khi viết ticket của giai đoạn 0 và 1 trong `docs/plan.md`.
