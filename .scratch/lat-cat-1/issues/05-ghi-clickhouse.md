# 05: Ghi sự kiện vào ClickHouse

**Status:** needs-triage
**Loại:** feat
**Khu vực:** storage
**Bài học:** `docs/bai-hoc/lat-cat-1/05-interface-nho.md`, "Interface nhỏ ở phía người dùng, và `errors.As`"

**What to build:** `chstore.Store.Append` ghi một lô sự kiện bền vào kho. Gọi lại với cùng mã lô không nhân đôi, và một dòng kho từ chối không làm mất các dòng khác.

**Blocked by:** 02, 03

- [ ] `Append` theo LLD mục 7.3, trả nil chỉ khi mọi sự kiện đã bền
- [ ] Đọc lại từng cột bằng đúng giá trị đã ghi, gồm `raw_data` có NUL và byte không phải UTF-8
- [ ] `TestAppend_BisectsRejectedRow_INV04`: lô 8 dòng có một dòng bị từ chối, đủ 8 dòng trong kho, dòng đó là `store_rejected` và còn bản gốc; token của từng nửa đúng như ví dụ trong LLD
- [ ] Gọi lại cả lô đó với cùng `batchID`: vẫn 8 dòng
- [ ] Sự kiện hỏng ở phía client (cổng 70000) đi cùng đường `store_rejected`
- [ ] Kho dừng: lỗi nhóm Transient trước hạn của `ctx`, không treo; văn bản lỗi không chứa giá trị của dòng (`_T17`)
- [ ] Metric `siem_store_rejected_rows_total`
- [ ] Benchmark ghi 10.000 dòng, ghi vào Comments

## Comments

Kế hoạch chứa ticket này đã ngừng ngày 22/12/2026 (ADR-0020, 0021). Không làm theo bản này. Nội dung sẽ được xét lại khi viết ticket của giai đoạn 0 và 1 trong `docs/plan.md`.
