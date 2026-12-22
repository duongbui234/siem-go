# 06: `POST /ingest`

**Status:** needs-triage
**Loại:** feat
**Khu vực:** ingest
**Bài học:** `docs/bai-hoc/lat-cat-1/06-net-http.md`, "`net/http`: handler, middleware, và thân yêu cầu do người lạ gửi"

**What to build:** `curl` gửi log kèm token, nhận 200 khi log đã nằm trong ClickHouse. Ở ticket này mỗi yêu cầu là một INSERT; gom lô đến ở ticket 08.

**Blocked by:** 04, 05

- [ ] Yêu cầu, phản hồi, mã lỗi đúng LLD mục 4.1–4.3; golden cho thân 200 và cho từng loại lỗi (F-08)
- [ ] `TestIngest_BodyCannotChooseSource_INV03_T01`; `TestIngest_GarbageIsKept_INV04`; `TestIngest_RevokedTokenNextRequest_INV09`
- [ ] Tính lại được `event_id` từ `request_id` trong phản hồi và số dòng (T-24)
- [ ] Trần thân, số dòng, độ dài dòng, header: mỗi trần một ca đúng biên và một ca quá biên một đơn vị (`_T23`)
- [ ] Client gửi từng byte bị cắt; 401 trả về mà không đọc thân (`_T22`)
- [ ] Địa chỉ không phải loopback: thoát mã 2 (`_T21`)
- [ ] Hai header `Authorization`: 401
- [ ] PostgreSQL chết: 503; ClickHouse chết: 503; cả hai có `Retry-After`; `/readyz` 503 và tự xanh lại
- [ ] Fuzz hàm tách dòng: số dòng không trống vào bằng số sự kiện ra
- [ ] `make run` chạy `-target=all` với cấu hình lab
- [ ] TD-14 vào sổ nợ

## Comments

Kế hoạch chứa ticket này đã ngừng ngày 22/12/2026 (ADR-0020, 0021). Không làm theo bản này. Nội dung sẽ được xét lại khi viết ticket của giai đoạn 0 và 1 trong `docs/plan.md`.
