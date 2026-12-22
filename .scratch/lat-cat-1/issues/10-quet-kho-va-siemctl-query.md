# 10: Quét kho và `siemctl query`

**Status:** needs-triage
**Loại:** feat
**Khu vực:** query, storage, siemctl
**Bài học:** `docs/bai-hoc/lat-cat-1/10-iter-seq2.md`, "`iter.Seq2`: dòng chảy dữ liệu có lỗi và có dọn dẹp"

**What to build:** `siemctl query` trả lời "IP nào đăng nhập hỏng nhiều nhất trong 15 phút qua" trên dữ liệu thật. ClickHouse chỉ lọc sơ bộ; Go giữ ngữ nghĩa.

**Blocked by:** 05, 09

- [ ] `chstore.Scan` và bảng đẩy điều kiện ở LLD mục 8.4; `TestEveryFieldHasColumn`: trường nào của `query` cũng có cột
- [ ] `TestScan_PushdownNeverLosesRows_INV08`: dữ liệu và truy vấn sinh ngẫu nhiên có seed, so kết quả có đẩy và không đẩy; phải có cổng thiếu, `007`, chữ hoa thường, chuỗi rỗng, chữ ngoài ASCII
- [ ] Đột biến có chủ ý: đẩy cả `!=` xuống SQL thì test trên phải đỏ (làm tay một lần, ghi vào Comments)
- [ ] Hằng chứa `'`, `\`, tab, xuống dòng khớp đúng và không đổi được câu SQL
- [ ] `break` giữa chừng, lỗi giữa chừng, `ctx` bị huỷ: `Rows` luôn được đóng, kết nối trở về pool
- [ ] `stats` và `where` theo mục 8.3; `stats count()` không có `by` trên kho rỗng ra một dòng 0
- [ ] Vượt 1.000.000 dòng, 100.000 nhóm, 30 s: lỗi riêng cho từng cái, không trả kết quả thiếu (`_INV10_T08`)
- [ ] `siemctl query` theo mục 12.2

## Comments

Kế hoạch chứa ticket này đã ngừng ngày 22/12/2026 (ADR-0020, 0021). Không làm theo bản này. Nội dung sẽ được xét lại khi viết ticket của giai đoạn 0 và 1 trong `docs/plan.md`.
