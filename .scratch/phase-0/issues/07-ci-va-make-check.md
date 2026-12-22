# 07: CI và cổng make check

**Status:** done
**Loại:** feat
**Khu vực:** ops

**What to build:** Mỗi lần push lên `main`, CI chạy đúng `make check` mà máy dev chạy, xong trong dưới 5 phút, và chặn lỗi định dạng, lint, lỗ hổng, bí mật, workflow không an toàn, tài liệu và sơ đồ hỏng, lệch toolchain. Đạt tiêu chí thoát 3.

**Blocked by:** 11

- [x] Mỗi kiểm là một target `make` riêng; `make check` gọi tất cả; workflow CI chỉ gọi `make check`
- [x] golangci-lint theo cấu hình ở quy tắc code, gồm `depguard` cấm client ngoài ADR-0001 và ADR-0004 (F-01, F-02)
- [x] govulncheck (F-09), gitleaks, actionlint, zizmor
- [x] markdownlint với cấu hình nới: chỉ luật cấu trúc, tắt độ dài dòng và luật bảng; tài liệu hiện có xanh
- [x] Kiểm mọi khối Mermaid trong tài liệu dựng được
- [x] Kiểm toolchain: đỏ khi phiên bản Go của module chính, module công cụ và CI lệch nhau, hoặc khi bản đó hết hỗ trợ
- [x] Workflow chạy khi push vào `main`, quyền token tối thiểu, mọi action pin theo SHA đầy đủ; mọi công cụ ghim phiên bản
- [x] Bằng chứng phá cố ý (chạy rồi hoàn tác, không commit), mỗi cái làm `make check` đỏ: lệch phiên bản Go; chuỗi giống token; Mermaid sai cú pháp; import client Kafka bị cấm; action không pin SHA. Ghi vào phần Comments
- [x] Một lần push thật lên `main` xanh trong dưới 5 phút

## Comments

- 12/12/2026, cổng mới trong `make check`: `fmt-check`, `toolchain-check`, `vet`, `lint-go` (golangci-lint v2.16.0), `lint-md` (markdownlint-cli2 v0.24.2), `lint-actions` (actionlint v1.7.12, zizmor 1.33.1 với chính sách hash-pin cho mọi action), `vuln` (govulncheck v1.11.0), `secrets` (gitleaks v8.30.1, cây làm việc và lịch sử), `docs-check` (mermaid-cli 12.0.0), `test`. Ở máy: khoảng 23 giây.
- Bật cổng cần dọn: 46 lỗi lint trong `loggen` (comment exported, API mới của thư viện chuẩn, khoá slog là hằng; `math/rand` của `loggen` được miễn); markdownlint tự thêm dòng trống quanh danh sách và tiêu đề, gắn `text` cho 7 khối mã. Tắt MD038 vì `--fix` đã xoá khoảng trắng có nghĩa trong `` `<PRI>1 ` `` (đã khôi phục).
- Cổng Mermaid bắt được một sơ đồ hỏng thật ở HLD mục 8.12: dấu `;` trong thông điệp sequence diagram bị hiểu là hết câu lệnh.
- Bằng chứng phá cố ý (chạy rồi hoàn tác, không commit), cả năm đều đỏ đúng chỗ:
  - Đổi `toolchain` của `tools/go.mod` sang go1.27.4: `toolchain-check` báo "dòng toolchain lệch".
  - Tệp chưa commit chứa chuỗi dạng token GitHub: `secrets` báo "leaks found: 1".
  - Khối Mermaid có `;` trong thông điệp: `docs-check` báo HỎNG đúng tệp.
  - Import `github.com/IBM/sarama`: khi chưa có trong `go.mod` thì typecheck đỏ; khi đã `go get` thì `depguard` báo "client Kafka duy nhất là franz-go (ADR-0004)".
  - `actions/checkout@v7` thay cho SHA: zizmor báo `unpinned-uses`.
- 12/12/2026: lần chạy CI đầu tiên trên `main` (run 48962666616, commit `49f485c`) xanh trong 4 phút 9 giây; riêng `make check` 219 giây, phần lớn là build công cụ trong `tools/` lần đầu và kéo image. Các lần sau dùng cache của setup-go nên sẽ nhanh hơn; nếu vượt 5 phút thì chuyển công cụ Go sang bản build sẵn.
