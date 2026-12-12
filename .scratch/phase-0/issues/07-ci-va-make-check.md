# 07: CI và cổng make check

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** ops

**What to build:** Mỗi lần push lên `main`, CI chạy đúng `make check` mà máy dev chạy, xong trong dưới 5 phút, và chặn lỗi định dạng, lint, lỗ hổng, bí mật, workflow không an toàn, tài liệu và sơ đồ hỏng, lệch toolchain. Đạt tiêu chí thoát 3.

**Blocked by:** 11

- [ ] Mỗi kiểm là một target `make` riêng; `make check` gọi tất cả; workflow CI chỉ gọi `make check`
- [ ] golangci-lint theo cấu hình ở quy tắc code, gồm `depguard` cấm client ngoài ADR-0001 và ADR-0004 (F-01, F-02)
- [ ] govulncheck (F-09), gitleaks, actionlint, zizmor
- [ ] markdownlint với cấu hình nới: chỉ luật cấu trúc, tắt độ dài dòng và luật bảng; tài liệu hiện có xanh
- [ ] Kiểm mọi khối Mermaid trong tài liệu dựng được
- [ ] Kiểm toolchain: đỏ khi phiên bản Go của module chính, module công cụ và CI lệch nhau, hoặc khi bản đó hết hỗ trợ
- [ ] Workflow chạy khi push vào `main`, quyền token tối thiểu, mọi action pin theo SHA đầy đủ; mọi công cụ ghim phiên bản
- [ ] Bằng chứng phá cố ý (chạy rồi hoàn tác, không commit), mỗi cái làm `make check` đỏ: lệch phiên bản Go; chuỗi giống token; Mermaid sai cú pháp; import client Kafka bị cấm; action không pin SHA. Ghi vào phần Comments
- [ ] Một lần push thật lên `main` xanh trong dưới 5 phút
