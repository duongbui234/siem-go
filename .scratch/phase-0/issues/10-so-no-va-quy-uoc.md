# 10: Sổ nợ và quy ước làm việc

**Status:** ready-for-agent
**Loại:** docs
**Khu vực:** ops

**What to build:** Sổ nợ kỹ thuật tồn tại với hai mục đầu, và quy ước commit thẳng `main` cùng cách theo dõi việc bằng `.scratch/` được ghi nhất quán ở mọi tài liệu quy trình, để agent sau không quay lại quy tắc PR cũ.

**Blocked by:** None (can start immediately)

- [ ] Sổ nợ có TD-01 (registry tenant là tệp YAML ở Phase 1) và TD-02 (`loggen` gắn tenant trong STRUCTURED-DATA), mỗi mục có mức và hạn trả
- [ ] CLAUDE.md, `plan.md` mục 5 và quy trình kỹ thuật ghi: commit thẳng `main`, Conventional Commits, `make check` xanh trước commit, push ngay sau commit xanh, CI chạy trên push; khi có người thứ hai thì quay lại PR
- [ ] Quy trình kỹ thuật ghi quy ước Claude là tác giả, ddevtk là người duyệt duy nhất
- [ ] Nghiệm thu việc 0.10 và 0.13 trong kế hoạch triển khai sửa theo `.scratch/` và theo việc bỏ PR template, CODEOWNERS; dòng "Chưa sửa theo" của `plan.md` được xoá
