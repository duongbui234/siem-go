# 31: Quét đầu ra; đóng giai đoạn 1

**Status:** ready-for-agent
**Loại:** test
**Khu vực:** e2e, ops
**Thiết kế:** mục 3.13 của [LLD 04](../../../docs/thiet-ke/04-truy-van-canh-bao-luat.md)
**Bài học:** `docs/bai-hoc/giai-doan-1/31-slog-logvaluer.md`, `slog.LogValuer`, kiểu tự che

**What to build:** Chuỗi mồi không xuất hiện ở đâu nó không được có mặt, kể cả trên đường lỗi. Chín bài thoát xanh, ghi kết quả vào spec, README nói đúng điều đã thử.

**Blocked by:** 19, 29, 30

**Kiểm nhanh:** `make e2e && make check`

- [ ] `TestOutputs_NoCanary_F11_T17`: mức `debug`, `/metrics`, thân lỗi, `last_error`, `reason` khoảng hở
- [ ] Chạy cả parser panic, luật panic, kho từ chối dòng, PostgreSQL lỗi, sai mật khẩu kho
- [ ] Một ca cố ý log mồi ra và bộ quét bắt được
- [ ] Chín bài ở mục 7 của kế hoạch chạy đủ, kết quả ghi vào `spec.md`
- [ ] README: câu "được phép nói" ở mục 10 của kế hoạch, và điểm mù TD-15; `plan.md`, sổ nợ, sơ đồ khớp mã; đề nghị tag `v0.1.0`

## Comments
