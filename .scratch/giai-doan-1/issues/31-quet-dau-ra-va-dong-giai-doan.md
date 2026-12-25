# 31: Quét đầu ra; đóng giai đoạn 1

**Status:** done
**Loại:** test
**Khu vực:** e2e, ops
**Thiết kế:** mục 3.13 của [LLD 04](../../../docs/thiet-ke/04-truy-van-canh-bao-luat.md)
**Bài học:** `docs/bai-hoc/giai-doan-1/31-slog-logvaluer.md`, `slog.LogValuer`, kiểu tự che

**What to build:** Chuỗi mồi không xuất hiện ở đâu nó không được có mặt, kể cả trên đường lỗi. Chín bài thoát xanh, ghi kết quả vào spec, README nói đúng điều đã thử.

**Blocked by:** 19, 29, 30

**Kiểm nhanh:** `make e2e && make check`

- [x] `TestOutputs_NoCanary_F11_T17`: mức `debug`, `/metrics`, thân lỗi, `last_error`, `reason` khoảng hở
- [x] Chạy cả parser panic, luật panic, kho từ chối dòng, PostgreSQL lỗi, sai mật khẩu kho
- [x] Một ca cố ý log mồi ra và bộ quét bắt được
- [x] Chín bài ở mục 7 của kế hoạch chạy đủ, kết quả ghi vào `spec.md`
- [x] README: câu "được phép nói" ở mục 10 của kế hoạch, và điểm mù TD-15; `plan.md`, sổ nợ, sơ đồ khớp mã; đề nghị tag `v0.1.0`

## Comments

**25/12/2026: bài quét.** `TestOutputs_NoCanary_F11_T17` xanh. Đột biến đã thử: ghi giá trị panic ở `normalizer`, và ở `jobs`, thì bài đỏ. Giữ thông điệp máy chủ trong `chquery.Error` thì bài vẫn xanh, vì `event-sink` không log gì khi từ chối dòng và câu lỗi của bản tin dựng từ mã lỗi; bỏ cả hai lớp thì đỏ.

Ba chỗ người viết tự chọn:

- Trường `instance` của thân 404 chép đường dẫn người gọi vừa gửi; bài bỏ đúng bản chép đó rồi mới quét.
- Bài quét thêm trường câu lỗi của hai topic lỗi, không quét bản ghi gốc nằm trong đó.
- Đường lỗi parser panic và luật panic cần hai cửa chỉ dành cho test, `app.WithParser` và `app.WithRuleEvaluator`.

Phát hiện khi viết bài học: `logging.RawLine` chưa được mã sản phẩm nào dùng (TD-34), và luật "chỉ `kafkax` import `franz-go`" của ADR-0021 chưa được mã theo (TD-35).

**25/12/2026: đóng giai đoạn.** Chín bài đạt trên mã `c73da5d`, [kết quả ở spec](../spec.md#kết-quả-thoát). Lượt đêm [run 51719164569](https://github.com/duongbui234/siem-go/actions/runs/51719164569) chạy bằng tay với hạt giống 20261299, khác hạt giống theo ngày của các lượt trước. ddevtk đồng ý ngày 25/12/2026, tag `v0.1.0` gắn ở `c6eeacf`.
