# 02: Mỗi lệnh `siemctl` để lại một dòng không sửa lén được

**Status:** done
**Loại:** feat
**Khu vực:** audit, siemctl, platform
**Thiết kế:** mục 3.6, 4 của [LLD 07](../../../docs/thiet-ke/07-nguoi-dung-va-web.md)
**Bài học:** `docs/bai-hoc/giai-doan-3a/02-chuoi-bam.md`, `crypto/sha256`, ghép trường có độ dài, khoá advisory theo giao dịch, vì sao khoá và đọc phải là hai câu; savepoint khi `Begin` trên một `pgx.Tx`

**What to build:** Tạo nguồn, cấp token, đổi hạn giữ log, thêm kênh… bằng `siemctl` đều ghi một dòng kiểm toán trong cùng giao dịch. `siemctl audit list` xem, `siemctl audit verify` nói chuỗi còn liền không.

**Blocked by:** 01 (`api` có tài khoản PostgreSQL riêng)

**Kiểm nhanh:** `siemctl source create thu -parser sshd && siemctl audit list -last 1 && siemctl audit verify`

- [x] `TestAudit_NoUpdateDelete_T07`: `siem_app` và `siem_api` bị từ chối `UPDATE`, `DELETE`, `TRUNCATE`
- [x] `TestAudit_TamperedRow_T07`: sửa một dòng giữa, xoá một dòng, đổi chỗ hai dòng; `verify` thoát mã 1 và in đúng `seq` đầu tiên bị gãy
- [x] `TestAudit_ConcurrentAppend`: 50 bên, hai pool; `seq` liền, chuỗi liền, `at` không lùi
- [x] `TestAudit_HashGolden_T07`; `("ab","c")` khác `("a","bc")`
- [x] `TestAudit_FrozenHolder`: kẻ giữ khoá không làm gì thì PostgreSQL cắt, bên chờ đi tiếp
- [x] `TestSiemctl_EveryMutationAudited`: đi qua bảng mọi lệnh của `siemctl`; lệnh đổi dữ liệu mà không có dòng là đỏ, lệnh mới chưa xếp loại cũng đỏ. Lệnh hỏng giữa chừng thì không có dòng
- [x] Token, mật khẩu, địa chỉ webhook không có trong `detail` (`TestOutputs_NoCanary` quét thêm bảng này)
- [x] `token create` vẫn in token khi không biết `COMMIT` đã xong chưa
- [x] Trong container, người làm là tên người dùng trên máy chủ, không phải `65532`

## Comments

- 28/12/2026: xong. Kiểm nhanh đã chạy trên database demo của lab. Phá thử lộ một ca thiếu (sửa một dòng rồi tính lại mã của nó), đã thêm vào `TestAudit_TamperedRow_T07`. `backup run` và phần đóng cảnh báo của `smoke` được kiểm bằng `TestAudit_BackupAndSmokeRecorded`, vì lab không đẩy WAL và không chạy cả đường ống trong test. Người làm trong container được kiểm ở `scripts/single-config-check.sh` (cấu hình đã ghép) và ở `scripts/single-check.sh` (lệnh thật trong container, rồi `audit verify`).
