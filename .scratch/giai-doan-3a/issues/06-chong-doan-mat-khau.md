# 06: Đoán mật khẩu thì chậm dần

**Status:** done
**Loại:** feat
**Khu vực:** auth, audit
**Thiết kế:** mục 3.4, 3.6, 5 của [LLD 07](../../../docs/thiet-ke/07-nguoi-dung-va-web.md)
**Bài học:** `docs/bai-hoc/giai-doan-3a/06-dem-truoc-khi-bam.md`, semaphore bằng channel có hạn chờ, map có trần và dọn cũ, `testing/synctest` cho lùi dần, đo để hai nhánh cùng thời gian

**What to build:** Một địa chỉ sai nhiều lần thì phải chờ, dù mỗi lần thử một tên khác. Người đứng ngoài không phân biệt được tên lạ, tên thật sai mật khẩu, và tài khoản đang bị chậm. Mười nghìn lần sai chỉ thành vài dòng kiểm toán.

**Blocked by:** 05 (đăng nhập)

**Kiểm nhanh:** gõ sai 5 lần, rồi gõ đúng: vẫn bị từ chối; `siemctl user unlock`, gõ đúng: vào được

- [x] `TestLogin_Spray_T50`: một địa chỉ, 100 tên; từ lần 20 thì 429 kèm `Retry-After`
- [x] `TestLogin_SameAnswer_T50`: ba kiểu hỏng cùng mã, cùng thân; thời gian giữa hai nhánh lệch dưới 20% ở trung vị
- [x] `TestAudit_FailuresFolded`: 10.000 lần sai từ nhiều cặp, không quá 200 dòng cộng dòng tổng, và tổng số lần đúng
- [x] Tên không có thật chỉ hiện là `unknown`, ở cả kiểm toán lẫn log
- [x] Tắt êm thì ghi nốt phần đang cộng dồn; bị giết thì mất con số, không mất dòng đã ghi
- [x] Đăng nhập đúng không xoá số đếm của địa chỉ; quá 10.000 địa chỉ thì bỏ cái cũ nhất
- [x] `siem_login_total`

## Comments

- 28/12/2026 (xong): đo thấy băm giả chưa đủ cho hai nhánh bằng giờ; câu giữ chỗ ghi thêm một bản ghi WAL (LLD 07 mục 3.4). `TestLogin_SameAnswer_T50` không thấy được lỗi đó nên có thêm `TestLogin_SameCommitCost_T50`. Cặp gộp kiểm toán tính theo chữ đã gõ, để không lộ tên qua đồng hồ.
