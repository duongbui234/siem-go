# 06: Đoán mật khẩu thì chậm dần

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** auth, audit
**Thiết kế:** mục 3.4, 3.6, 5 của [LLD 07](../../../docs/thiet-ke/07-nguoi-dung-va-web.md)
**Bài học:** `docs/bai-hoc/giai-doan-3a/06-dem-truoc-khi-bam.md`, semaphore bằng channel có hạn chờ, map có trần và dọn cũ, `testing/synctest` cho lùi dần, đo để hai nhánh cùng thời gian

**What to build:** Một địa chỉ sai nhiều lần thì phải chờ, dù mỗi lần thử một tên khác. Người đứng ngoài không phân biệt được tên lạ, tên thật sai mật khẩu, và tài khoản đang bị chậm. Mười nghìn lần sai chỉ thành vài dòng kiểm toán.

**Blocked by:** 05 (đăng nhập)

**Kiểm nhanh:** gõ sai 5 lần, rồi gõ đúng: vẫn bị từ chối; `siemctl user unlock`, gõ đúng: vào được

- [ ] `TestLogin_Spray_T50`: một địa chỉ, 100 tên; từ lần 20 thì 429 kèm `Retry-After`
- [ ] `TestLogin_SameAnswer_T50`: ba kiểu hỏng cùng mã, cùng thân; thời gian giữa hai nhánh lệch dưới 20% ở trung vị
- [ ] `TestAudit_FailuresFolded`: 10.000 lần sai từ nhiều cặp, không quá 200 dòng cộng dòng tổng, và tổng số lần đúng
- [ ] Tên không có thật chỉ hiện là `unknown`, ở cả kiểm toán lẫn log
- [ ] Tắt êm thì ghi nốt phần đang cộng dồn; bị giết thì mất con số, không mất dòng đã ghi
- [ ] Đăng nhập đúng không xoá số đếm của địa chỉ; quá 10.000 địa chỉ thì bỏ cái cũ nhất
- [ ] `siem_login_total`
