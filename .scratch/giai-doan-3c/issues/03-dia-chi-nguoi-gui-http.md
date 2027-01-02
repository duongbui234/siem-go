# 03: Địa chỉ người gửi thật ở cửa HTTP, API và web

**Status:** done
**Loại:** feat
**Khu vực:** ingest, api, web, auth, config
**Thiết kế:** mục 3C.1 của [kế hoạch 3C](../../../docs/ke-hoach/giai-doan-3c.md); T-30
**Bài học:** `docs/bai-hoc/giai-doan-3c/03-tin-header-nao.md`, `net/netip`, và vì sao một header chỉ đáng tin theo người đưa nó

**What to build:** `trusted_proxies` cho `ingest` và `api`: chỉ địa chỉ đã khai mới được nói hộ bằng `X-Forwarded-For`. Bộ chặn dò mật khẩu, kiểm toán và bản ghi thô mang địa chỉ người thật. Chưa có nó thì sau HAProxy một người gõ sai làm cả tổ chức phải chờ.

**Blocked by:** 02

**Kiểm nhanh:** đăng nhập sai qua HAProxy: dòng kiểm toán ghi địa chỉ máy của bạn, không phải của HAProxy

- [x] `TestIngest_ForwardedForFromStranger_T30`: header từ nơi chưa khai không đổi địa chỉ ghi lại
- [x] `TestLogin_LimiterSeesClientBehindProxy_T30`: 20 lần sai của một người không làm người khác phải chờ
- [x] Header có nhiều địa chỉ: chỉ dùng địa chỉ do HAProxy đã khai thêm vào, không dùng phần người gửi tự đặt
- [x] `TestE2E_AnyAPIInstance`: đăng nhập ở `api-1`; trang kế tiếp, tiến độ và huỷ tìm kiếm ở `api-2` đều được
- [x] Không khai `trusted_proxies` (kiểu `single`): hành vi y như trước

## Comments

02/01/2027, lab nhiều bản: đăng nhập sai qua HAProxy thật kèm `X-Forwarded-For: 9.9.9.9` tự đặt; dòng kiểm toán ghi 172.31.86.1 (địa chỉ máy gửi), số đo header hỏng đứng ở 0 ở cả hai `api`.
