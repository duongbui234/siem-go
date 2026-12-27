# 05: Đăng nhập trên trình duyệt

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** auth, api, web, app
**Thiết kế:** mục 3.1, 3.4, 3.7, 4 của [LLD 07](../../../docs/thiet-ke/07-nguoi-dung-va-web.md)
**Bài học:** `docs/bai-hoc/giai-doan-3a/05-html-template.md`, `html/template` hiểu ngữ cảnh, khác Handlebars; `embed`; `http.CrossOriginProtection`; cookie; dựng vào bộ đệm trước khi gửi

**What to build:** Mở `http://localhost:8086`, đăng nhập, thấy trang `/me` với tên, vai trò, nguồn được xem; đăng xuất. Khung chung của mọi trang: thanh đầu, CSS, trang lỗi.

**Blocked by:** 04 (một chỗ kiểm quyền)

**Kiểm nhanh:** `make run`, mở `http://localhost:8086`, đăng nhập, `siemctl user disable`, bấm tiếp

- [ ] `TestSession_DisabledNextRequest_INV09`; `TestSession_Limits` với 60 phút, 12 giờ, phiên thứ 21
- [ ] `TestAuth_PostgresDown`: trang 503, cookie còn nguyên, PostgreSQL sống lại thì dùng tiếp
- [ ] `TestWeb_CrossSitePost_T49`, `TestWeb_ForeignHost_T49`, `TestLogin_NextStaysInside_T49`
- [ ] `TestLogin_ParallelGuesses_T50`: 100 lần cùng lúc, 5 lần được thử
- [ ] `TestLogin_HashFlood_T50`: 200 đăng nhập cùng lúc, RAM tăng dưới 200 MiB, phần quá 2 giây nhận 503
- [ ] Băm của người bị đổi giữa lúc đang đăng nhập thì không vào được
- [ ] `TestWeb_CSPOnEveryRoute_T04`; tệp tĩnh có `ETag`
- [ ] Lab và bản cài hằng ngày đăng nhập cùng lúc trong một trình duyệt, không văng nhau
- [ ] Đăng nhập, đăng xuất có dòng kiểm toán, cùng giao dịch với phiên
- [ ] `depguard` cho `auth`, `audit`, `web`; `forbidigo` cấm `template.HTML`, `template.JS`, `template.URL`; `kien-truc.md` khớp

## Comments

- 28/12/2026 (từ ticket 03): khi tạo bảng phiên, `auth.Store.SetDisabled` và `SetPassword` phải xoá mọi phiên của người đó trong cùng giao dịch, và `TestRoles_AppCannotWriteUsers_T05` thêm bảng phiên vào danh sách từ chối của `siem_app`.
