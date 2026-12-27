# 18: Đủ các phép so

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** query, storage
**Thiết kế:** mục 3A.4 (ngôn ngữ) của [kế hoạch 3A](../../../docs/ke-hoach/giai-doan-3a.md), [ADR-0033](../../../docs/adr/0033-lenh-va-ham-cua-ngon-ngu-truy-van.md) bảng phép so. [LLD 08](../../../docs/thiet-ke/08-tim-kiem.md) mục 3.5, 3.8
**Bài học:** `docs/bai-hoc/giai-doan-3a/18-re2-va-netip.md`, `regexp` là RE2 nên không treo được; `netip.Prefix`; thêm một nút vào cây cú pháp thì trình biên dịch chỉ ra mọi chỗ phải sửa

**What to build:** Tìm được bằng `web*`, `IN (…)`, `10.0.0.0/8`, `=~`, `!~`, `CONTAINS`, `STARTSWITH`, `ENDSWITH`, `f=*`, `ioc=`, từ đứng một mình trong log gốc, và `earliest=-24h latest=now` ngay trong câu.

**Blocked by:** 14 (tìm chạy nền)

**Kiểm nhanh:** `siemctl query 'earliest=-1h failed password src_endpoint.ip=45.0.0.0/8 | stats count() by src_endpoint.ip'`

- [ ] Mỗi phép so có ca đúng, sai, trường thiếu, trường danh sách: `=` đúng khi một phần tử khớp, `!=` đúng khi không phần tử nào khớp
- [ ] `unmapped.<khoá>`: khoá có dấu chấm, boolean, mảng so theo kiểu JSON
- [ ] Đơn vị giờ lạ, dải IP hỏng, mẫu regex hỏng là lỗi kèm vị trí; `*` trong ngoặc kép thì có câu nhắc
- [ ] `earliest`, `latest` trong câu của luật bị từ chối: cửa sổ do luật khai
- [ ] Phép so chưa đẩy xuống kho thì Go xét, và chạm trần 1.000.000 dòng thì theo ADR-0036 mục 3: số là lỗi, danh sách là cờ
- [ ] `FuzzCompile` có đủ phép so mới; câu cũ của giai đoạn 1 biên dịch ra đúng kế hoạch cũ
