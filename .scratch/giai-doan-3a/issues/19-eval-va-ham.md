# 19: `eval` và các hàm

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** query
**Thiết kế:** mục 3A.4 (ngôn ngữ) của [kế hoạch 3A](../../../docs/ke-hoach/giai-doan-3a.md), [ADR-0033](../../../docs/adr/0033-lenh-va-ham-cua-ngon-ngu-truy-van.md) mục Hàm. [LLD 08](../../../docs/thiet-ke/08-tim-kiem.md) mục 3.6
**Bài học:** `docs/bai-hoc/giai-doan-3a/19-bang-ham.md`, bảng hàm có kiểu tham số, kiểm lúc biên dịch thay vì lúc chạy; giá trị thiếu khác giá trị rỗng; test đọc tài liệu để so với mã

**What to build:** `eval cty=lower(…)`, `where is_private_ip(…)`, và mọi hàm điều kiện, chữ, bảo mật, thời gian, số của ADR-0033. Có một trang tra cứu lệnh và hàm.

**Blocked by:** 18 (phép so)

**Kiểm nhanh:** `siemctl query '* | eval gio=hour(time) | where is_private_ip(src_endpoint.ip) | stats count() by gio'`

- [ ] Mỗi hàm một bảng ca, gồm tham số thiếu, sai kiểu, quá dài; sai số tham số hay sai kiểu là lỗi biên dịch kèm vị trí
- [ ] `TestQueryDocs_MatchCode`: danh sách lệnh và hàm trong tài liệu bằng danh sách trong mã
- [ ] Đổi số không được thì ra rỗng, không ra 0; chỉ số mảng từ 0; `date_diff(đơn vị, từ, đến)`
- [ ] `hour`, `weekday`, `strftime` theo múi giờ của bản cài (ADR-0048), có ca ngày đổi giờ mùa hè
- [ ] Hàm sinh ra chữ dài (`replace`, `concat`, `regex_replace`, `base64_decode`) có trần, chạm trần thì có cờ (INV-10)
- [ ] `FuzzEval`: không panic với byte bất kỳ
