# 20: Tám lệnh trên từng dòng

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** query, search
**Thiết kế:** mục 3A.4 (ngôn ngữ) của [kế hoạch 3A](../../../docs/ke-hoach/giai-doan-3a.md); ca nano số 10. [LLD 08](../../../docs/thiet-ke/08-tim-kiem.md) mục 3.7
**Bài học:** `docs/bai-hoc/giai-doan-3a/20-container-heap.md`, `container/heap` giữ K dòng đầu mà không giữ cả tập; dòng đi qua chuỗi lệnh như `iter.Seq`

**What to build:** `table`, `fields`, `rename`, `rex`, `sort`, `head`, `tail`, `dedup`, tính bằng Go, nối nhau tối đa 25 lệnh.

**Blocked by:** 19 (`eval` và hàm)

**Kiểm nhanh:** `siemctl query '* | rex field=raw_data "port (?P<cong>\d+)" | dedup cong | sort -time | head 5 | table time, cong'`

- [ ] `TestSearch_SortHeadWholeRange_Nano10`: dòng lớn nhất nằm ở khối đọc cuối vẫn ra đầu
- [ ] Hai dòng cùng khoá sắp xếp thì phân thắng bằng `event_id`; chạy lại ra cùng thứ tự
- [ ] `sort` quá 10.000 dòng thì có cờ, và những dòng trả ra vẫn đúng là đầu bảng
- [ ] Lệnh lạ, tham số lạ, lệnh thứ 26 là lỗi biên dịch; lệnh có ở Splunk mà ta không có thì lỗi chỉ cách viết thay
- [ ] Trường đã bị `fields` bỏ mà lệnh sau nhắc tới là lỗi, không phải cột rỗng
- [ ] `FuzzCompile` thêm tám lệnh; benchmark một triệu dòng qua `rex`, `sort`, `head`
