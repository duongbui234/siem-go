# 54: Cửa HTTP nhận thân nén

**Status:** done
**Loại:** feat
**Khu vực:** ingest
**Thiết kế:** mục 3A.7 (chung cho HTTP), 6 của [kế hoạch 3A](../../../docs/ke-hoach/giai-doan-3a.md); T-23, [ADR-0029](../../../docs/adr/0029-can-bang-tai-va-san-sang.md). Chi tiết: [LLD 10](../../../docs/thiet-ke/10-dang-nhap-va-cua-nhan.md) mục 3.8
**Bài học:** `docs/bai-hoc/giai-doan-3a/54-tran-cong-mot.md`, `io.LimitReader` với mẹo "trần cộng một"; giữ chỗ trong một ngân sách RAM chung trước khi giải nén

**What to build:** `curl --data-binary @lo.gz -H "Content-Encoding: gzip"` vào được `/ingest`. Một tệp nén độc không làm cạn RAM. Đường đi từ thân HTTP tới Kafka tách thành một lõi mà HEC và OTLP dùng chung.

**Blocked by:** 46 (LLD 10)

**Kiểm nhanh:** gửi cùng một lô, nén và không nén, cùng `Idempotency-Key`: kho có một bản

- [x] `TestGzip_Bomb_T23`: vài MB bung ra 4 GB (DEFLATE nén tối đa khoảng 1.032 lần); RAM tăng không quá trần, trả 413
- [x] Lô thứ 17 cùng lúc giải nén nhận 503 kèm `Retry-After`; giải xong thì trả chỗ thừa ngay (thực tế lô thứ 16 đã nhận 503, vì thân nén cũng tính vào 64 MiB; `TestGzip_SeventeenthWaits_INV10`)
- [x] Kiểu nén khác vẫn 415; gzip cụt hay hỏng là 400, không bản ghi nào vào Kafka
- [x] `BenchmarkIngest` của thân không nén không chậm đi (đo xen kẽ, máy đang có tải: lô 1.000 dòng +2,2%, tứ phân vị −3,3%..+4,9%, trong biên nhiễu; yêu cầu 1 dòng +4,7%, khoảng 0,4 µs, thêm 2 cấp phát cố định mỗi yêu cầu; B/op lô 1.000 dòng không đổi)
- [x] Lõi chung giữ đúng thứ tự cũ: chỉ trả 200 sau khi Kafka xác nhận (INV-01) (các test `TestIngest_*` cũ và test tích hợp của `ingest` xanh, không sửa kỳ vọng nào ngoài ca gzip)
