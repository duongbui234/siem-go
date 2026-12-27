# 41: Xác nhận chỗ bản lưu bị phá

**Status:** done
**Loại:** fix
**Khu vực:** archive, siemctl
**Thiết kế:** mục 3.12 của [LLD 05](../../../docs/thiet-ke/05-doi-soat-va-ban-luu.md), [ADR-0045](../../../docs/adr/0045-xac-nhan-da-xem-ban-luu-bi-pha.md)
**Bài học:** `docs/bai-hoc/giai-doan-2/41-mang-qua-unnest.md`

**What to build:** Trả TD-44 (ddevtk duyệt ngày 27/12/2026). Có người phá bản lưu thì người vận hành xem, gõ `siemctl archive ack`, và sự cố đóng. Lần phá sau, kể cả trên đúng tệp đó, mở một sự cố mới và có tin mới.

**Blocked by:** 18 (Soát bản lưu); 27 (Sự cố ở một chỗ)

**Kiểm nhanh:** `go test -race -tags integration -run ArchiveAck ./internal/archive ./internal/siemctl`

- [x] `TestArchiveAck_NewDamageReopens_T34`: tám kiểu phá nối nhau, kiểu nào cũng mở sự cố và đóng sau khi xác nhận
- [x] `TestArchiveAck_AppCannotAck_T46`: tài khoản của `jobs` không tự nói "đã xem" được
- [x] `TestArchiveAck_OnlyWhatWasShown`: chỗ được ghi trong lúc đang đọc danh sách thì không bị đóng theo
- [x] Xác nhận xong thì soát lại ngay; `jobs` không chạy thì nói rõ
- [x] TD-44 đóng

## Comments

**27/12/2026, Claude:** xong trên SeaweedFS, chưa chạy trên Backblaze.

- Lộ ra khi viết: bản kê mất được nêu dưới tên **tệp**, và tệp đã mất thì không xét tới bản kê. Giữ vậy thì xác nhận chỗ này giấu chỗ kia. Giờ là hai chỗ riêng.
- Thử phá chín chỗ. Một chỗ sống sót lúc đầu (không xoá dòng đã hết lệch), nên thêm `TestArchiveAck_SettledDamageCloses`.
