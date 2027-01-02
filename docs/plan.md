# Kế hoạch siem-go

**Trạng thái:** Hướng đi và phạm vi đã duyệt (ddevtk, 23/12/2026). Chi tiết từng giai đoạn ở [ke-hoach/](ke-hoach/README.md), chốt dần qua từng lần grill.

**Thay đổi 02/01/2027 (4):** LLD đợt 1 của 3C xong, ba tệp [15](thiet-ke/15-nhieu-ban-va-can-bang-tai.md), [15b](thiet-ke/15b-nhip-song-va-han-muc.md), [15c](thiet-ke/15c-dia-chi-nguoi-gui-va-cach-tat.md), kèm [số đo 13 tiến trình thật](nghien-cuu/2027-01-02-do-lab-nhieu-ban.md): cao nhất 4,0 GiB cùng ba kho ở 1.000 EPS. Việc kế: ticket 02, 03, 04, 07, làm song song.

**Thay đổi 02/01/2027 (3):** ddevtk duyệt ADR-0068 và 0069; [spec và 27 ticket của 3C](../.scratch/giai-doan-3c/spec.md) đã viết, hai đợt. Việc kế: ticket 01 (LLD 15).

**Thay đổi 02/01/2027 (2):** grill 3C xong hai vòng, [kết quả ở mục 9 của kế hoạch 3C](ke-hoach/giai-doan-3c.md#9-câu-cần-chốt-khi-grill). Viết mã 3C ngay trong khi bài thoát của 2, 3A, 3B còn chờ; `v0.3.0` chỉ gắn khi các bài đó đạt. Việc kế: ddevtk duyệt [ADR-0068 và 0069](adr/README.md), rồi spec và mọi ticket của 3C.

**Thay đổi 02/01/2027:** bản cài hằng ngày đã được `siemctl` tiếp quản và chạy `v0.1.0-289-g33238fe`, tức là có mã của mọi đợt 3A và 3B ([ticket 48](../.scratch/giai-doan-3b/issues/48-nang-cap.md)). Bước `make single-upgrade` trong các ticket bật đợt vì thế **đã xong, không gõ nữa**; từ nay nâng cấp bằng `siemctl upgrade` ([tiep-quan.md](van-hanh/tiep-quan.md) mục 5). Các bước còn lại của những ticket đó vẫn chờ ddevtk.

**Thay đổi 01/01/2027:** mã của 3B đã vào `main` đủ bốn đợt; ddevtk duyệt [ADR-0061 tới 0066](adr/README.md) ngày 31/12/2026. Chưa bật đợt nào trên bản cài hằng ngày, và tính năng của các đợt cuối chưa được dùng thử trên một bản cài đang chạy. Còn việc xoá ba script cài cũ ([ticket 48](../.scratch/giai-doan-3b/issues/48-nang-cap.md), chờ tiếp quản bản đang giữ log).

**Thay đổi 30/12/2026 (3):** [ticket 31](../.scratch/giai-doan-3b/issues/31-lookup-xuong-kho.md) (`lookup` chạy trong ClickHouse) và [ticket 07](../.scratch/giai-doan-3b/issues/07-doc-duoc-chua-co-lop.md) (dòng đọc được mà chưa có lớp) đã vào `main`. Đợt A còn 24, bật trên bản cài hằng ngày; ticket 32 cần ddevtk chốt [ADR-0054](adr/0054-jobs-xoa-dong-bang-tra-da-bo.md) trước.

**Thay đổi 30/12/2026 (2):** mã đợt A và phần đầu đợt B của 3B đã vào `main`: ticket 01 tới 06, 08, 09, 11 tới 23, 25 tới 27, 29, 30 và 35; [ticket 28](../.scratch/giai-doan-3b/issues/28-matcher-ngat-luat-hong.md) còn một phép đo. Đợt A còn 07, rồi 24 bật trên bản cài hằng ngày. ddevtk đã duyệt [ADR-0050 tới 0053](adr/README.md) cùng ngày; việc kế: ticket 07 và 31.

**Thay đổi 30/12/2026:** grill 3B xong, [kết quả ở mục 9 của kế hoạch 3B](ke-hoach/giai-doan-3b.md#9-câu-cần-chốt-khi-grill): theo cả 12 đề nghị. ddevtk chọn viết 3B trong khi các bài thử của 3A để làm sau. Việc kế: [spec và 52 ticket của 3B](../.scratch/giai-doan-3b/spec.md), rồi LLD của đợt A.

**Thay đổi 27/12/2026 (4):** ddevtk đồng ý sẵn với LLD do Claude viết, và muốn spec cùng ticket viết một lượt cho cả giai đoạn (mục 2). LLD 07 đã duyệt; [spec và 62 ticket](../.scratch/giai-doan-3a/spec.md) phủ cả 3A. Việc kế: ticket 01.

**Thay đổi 27/12/2026 (3):** bản nháp [LLD 07](thiet-ke/07-nguoi-dung-va-web.md) và [11 ticket](../.scratch/giai-doan-3a/spec.md) cho đợt 1 của 3A, chờ ddevtk duyệt.

**Thay đổi 27/12/2026 (2):** grill 3A xong hai vòng, [kết quả ở mục 9 của kế hoạch 3A](ke-hoach/giai-doan-3a.md#9-câu-cần-chốt-khi-grill); duyệt ADR-0046 đến 0048. Việc kế: LLD và ticket của đợt 1.

**Thay đổi 27/12/2026:** soát lại kế hoạch 3A theo mã giai đoạn 2, thêm hai câu grill (G3A-14, G3A-15) và lát 3A.4e. Không cần dọn đĩa trước 3A nữa: 86 triệu sự kiện khoảng 9 GB.

**Thay đổi 23/12/2026 (2):** ddevtk duyệt và xin kế hoạch chi tiết cho mọi giai đoạn trước khi grill. Khối việc, bài thử để thoát, khái niệm Go và câu được phép nói của mỗi giai đoạn chuyển sang tệp riêng trong [ke-hoach/](ke-hoach/README.md); mã khối (0.1, 3B.4…) giữ nguyên.

**Thay đổi 23/12/2026:** ddevtk chốt hạ tầng là một máy hiện có, và tính năng dùng hằng ngày phải đủ như nano bản mở. Vì vậy: thêm khối 3B (luật, parser, GeoIP, IP xấu, dashboard đi kèm); phần dùng hằng ngày đi trước phần nhân bản; giai đoạn 5 và 6 làm trọn trên một máy; việc cắt máy thật và đo 99,9% thành giai đoạn 7, sau 1.0. Cùng ngày, sau khi đọc hết tài liệu nano: thêm ADR-0033 đến 0035, các khối 3B.10, 6.2, 6.10, 6.11, và [24 ca thử lấy từ lỗi nano đã gặp](nghien-cuu/2026-12-23-nano-tai-lieu-chinh-thuc.md#4-ca-thử-lấy-từ-lỗi-của-nano). Ticket của khối nào phải có ca thử của khối đó.

Đích là một SIEM cài xong là dùng được, thiết kế để chạy trên ba máy và mất một máy vẫn không mất log đã nhận ([ADR-0020](adr/0020-san-pham-ha-mot-to-chuc.md)). Mọi thứ tới bản 1.0 làm và thử trên một máy của ddevtk. Claude viết mã, ddevtk đọc, chạy thử và duyệt. Mỗi ticket có mã kèm một bài học Go.

**Đang ở:** [giai đoạn 1](ke-hoach/giai-doan-1.md) xong ngày 25/12/2026: đủ 31 ticket, chín bài thoát đạt ([kết quả](../.scratch/giai-doan-1/spec.md#kết-quả-thoát)); đã gắn tag `v0.1.0`. [Giai đoạn 2](ke-hoach/giai-doan-2.md) grill xong cùng ngày; [LLD 05](thiet-ke/05-doi-soat-va-ban-luu.md) cho nửa đầu và cách chia 23 ticket đã duyệt; mã của nửa đầu xong ngày 25/12/2026, [Backblaze thật đã thử](nghien-cuu/2026-12-26-thu-backblaze.md) ngày 26/12/2026 và đạt; bản cài hằng ngày đã gửi bản lưu và bản sao lưu ra đó, lượt khôi phục tự động đầu tiên đã đạt ngày 27/12/2026 ([kết quả tới giờ](../.scratch/giai-doan-2/spec.md#kết-quả-thoát)). [LLD 06](thiet-ke/06-bao-dong-va-thong-bao.md) cho nửa sau đã duyệt ngày 26/12/2026; đang viết mã theo 14 ticket, số 27 tới 40. [Giai đoạn 3A](ke-hoach/giai-doan-3a.md) grill xong ngày 27/12/2026, đủ [62 ticket](../.scratch/giai-doan-3a/spec.md). Mã của đợt 1 (ticket 01 tới 10: người dùng, quyền, kiểm toán, web cảnh báo) xong ngày 28/12/2026; [ticket 11](../.scratch/giai-doan-3a/issues/11-bat-ban-hang-ngay.md) bật nó trên bản cài hằng ngày còn chờ ddevtk. Mã của đợt 2 (ticket 12 tới 25: khoá API, tìm kiếm chạy nền, ngôn ngữ truy vấn, đẩy xuống ClickHouse) xong cùng ngày; [đo NFR-21](nghien-cuu/2026-12-28-do-tim-kiem.md) ra p95 3,30 s, **chưa đạt** mức dưới 3 s, chờ ddevtk chọn cách đi tiếp; [ticket 26](../.scratch/giai-doan-3a/issues/26-bat-dot-2.md) bật trên bản cài hằng ngày còn chờ ddevtk. Mã của đợt 3 (ticket 27 tới 44: luật theo cửa sổ, ngoại lệ, các trang còn lại) và của đợt 4 (ticket 47 tới 60: mã hai lớp, tài khoản khẩn cấp, OIDC, chứng chỉ, HEC, OTLP, syslog UDP, bốn collector, bản sao kiểm toán) xong ngày 29/12/2026; [ticket 46](../.scratch/giai-doan-3a/issues/46-lld-10-mo-ra-may-khac.md) còn một phép thử (rsyslog gặp 413). Việc kế đều cần ddevtk: bật từng đợt trên bản cài hằng ngày (ticket 11, 26, [45](../.scratch/giai-doan-3a/issues/45-bat-dot-3.md), [61](../.scratch/giai-doan-3a/issues/61-bat-dot-4.md)) rồi [bài thoát 3A](../.scratch/giai-doan-3a/issues/62-thoat-3a.md). [Giai đoạn 0](ke-hoach/giai-doan-0.md) xong ngày 24/12/2026: đủ 24 ticket, bảy bài thoát đạt ([kết quả](../.scratch/giai-doan-0/spec.md#kết-quả-thoát)). [Giai đoạn 3B](ke-hoach/giai-doan-3b.md): mã xong ngày 01/01/2027, trừ việc xoá ba script cài cũ. Bản đang giữ log đã tiếp quản ngày 02/01/2027, nên việc xoá ba script đó không còn chờ gì ([ticket 48](../.scratch/giai-doan-3b/issues/48-nang-cap.md)). Các việc khác đều cần ddevtk: dùng thử và soát từng đợt ([24](../.scratch/giai-doan-3b/issues/24-bat-dot-a.md), [37](../.scratch/giai-doan-3b/issues/37-bat-dot-b.md), [51](../.scratch/giai-doan-3b/issues/51-bat-dot-c.md), [60](../.scratch/giai-doan-3b/issues/60-bat-dot-d.md)), rồi [bài thoát 3B](../.scratch/giai-doan-3b/issues/61-thoat-3b.md). 15 ticket của [lát cắt 1 cũ](../.scratch/lat-cat-1/spec.md) đã ngừng.

## 1. Đích

Ba điều phải cùng đúng thì mới gọi là 1.0:

1. **Đủ việc.** Mọi dòng trong bảng "phải có ở 1.0" của [ADR-0020](adr/0020-san-pham-ha-mot-to-chuc.md) chạy được: log vào, làm giàu, tìm, phát hiện, cảnh báo, xử lý, báo cáo, lưu giữ. Bảng "so với nano bản mở" trong ADR đó không có dòng nào tụt lại so với điều đã hứa.
2. **Chịu được mất một tiến trình.** Đã giết thật từng tiến trình của mọi hệ khi đang có tải, trên một máy, và số sự kiện mất bằng 0.
3. **Dùng thật 30 ngày.** Chạy với log thật do ddevtk chọn, và có ít nhất một người ngoài dự án tự cài và dùng.

Chịu được mất **một máy** và "sẵn sàng 99,9%" không thuộc 1.0; chúng là giai đoạn 7, làm khi có ba máy.

Và một điều cho riêng dự án này: ddevtk giải thích được từng phần đang làm gì và vì sao.

## 2. Nhịp làm việc

1. **Grill.** ddevtk hỏi vặn kế hoạch của **một** giai đoạn, chốt từng câu ở mục 9 của tệp đó. Chưa chốt xong thì chưa viết gì khác.
2. **Thiết kế.** Từ điều đã chốt, Claude viết spec và mọi ticket của giai đoạn trong `.scratch/`, một lượt. LLD trong `docs/thiet-ke/` viết ngay trước đợt dùng nó, và ddevtk đồng ý sẵn ([quy trình mục 2.4](quy-trinh-ky-thuat.md#24-lld)). Cần ADR hay phải chọn cách yếu hơn thì hỏi riêng.
3. **Ticket.** Mỗi ticket là một lát nhỏ chạy được. Mã, test, sửa LLD (nếu khác) và bài học nằm trong cùng commit.
4. **Đọc.** ddevtk đọc bài học, chạy phần "Thử phá", hỏi lại chỗ chưa rõ.
5. **Thoát giai đoạn.** Chạy đủ bài thử để thoát, ghi kết quả vào spec, cập nhật "Đang ở" và câu "được phép nói" trong README. Rồi grill giai đoạn kế, sau khi sửa kế hoạch của nó theo điều vừa học.

Ba quy tắc rút từ lần thiết kế hỏng ngày 22/12/2026:

- Chọn cách nào **yếu đi** về HA, độ bền hay một phần thường có của SIEM thì phải nói riêng ra, kèm cái mất. Không gộp vào "duyệt hết".
- LLD và ticket của giai đoạn sau chỉ viết khi giai đoạn trước gần xong. Kế hoạch trong `ke-hoach/` là khối việc và câu cần chốt, không phải ticket.
- Không xoá phần đang chạy và có test trước khi phần thay nó chạy được.

## 3. Tài liệu

| Tài liệu | Trả lời |
|---|---|
| [ke-hoach/](ke-hoach/README.md) | Từng giai đoạn: khối việc, thứ tự, bài thử để thoát, câu cần chốt; hợp đồng dùng chung |
| [kien-truc.md](kien-truc.md) | Hình dạng chung, bất biến, khi một phần chết, cỡ máy |
| [mo-hinh-de-doa.md](mo-hinh-de-doa.md) | Ai có thể làm gì xấu, chặn ở đâu |
| [adr/](adr/README.md) | Vì sao chọn thế này mà không phải thế kia |
| [thiet-ke/](thiet-ke/) | LLD của từng giai đoạn |
| [bai-hoc/](bai-hoc/README.md) | Bài học theo ticket |
| [quy-tac-code.md](quy-tac-code.md), [quy-trinh-ky-thuat.md](quy-trinh-ky-thuat.md) | Viết mã thế nào, làm việc thế nào |
| [no-ky-thuat.md](no-ky-thuat.md) | Chỗ cố ý làm tạm |

[`van-hanh/`](van-hanh/) giữ runbook, bắt đầu từ [Keeper mất dữ liệu](van-hanh/keeper-mat-du-lieu.md); từ giai đoạn 4 thêm biên bản diễn tập.

## 4. Các bước

Tài liệu cũ gọi là "bước 0–11"; từ 22/12/2026 là "giai đoạn 0–6" và hai bộ số **không** khớp nhau. Gặp "bước N" ở tài liệu cũ thì hiểu là kế hoạch đã bỏ.

| Giai đoạn | Một câu | Chạy ở đâu | Tag |
|---|---|---|---|
| [0](ke-hoach/giai-doan-0.md) | Chốt những thứ sửa sau là phải viết lại dữ liệu | Máy hiện có | |
| [1](ke-hoach/giai-doan-1.md) | Một dòng log đi hết đường, ra đúng một cảnh báo | Máy hiện có | `v0.1.0` |
| [2](ke-hoach/giai-doan-2.md) | Tự biết mình thiếu gì, và khôi phục được | Máy hiện có, thêm một chỗ lưu ngoài máy | `v0.2.0` |
| [3A](ke-hoach/giai-doan-3a.md) | Con người dùng được: web, người dùng và quyền, tìm kiếm, vòng đời luật | Máy hiện có | |
| [3B](ke-hoach/giai-doan-3b.md) | Nội dung đi kèm: luật, parser, GeoIP, IP xấu, dashboard; cài bằng một lệnh | Máy hiện có | |
| [3C](ke-hoach/giai-doan-3c.md) | Phần Go chạy nhiều bản | Máy hiện có | `v0.3.0` |
| [4](ke-hoach/giai-doan-4.md) | Kafka, ClickHouse, PostgreSQL chạy nhiều bản | Máy hiện có, từng hệ một, phá ban đêm | `v0.4.0` |
| [5](ke-hoach/giai-doan-5.md) | Cài được, khoá kín, biết giới hạn | Máy hiện có | `v0.5.0` |
| [6](ke-hoach/giai-doan-6.md) | Đủ việc, có chữ ký, có người dùng thật | Máy hiện có | `v1.0.0` |
| [7](ke-hoach/giai-doan-7.md) | Ba máy thật, khi cần chữ "HA" | Ba máy ảo thuê | `v1.1.0` |

Giai đoạn 0–2 cho phần lớn độ tin cậy. Giai đoạn 3 là lúc nó thành thứ người ta muốn mở lên mỗi sáng: **xong 3B là có bản tự cài dùng hằng ngày được trên máy này**. 3C và giai đoạn 4 làm nó khó chết hơn, không thêm tính năng; giai đoạn 4 là chỗ gánh vận hành tăng vọt.

### Sau đó

Theo thứ tự hữu ích, chưa có thiết kế: trợ lý AI trong web, chạy được với mô hình cục bộ (ràng buộc ở ADR-0035); sổ tay điều tra và playbook dạng danh sách việc; săn tìm theo giả thuyết, không cần AI; tự động hoá nhỏ có bước duyệt; tin tình báo qua STIX/TAXII; thêm connector; gói nội dung có chữ ký ([ADR-0008](adr/0008-goi-noi-dung-co-chu-ky.md)); luật so với mức nền; nối nhiều bản cài.

### Nhánh học

WAL và kho cột tự viết, ở thư mục `hoc/` với `go.mod` riêng ([ADR-0031](adr/0031-kho-clickhouse-va-nhanh-hoc.md)). Bắt đầu lúc nào cũng được từ sau giai đoạn 1, không chặn và không tính vào tiêu chí thoát nào.

| Bài | Dạy | Xong khi |
|---|---|---|
| WAL nhỏ | `os.File.Sync`, `encoding/binary`, `hash/crc32`, gom fsync bằng channel | Cắt điện ở 100 điểm ngẫu nhiên, đọc lại đúng phần đã hứa |
| Kho cột thu nhỏ | `io.ReaderAt`, mã hoá cột, `container/heap`, `sync.Pool`, `pprof` | Cùng bộ câu hỏi, cùng kết quả với ClickHouse trên 10 triệu dòng |

## 5. Phụ thuộc giữa các giai đoạn

```mermaid
flowchart LR
  G0[0 Hợp đồng dữ liệu] --> G1[1 Lát cắt dọc]
  G1 --> G2[2 Khôi phục, đo]
  G1 --> G3A[3A Màn hình, con người]
  G2 --> G3A
  G3A --> G3B[3B Nội dung đi kèm]
  G2 --> G3C[3C Nhân bản phần Go]
  G3B --> G3C
  G3C --> G4[4 Nhân bản phần giữ trạng thái]
  G4 --> G5[5 Cài, khoá kín, thử tải]
  G5 --> G6[6 Bản 1.0]
  G6 -.-> G7[7 Ba máy thật]
  G1 -.-> H[Nhánh học]
```

3A chỉ thật sự cần giai đoạn 1, nên muốn thấy web sớm thì làm 3A trước giai đoạn 2 cũng được. Cái giá: có giao diện đẹp trên một hệ chưa biết tự báo khi nó hỏng. Thứ tự đề nghị là 2 trước.

Giai đoạn 4 phải sau giai đoạn 2: nhân bản kho mà chưa có đối soát thì không biết nhân bản có làm mất gì không.

**Rủi ro lớn nhất của kế hoạch này là phạm vi.** Giai đoạn 3 giờ là giai đoạn lớn nhất. Hai điểm dừng tự nhiên: sau giai đoạn 2 là một bản nhận và giữ log bền, có luật, chưa có web; sau 3B là một SIEM tự cài, dùng được hằng ngày trên một máy, chưa có nhiều bản.

## 6. Việc xong khi

Một ticket xong khi:

- `make check` xanh; phần chạm Kafka, kho hay PostgreSQL thì `make test-integration` cũng xanh.
- Có test cho đường bình thường và ít nhất một điểm hỏng, ghi mã `INV-xx`, `T-xx` trong tên khi test bảo vệ chúng.
- Mọi hàm có comment đầy đủ (`quy-tac-code.md` mục 7).
- LLD, bảng gói ở [kien-truc.md mục 3](kien-truc.md#3-target-và-gói) và sơ đồ khớp mã.
- Bài học đi kèm nằm trong cùng commit.
- Nợ mới đã vào sổ; chạm biên tin cậy thì mô hình đe doạ đã cập nhật.
- Từ giai đoạn 3: bản cũ và bản mới chạy lẫn được trong lúc thay.

Một giai đoạn xong khi mọi bài thử để thoát đạt và kết quả đã ghi vào spec, kể cả lần thất bại.

## 7. Cổng của lab

Lệch khỏi mặc định để không đụng dự án khác trên cùng máy. Mọi cổng chỉ nghe trên 127.0.0.1.

| Dịch vụ | Cổng |
|---|---|
| `ingest` HTTP | 8444 |
| `api` REST và web | 8086 |
| Cổng quản trị (`/healthz`, `/readyz`, `/metrics`) | 9464 |
| syslog TLS | 6514 |
| syslog UDP, TCP (giai đoạn 3) | 5514 |
| Kafka, ba broker | 19092, 29092, 39092 |
| ClickHouse HTTP, native | 8124, 19001 |
| PostgreSQL | 5433 |
| Kho đối tượng S3 (giai đoạn 2) | 8334 |
| Prometheus | 9091 |
| Grafana | 3001 |
| Dex, nhà cung cấp OIDC để thử (giai đoạn 3) | 5558 |

Kiểu một máy (`deploy/single`, giai đoạn 2) chạy cạnh lab nên dùng cổng khác, cũng chỉ trên 127.0.0.1: `ingest` 8445, syslog TLS 6515, `api` 8087, quản trị 9465, PostgreSQL 5434, ClickHouse 8125 và 19002. Kafka của nó không mở cổng nào ra ngoài mạng Compose; mạng đó dùng dải 10.91.84.0/24. Bài thử `make single-check` cộng 10000 vào mỗi cổng và dùng dải 10.91.85.0/24; `make single-daily-check` cộng 20000 và dùng 10.91.86.0/24. Bài diễn tập báo động (`make alarm-drill`) dựng thêm hai container tạm trên lab: ClickHouse ở 8135 và 19012, PostgreSQL ở 5444.

Lab nhiều bản (`make lab-multi-up`, giai đoạn 3C) không mở cổng nào ra máy: 13 tiến trình và máy cân bằng tải nằm trong mạng cầu nối riêng 172.31.86.0/24, bảng địa chỉ ở [LLD 15](thiet-ke/15-nhieu-ban-va-can-bang-tai.md) mục 3.1.

Ba cỡ lab, và vì sao phải dọn đĩa trước khi dựng cỡ thứ hai: [ADR-0030](adr/0030-ba-mien-loi-hai-kieu-cai.md).

## 8. Thư viện

Mặc định dùng thư viện chuẩn. Thêm thư viện mới thì ghi lý do trong commit; thứ dạy được Go thì tự viết.

| Việc | Dùng |
|---|---|
| HTTP, JSON, log, test | `net/http`, `encoding/json`, `log/slog`, `testing` |
| So sánh trong test | `go-cmp` |
| Kafka | `franz-go`, chỉ trong `platform/kafkax` |
| Hợp đồng giữa các target | `google.golang.org/protobuf`, sinh bằng `buf` |
| ClickHouse | `clickhouse-go/v2`, chỉ trong `storage/chquery` |
| PostgreSQL, migration | `pgx/v5`, `goose` |
| Cấu hình, YAML | `koanf`, `go.yaml.in/yaml/v3` |
| Metric | `prometheus/client_golang` |
| Đồng thời | `sync`, `golang.org/x/sync` |
| Mã hoá bản lưu (giai đoạn 2) | `filippo.io/age` |
| Kho đối tượng S3 (giai đoạn 2) | `minio-go/v7`, chỉ trong `platform/s3x` |
| Gõ khoá không hiện chữ (giai đoạn 2) | `golang.org/x/term` |
| OIDC (giai đoạn 3) | `go-oidc`, `golang.org/x/oauth2` |
| Mã QR cho trang đăng ký mã hai lớp (giai đoạn 3) | `rsc.io/qr`, chỉ trong `web` |

Tự viết, không dùng thư viện: parser ngôn ngữ truy vấn, bộ khớp luật, bộ lập lịch và quyền chạy, bản chụp, đối soát, bộ gom lô, PROXY protocol, bộ đọc MMDB, bộ dịch Sigma, bộ chạy parser khai báo, hình SVG, bộ phá và bộ kiểm lịch sử.

**Không tự viết**, vì sai là lộ dữ liệu: mật mã, TLS, giao thức OIDC. Không tự viết, vì là dự án nhiều năm: nhật ký có nhân bản, kho cột cho sản phẩm.

## 9. Việc còn mở

Việc còn mở của từng giai đoạn nằm ở mục 8 và mục 9 của tệp giai đoạn đó. Bốn việc cần ddevtk lo sớm vì không làm trong một buổi được:

| Việc | Cần trước |
|---|---|
| Mở tài khoản kho đối tượng thuê, dự kiến Backblaze B2 (G2-1); tài khoản Healthchecks.io (G2-9); một bot Telegram và mật khẩu ứng dụng của hộp thư (G2-7) | Giai đoạn 2 |
| Giữ đĩa trống: còn 59 GB ngày 27/12/2026. Bài tìm trên 86 triệu sự kiện cần khoảng 9 GB (G3A-10); lab đủ bản sao cần nhiều hơn | Giai đoạn 4 |
| Một máy Windows để lấy sự kiện thật (G3B-3) | Giai đoạn 3B |
| Một người chưa từng cài (G5-10), một người ngoài dùng hai tuần (G6-1), một người xem bảo mật (G6-2) | Giai đoạn 5, 6 |
