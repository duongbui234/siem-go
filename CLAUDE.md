# siem-go: hướng dẫn cho Claude

siem-go là một SIEM viết bằng Go: nhận log, chuẩn hoá về OCSF, lưu, tìm kiếm, chạy luật, quản lý cảnh báo. Đích là một **sản phẩm SIEM hoàn chỉnh, có HA và cân bằng tải**, mỗi bản cài phục vụ **một** tổ chức, Kafka là điểm bền (ddevtk chốt ngày 22/12/2026). ddevtk học Go qua dự án này, nhưng "để học Go" **không bao giờ** là lý do bỏ HA, độ bền hay một phần thường có của SIEM. Claude viết hết mã; ddevtk đọc, chạy thử và duyệt.

ddevtk chốt thêm ngày 23/12/2026: làm và thử trên **một máy** hiện có, nhưng tính năng dùng hằng ngày (GeoIP, IP xấu, dashboard, kho luật đi kèm) phải đủ như nano bản mở. Cách hiểu đã duyệt ở ADR-0020: thiết kế vẫn sẵn cho ba máy, còn bài cắt máy thật dời sang giai đoạn 7, sau 1.0.

Chọn cách nào yếu hơn về HA, độ bền hay tính năng thì nói riêng ra, kèm cái mất, trước khi xin duyệt.

## Nguồn sự thật

- Làm gì, theo thứ tự nào, đang ở bước nào: `docs/plan.md`. Đọc trước khi nhận việc.
- Khối việc, bài thử để thoát và câu cần chốt của từng giai đoạn, hợp đồng dùng chung: `docs/ke-hoach/`. Giai đoạn nào chưa grill xong thì chưa viết LLD, ticket hay mã cho nó.
- Hình dạng chung, bất biến `INV-xx`, bảng gói: `docs/kien-truc.md`.
- Chi tiết từng bước: `docs/thiet-ke/`. Vì sao chọn vậy: `docs/adr/`. Khác nhau thì ADR thắng.
- Việc cụ thể: `.scratch/`. `.scratch/lat-cat-1/` đã ngừng: **không làm** ticket nào ở đó, nhất là ticket 01 (gỡ Kafka).
- Comment trong mã còn nhắc "HLD", "LLD 06-x", tenant là của tài liệu cũ; cách đọc bản cũ ở `docs/kien-truc.md` mục 8. Sửa tệp nào thì sửa luôn comment của tệp đó.

## Giấy phép: không mở mã nguồn nano

nano là AGPL-3.0, siem-go là MIT. Không đọc, không chép mã nguồn nano, kể cả qua công cụ tìm kiếm. **Tài liệu công khai** ở nano.rs/docs thì được đọc (ddevtk, 23/12/2026), nhưng viết lại bằng lời của mình và không chép luật, parser, cấu hình mẫu ở đó. Dùng báo cáo có sẵn trước: `docs/nghien-cuu/2026-12-23-nano-tai-lieu-chinh-thuc.md` và `docs/nghien-cuu/2026-12-22-nano-dung-lai-bang-go.md`. Báo cáo thiếu thì tự thiết kế và ghi lý do.

## Thiết kế trước mã

- ddevtk quyết lúc **grill**. Grill xong thì Claude viết spec và **mọi** ticket của giai đoạn đó trong một lượt, không chia theo đợt (ddevtk, 27/12/2026).
- LLD vẫn có trước mã, viết ngay trước đợt dùng nó. LLD do Claude viết thì ddevtk đã đồng ý sẵn: đủ mười câu đầu của tiêu chí là làm, không chờ duyệt (ddevtk, 27/12/2026). Mã làm khác thiết kế thì sửa LLD trong cùng commit.
- Vẫn dừng lại hỏi riêng khi cần ADR, hoặc khi LLD phải chọn cách yếu hơn điều đã chốt lúc grill.
- Đổi hợp đồng (API, lược đồ, công thức định danh, cú pháp truy vấn, tệp luật), biên tin cậy hay chiều phụ thuộc giữa các gói thì cần ADR trước. ADR đã Chấp nhận không sửa nội dung; muốn đổi thì viết ADR mới "Thay thế ADR-xxxx".
- Nguồn của sự kiện luôn lấy từ danh tính kết nối (token, sau này là chứng chỉ), không bao giờ từ nội dung log.
- Trả 200 nghĩa là đã bền. Không có ngoại lệ.

## Mã định danh

Dùng chung trong tài liệu, ticket, test và commit: INV-xx (bất biến), NFR-xx (yêu cầu), T-xx (mối đe doạ), ADR-xxxx, TD-xx (nợ kỹ thuật, sổ ở `docs/no-ky-thuat.md`), F-xx (fitness check). Test bảo vệ mã nào thì ghi mã đó trong tên. Mã đã bỏ không dùng lại.

## Commit và duyệt

- Commit thẳng lên `main`: không nhánh, không PR. Push ngay sau mỗi commit đã xanh để CI chạy; CI đỏ thì sửa trước mọi việc khác. Có người thứ hai thì quay lại nhánh ngắn và PR (`docs/quy-trinh-ky-thuat.md` mục 3.4).
- Claude là tác giả, ddevtk là người duyệt duy nhất. Chỉ ghi "Chấp nhận (ddevtk, ngày)" khi ddevtk đã nói vậy.
- Commit theo Conventional Commits (`feat(ingest): ...`, `feat!:` khi phá tương thích). Xong ticket thì thân commit có dòng `Issue: .scratch/...`.
- Commit không có dòng `Co-Authored-By` hay dòng ghi công AI nào khác (ddevtk, 22/12/2026).
- Tag `vX.Y.0` khi một giai đoạn đạt tiêu chí thoát.
- README, tài liệu và commit chỉ nói sản phẩm làm được điều đã thử, theo bảng ở ADR-0030. Chưa cắt máy thật thì chưa dùng chữ "HA" như một điều đã có.

## Quy ước code

- **Mọi hàm đều có comment đầy đủ** (ddevtk, 22/12/2026), kể cả hàm riêng, hàm test và hàm trợ giúp. Comment tiếng Việt, đứng ngay trên hàm, nói: hàm làm gì và dùng ở bước nào của luồng; **vì sao** làm cách này; tham số, kết quả và lỗi trả về khi không hiển nhiên; có chặn, có dùng chung giữa nhiều goroutine được không. Đủ để ddevtk đọc hiểu hàm mà không cần mở hàm khác.
- **Viết như một principal engineer:** sửa đúng gốc vấn đề, giao diện nhỏ và khó dùng sai, xử lý rõ mọi đường lỗi và lúc tắt, nói ra đánh đổi và phương án đã loại ở chỗ quyết định, đo rồi mới tối ưu, không thêm lớp trừu tượng khi chưa cần.
- Test table-driven, `-race`, `testing/synctest` cho mã có thời gian, fuzz cho hàm đọc byte do người lạ gửi, benchmark ở đường nóng, tắt êm, mọi thao tác chặn select cùng `ctx.Done()`.
- Mặc định dùng thư viện chuẩn. Thứ dạy được Go thì tự viết (`docs/plan.md` mục 8).
- Không ghi bí mật hay nội dung log vào log của siem-go, ở mọi mức.
- Trước khi commit: `make check` phải xanh. Chi tiết ở `docs/quy-tac-code.md`.
- Hạ tầng lab dùng cổng lệch khỏi mặc định theo bảng trong `docs/plan.md` mục 7; máy có Elasticsearch của dự án khác ở 9200.

## Bài học

Mỗi ticket có mã đi kèm một bài trong `docs/bai-hoc/`, **trong cùng commit**, theo khuôn ở `docs/bai-hoc/README.md`. Bài giải thích mã thật của ticket đó và khái niệm Go mới, theo cách ở mục "Cách giải thích code" dưới đây. Đổi mã mà bài cũ đang giải thích thì sửa bài.

## Việc xong khi

`make check` xanh; có test cho đường bình thường và ít nhất một điểm hỏng; LLD, bảng gói và sơ đồ khớp mã; bài học đã viết; nợ mới đã vào sổ với mã TD-xx; chạm biên tin cậy thì cập nhật `docs/mo-hinh-de-doa.md`.

## Cách giải thích code

- Khi giải thích luồng xử lý hoặc dữ liệu thay đổi qua nhiều dòng, dùng một ví dụ đầu vào cụ thể và đặt comment ngay cạnh hoặc ngay sau từng dòng liên quan để cho thấy kết quả trung gian. Nêu rõ nhánh nào chạy, nhánh nào không; khi cần, giải thích thêm kết quả cuối cùng. Đây là cách trình bày trong câu trả lời và bài học, không bắt buộc thêm các comment đó vào code dự án.
- Khi giải thích một khái niệm Go mới, có thể so với TypeScript/NestJS.

## Ranh giới

- `notes/` là ghi chú riêng của ddevtk: chỉ đọc, không sửa nếu không được nhờ.
- `docs/hoc/` là tài liệu học cũ (lịch 30 ngày, bài theo ngày, câu hỏi phỏng vấn, Go cho người viết TS): chỉ để tham khảo. Bài học mới viết ở `docs/bai-hoc/`.
- `docs/nghien-cuu/` là báo cáo tại một thời điểm: không sửa lại cho khớp hiện tại.

## Agent skills

### Issue tracker

Spec và ticket là tệp markdown trong `.scratch/` (commit vào git), mỗi giai đoạn một thư mục. Xem `docs/agents/issue-tracker.md`.

### Triage labels

Năm vai trò mặc định, ghi ở dòng `Status:` của từng tệp. Xem `docs/agents/triage-labels.md`.

### Domain docs

Single-context: `GLOSSARY.md` và `docs/adr/` ở gốc repo. Xem `docs/agents/domain.md`.
