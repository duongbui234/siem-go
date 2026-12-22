# mini-siem: hướng dẫn cho Claude

mini-siem là sản phẩm SIEM đa tenant viết bằng Go: nhận log và sự kiện bảo mật của nhiều khách hàng, chuẩn hoá về OCSF, lưu ClickHouse, tra cứu, phát hiện và quản lý cảnh báo, vụ việc. Repo đã chuyển từ dự án học 30 ngày sang sản phẩm thật (ddevtk chốt ngày 11/12/2026); kế hoạch học cũ chỉ còn là tư liệu tham khảo.

## Nguồn sự thật

- Kế hoạch phase, tài liệu bắt buộc, nhịp làm việc: `docs/plan.md`. Đọc trước khi nhận việc để biết phase hiện tại và tiêu chí thoát của nó.
- Kiến trúc: bản định hướng kiến trúc enterprise (Claude Doc "mini-siem: định hướng kiến trúc enterprise") cho tới khi HLD và ADR nằm trong `docs/`. Khi hai nơi khác nhau, ADR trong `docs/adr/` thắng.
- Quy trình đầy đủ (vòng đời, DoD, quản lý thay đổi, nợ kỹ thuật): Claude Doc "mini-siem: Quy trình xây dựng sản phẩm end to end". `docs/plan.md` là bản tóm tắt dùng hằng ngày.

## Thiết kế trước mã

- Phase 0 chưa xong thì chưa viết mã sản phẩm. Phase 0 xong khi đủ tài liệu D1–D6 trong `docs/plan.md` mục 3 và 4 ADR đầu ở trạng thái Accepted.
- Mỗi phần bắt đầu bằng LLD trong commit riêng, trước commit mã đầu tiên của phần đó. Mã làm khác thiết kế thì sửa LLD trong cùng commit.
- Thay đổi chạm hợp đồng (API, lược đồ sự kiện OCSF, topic Kafka, envelope nhận log) cần RFC trong `docs/rfc/` và ADR trước khi viết mã. ADR đã Accepted không sửa nội dung; muốn đổi thì viết ADR mới "Thay thế ADR-xxxx".
- Tenant luôn lấy từ danh tính kết nối (chứng chỉ mTLS hoặc token), không bao giờ từ nội dung log.

## Mã định danh

Dùng chung trong tài liệu, issue, test và commit: NFR-xx (yêu cầu), T-xx (mối đe doạ), ADR-xxxx, TD-xx (nợ kỹ thuật, sổ ở `docs/no-ky-thuat.md`), F-xx (fitness check). Test bảo vệ một yêu cầu hay mối đe doạ thì ghi mã đó trong tên hoặc comment.

## Commit và duyệt

- ddevtk viết mã một mình nên commit thẳng lên `main`: không nhánh, không PR. Push ngay sau mỗi commit đã xanh để CI chạy; CI đỏ thì sửa trước mọi việc khác. Có người thứ hai thì quay lại nhánh ngắn và PR (`docs/quy-trinh-ky-thuat.md` mục 3.4).
- Claude là tác giả, ddevtk là người duyệt duy nhất (ghi "Chấp nhận (ddevtk, ngày)").
- Commit theo Conventional Commits (`feat(ingest): ...`, `feat!:` khi phá tương thích).
- Commit không có dòng `Co-Authored-By` hay dòng ghi công AI nào khác (ddevtk, 22/12/2026).
- Tag chỉ cho bản phát hành `vX.Y.Z` theo SemVer.

## Quy ước code

- **Mọi hàm đều có comment đầy đủ** (ddevtk, 22/12/2026), kể cả hàm riêng, hàm test và hàm trợ giúp. Comment tiếng Việt, đứng ngay trên hàm, nói: hàm làm gì và dùng ở bước nào của luồng; **vì sao** làm cách này; tham số, kết quả và lỗi trả về khi không hiển nhiên; có chặn, có dùng chung giữa nhiều goroutine được không. Đủ để ddevtk đọc hiểu hàm mà không cần mở hàm khác.
- **Viết như một principal engineer:** sửa đúng gốc vấn đề, giao diện nhỏ và khó dùng sai, xử lý rõ mọi đường lỗi và lúc tắt, nói ra đánh đổi và phương án đã loại ở chỗ quyết định, đo rồi mới tối ưu, không thêm lớp trừu tượng khi chưa cần.
- Chất lượng enterprise: test table-driven, `-race`, `testing/synctest` cho code có thời gian, benchmark ở đường nóng, graceful shutdown, mọi thao tác chặn select cùng `ctx.Done()`.
- Không log bí mật hay nội dung log của tenant ở mức INFO.
- Trước khi commit: `make check` phải xanh.
- Hạ tầng lab dùng cổng lệch khỏi mặc định theo bảng trong `docs/plan.md` mục 7; máy có Elasticsearch của dự án khác ở 9200.

## Việc xong khi

`make check` xanh; có test cho đường bình thường và ít nhất một điểm hỏng; LLD và sơ đồ khớp mã; nợ mới đã vào sổ với mã TD-xx; chạm biên tin cậy thì cập nhật mô hình đe doạ.

## Cách giải thích code

- Khi giải thích luồng xử lý hoặc dữ liệu thay đổi qua nhiều dòng, dùng một ví dụ đầu vào cụ thể và đặt comment ngay cạnh hoặc ngay sau từng dòng liên quan để cho thấy kết quả trung gian. Nêu rõ nhánh nào chạy, nhánh nào không; khi cần, giải thích thêm kết quả cuối cùng. Đây là cách trình bày trong câu trả lời, không bắt buộc thêm các comment đó vào code dự án.
- Khi giải thích một khái niệm Go mới, có thể so với TypeScript/NestJS.

## Ranh giới

- `notes/` là ghi chú riêng của ddevtk: chỉ đọc, không sửa nếu không được nhờ.
- `docs/hoc/` là tài liệu học cũ (lịch 30 ngày, bài theo ngày, câu hỏi phỏng vấn, Go cho người viết TS): chỉ để tham khảo, không cập nhật chúng như tài liệu sản phẩm.

## Agent skills

### Issue tracker

Issue và spec là tệp markdown trong `.scratch/` (commit vào git), mỗi phase hoặc tính năng một thư mục. Xem `docs/agents/issue-tracker.md`.

### Triage labels

Năm vai trò mặc định, ghi ở dòng `Status:` của từng tệp issue. Xem `docs/agents/triage-labels.md`.

### Domain docs

Single-context: `GLOSSARY.md` và `docs/adr/` ở gốc repo. Xem `docs/agents/domain.md`.
