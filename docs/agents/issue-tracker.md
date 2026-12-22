# Issue tracker: tệp markdown trong `.scratch/`

Ticket và spec của siem-go là tệp markdown trong `.scratch/` ở gốc repo. `.scratch/` được commit vào git để trạng thái việc có lịch sử. Không dùng GitHub Issues hay milestone (ddevtk chốt 12/12/2026).

## Quy ước

- Mỗi giai đoạn của `docs/plan.md` một thư mục: `.scratch/giai-doan-0/`, … `.scratch/lat-cat-1/` là của kế hoạch đã ngừng ngày 22/12/2026. Kế hoạch cũ `phase-0/`, `phase-1/` đã xoá; đọc lại qua git như [kien-truc.md mục 8](../kien-truc.md#8-tài-liệu-và-comment-cũ).
- Spec ở `spec.md` trong thư mục đó, mở đầu bằng tiêu chí thoát.
- Mỗi việc một tệp `issues/NN-<slug>.md`, đánh số từ `01`, không gộp nhiều việc vào một tệp. Mỗi ticket là một lát dọc chạy được.
- Ticket có mã thì có dòng `Bài học:` trỏ tới tệp trong `docs/bai-hoc/` và tên bài.
- Trạng thái triage là dòng `Status:` gần đầu tệp (giá trị ở `triage-labels.md`).
- Phụ thuộc là dòng `Blocked by: NN, NN`; việc mở khi mọi tệp được liệt kê đã xong.
- Trao đổi thêm vào cuối tệp, dưới tiêu đề `## Comments`.
- Commit xong một việc: thân commit có dòng `Issue: .scratch/<thư-mục>/issues/NN-<slug>.md`, và cùng commit đó đổi `Status:` của tệp.

## Khi skill nói "publish to the issue tracker"

Tạo tệp mới trong `.scratch/<thư-mục>/` (tạo thư mục nếu chưa có).

## Khi skill nói "fetch the relevant ticket"

Đọc tệp theo đường dẫn được đưa. Người dùng thường đưa đường dẫn hoặc số việc.

## Wayfinding (`/wayfinder`)

Bản đồ là một tệp, mỗi việc con một tệp.

- **Bản đồ:** `.scratch/<effort>/map.md` (Notes, Decisions-so-far, Fog).
- **Việc con:** `.scratch/<effort>/issues/NN-<slug>.md`, đánh số từ `01`, câu hỏi nằm trong thân. Dòng `Type:` ghi loại (`research`/`prototype`/`grilling`/`task`); dòng `Status:` ghi `claimed`/`resolved`.
- **Chặn:** dòng `Blocked by: NN, NN`; việc mở khi mọi tệp liệt kê đã `resolved`.
- **Frontier:** quét `issues/` tìm tệp còn mở, không bị chặn, chưa ai nhận; số nhỏ nhất thắng.
- **Nhận:** đặt `Status: claimed` và lưu trước mọi việc khác.
- **Xong:** ghi câu trả lời dưới `## Answer`, đặt `Status: resolved`, rồi thêm một dòng tóm tắt kèm liên kết vào Decisions-so-far của `map.md`.
