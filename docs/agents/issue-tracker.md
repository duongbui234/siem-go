# Issue tracker: tệp markdown trong `.scratch/`

Issue và spec của mini-siem là tệp markdown trong `.scratch/` ở gốc repo. `.scratch/` được commit vào git để trạng thái việc có lịch sử. Không dùng GitHub Issues hay milestone (ddevtk chốt 12/12/2026).

## Quy ước

- Mỗi phase hoặc tính năng một thư mục: `.scratch/phase-N/` hoặc `.scratch/<slug-tinh-nang>/`.
- Spec ở `spec.md` trong thư mục đó. Với phase, đầu `spec.md` ghi tiêu chí thoát của phase.
- Mỗi việc một tệp `issues/NN-<slug>.md`, đánh số từ `01`, không gộp nhiều việc vào một tệp. Với phase, `NN` khớp số việc trong `docs/07-ke-hoach-trien-khai.md` (việc 0.7 là `07-ci.md`).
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
