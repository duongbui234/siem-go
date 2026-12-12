# Nhãn triage

Các skill dùng năm vai trò triage chuẩn. Với tracker dạng tệp của repo này, "nhãn" là giá trị của dòng `Status:` gần đầu mỗi tệp issue trong `.scratch/`.

| Vai trò trong mattpocock/skills | Giá trị `Status:` ở repo này | Nghĩa |
|---|---|---|
| `needs-triage` | `needs-triage` | Cần ddevtk đánh giá |
| `needs-info` | `needs-info` | Chờ thêm thông tin |
| `ready-for-agent` | `ready-for-agent` | Đặc tả đủ, agent làm được không cần hỏi |
| `ready-for-human` | `ready-for-human` | Cần người làm hoặc quyết |
| `wontfix` | `wontfix` | Không làm |

Khi skill nhắc một vai trò (ví dụ "gắn nhãn AFK-ready"), dùng giá trị tương ứng ở cột thứ hai. Việc đã làm xong thì đặt `Status: done`.
