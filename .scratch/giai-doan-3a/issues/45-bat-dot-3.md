# 45: Bật đợt 3 trên bản cài hằng ngày

**Status:** ready-for-human
**Loại:** ops
**Khu vực:** ops
**Thiết kế:** mục 1, 5 của [kế hoạch 3A](../../../docs/ke-hoach/giai-doan-3a.md). Chi tiết: [LLD 09](../../../docs/thiet-ke/09-vong-doi-luat.md) mục 8
**Bài học:** không, ticket này không có mã Go

**What to build:** Bạn sửa luật, thêm nguồn và tạo ngoại lệ trên bản cài đang canh máy này.

**Blocked by:** 26 (bật đợt 2); 33 (cảnh báo đã có người xử lý); 35 (luật "ít hơn N"); 40 (trang ngoại lệ); 41 (trang nguồn); 42 (trang sức khoẻ); 44 (kênh và tin đã gửi)

**Kiểm nhanh:** mở `/rules` trên bản cài hằng ngày, thấy đúng những luật đang chạy trước khi nâng

- [x] `make single-check` và `make recovery-test` xanh, gồm nâng từ bản đợt 2 có luật, cảnh báo và tin cũ
- [ ] `make single-upgrade`: luật vào bảng, mốc không lùi, không cảnh báo cũ nào kêu lại
- [ ] Theo dõi một ngày: thêm tín hiệu thì kho và hàng đợi tăng bao nhiêu, luật có trễ không
- [ ] Lượt khôi phục thử do timer chạy kế tiếp đạt
- [ ] **Cần ddevtk:** viết một luật của mình, để "chỉ ghi nhận" vài ngày rồi quyết có bật không. Không chặn đợt 4
- [ ] Sau khi nâng: gửi `do-mat-khau` bản 2 bằng `PUT` một lần; `siemctl smoke` xanh

## Comments

**29/12/2026, phần máy làm được (Claude).** `make single-check` và `make recovery-test` đạt ở máy này. Thêm một bài chạy tay trong dự án Compose riêng, hai lượt: từ bản đang chạy hằng ngày (`e945c07`) và từ bản cuối đợt 2 (`ada586c`), lên `4dfba1d`. Mỗi lượt cài bản cũ kiểu hằng ngày, tạo nguồn `sshd` và ba kênh email, gây cảnh báo cho hai địa chỉ, để tin ở nhiều trạng thái (đã gửi 100 ngày trước, đã gửi hôm nay, đã bỏ, đang chờ) rồi `single-upgrade`. Cả hai lượt:

- hai luật đi kèm vào bảng ở chế độ `alert`, `do-mat-khau` ở **bản 2**, mốc không lùi;
- hai cảnh báo cũ không đổi số đếm hay trạng thái, không cảnh báo hay tin mới từ chuyện cũ; chỉ tin gửi 100 ngày trước mà không còn kênh nào nợ bị dọn;
- đợt đăng nhập hỏng mới thành cảnh báo; `readyz` 200;
- `siemctl smoke` đạt chặng 1 tới 6. Chặng 7 (báo tin) hỏng **vì bài thử**: kênh giả trỏ vào `127.0.0.1`, cửa ra chặn địa chỉ đó.

Không phải gửi `do-mat-khau` bản 2 bằng `PUT` như mục cuối ghi: bản đang chạy chưa có bảng luật, nên nâng là gieo thẳng bản 2.

Còn lại cần ddevtk. Một lần `make single-upgrade` đưa bản cài hằng ngày qua cả ba đợt, nên các bước của [ticket 11](11-bat-ban-hang-ngay.md) (múi giờ, người dùng đầu tiên, `SIEM_API_TOKEN`) và [ticket 26](26-bat-dot-2.md) (khoá API) làm cùng lượt:

```sh
make single-upgrade                 # đưa /etc/siem-go lên origin/main
/etc/siem-go/siemctl smoke          # phải đạt cả 7 chặng với kênh thật
```

Rồi mở `http://localhost:8087/rules` xem đúng luật đang chạy, theo dõi một ngày, và xem lượt khôi phục thử kế tiếp của timer.

**29/12/2026, thử nâng lên đủ đợt 4 (Claude).** Từ `e945c07` lên `a872e15`, trên một bản cài tạm ở dự án Compose, cổng và thư mục riêng; bản cài hằng ngày không bị đụng. Cài bản cũ kiểu hằng ngày, tạo nguồn `sshd`, gây một cảnh báo, khai một kênh email, khai chỗ lưu ngoài máy (SeaweedFS đứng thay), sao lưu, rồi `single-upgrade`:

- `single-upgrade.sh` xong sau 46 tới 53 giây qua các lượt; `readyz` 200, mọi container chạy, sự kiện và cảnh báo cũ còn, token nguồn cũ vẫn gửi được;
- khôi phục thử đạt cả bằng bản sao lưu **cũ** lẫn trên lược đồ mới; `backup run` được; `siemctl audit verify` khớp bản sao ngoài; kênh cũ vẫn mở được bí mật;
- quản trị mới bị giữ ở trang đăng ký mã hai lớp; người vai `analyst` đăng nhập web và thấy cảnh báo cũ;
- `SIEM_API_TOKEN` cũ trả 401;
- `siemctl smoke` đạt chặng 1 tới 6, chặng 7 hỏng vì bài thử (kênh giả ở `127.0.0.1`);
- log của máy quanh lúc nâng: journald có 3.738 mục (3.574 dòng khác nhau) trong 2 phút, kho có đúng từng ấy: **không mất, không gửi lại**. Tắt cả bản cài rồi bật lại thì 28 dòng được gửi lại (1.213 mục, 1.241 dòng trong kho), không mất dòng nào: Vector gửi ít nhất một lần, như `deploy/single/vector.yaml` ghi. Journald của máy vốn nhiều dòng giống hệt nhau (chủ yếu `warp-svc`), nên đếm dòng trùng trong kho không đủ để kết luận là gửi lại.

Thứ tự khi làm thật, gộp cả ticket 11, 26 và ticket này:

```sh
make single-upgrade
/etc/siem-go/siemctl smoke                                            # phải đạt cả 7 chặng với kênh thật
/etc/siem-go/siemctl install timezone Asia/Ho_Chi_Minh
/etc/siem-go/siemctl user create <tên của bạn> -role admin            # mật khẩu ít nhất 15 ký tự
# mở http://localhost:8087, đăng nhập, đăng ký mã hai lớp bằng ứng dụng xác thực
/etc/siem-go/siemctl apikey create <tên khoá> -user <tên của bạn> -perm events.search -expires-in 90d
```

- Khoá API của quản trị chưa đăng ký mã hai lớp bị từ chối, nên đăng nhập web trước.
- Không cần để trống `SIEM_API_TOKEN` trước khi nâng như ticket 11 ghi: bản mới không nhận token tĩnh nữa. Xoá dòng đó khỏi `secrets.env` sau khi đã có khoá.
- **Ổ đĩa:** hôm nay còn khoảng 15 GB. Dưới 15 GB thì siem-go mở sự cố gấp `disk-low`, dưới 5 GB thì ngừng nhận log. `docker builder prune` lấy lại khoảng 13 GB bộ đệm build (chung cho mọi dự án trên máy; lần build sau chậm hơn).
