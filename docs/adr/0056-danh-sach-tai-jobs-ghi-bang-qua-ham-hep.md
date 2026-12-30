# ADR-0056. Danh sách tải: `jobs` ghi bảng tra qua một hàm hẹp, cảnh báo chép dòng đã khớp

- **Trạng thái:** Chấp nhận (ddevtk, 30/12/2026)
- **Ngày:** 30/12/2026
- **Người quyết định:** ddevtk
- **Thay thế:** không. Làm rõ [ADR-0032](0032-cai-xong-la-dung-duoc.md)

## Bối cảnh và vấn đề

Ticket 32: người vận hành bật một danh sách IP xấu, `jobs` tải nó định kỳ, luật tra nó bằng `lookup`. [ADR-0032](0032-cai-xong-la-dung-duoc.md) đã chốt: danh sách khai sẵn, tắt sẵn; bản tải hỏng thì giữ bản cũ; cảnh báo **chép lại** dòng đã khớp. Ba chỗ chưa có hợp đồng:

- Nội dung bảng tra nay chỉ tài khoản quản trị (`siemctl`) ghi được. `jobs` và `api` chỉ đọc, để chiếm được một trong hai thì không sửa được `dia_chi_mien` mà tự miễn cho mình (T-13).
- Màn hình bật nằm trên web, nên `api` phải ghi được việc bật, và khoá của nguồn cần khoá.
- Tín hiệu trên topic `alert` chỉ mang tên bảng và số bản, không mang dòng đã khớp.

Đo và đọc ngày 30/12/2026:

- [Spamhaus DROP](https://www.spamhaus.org/blocklists/do-not-route-or-peer/) miễn phí, phải ghi công và giữ ngày cùng dòng bản quyền; trang xin không tải quá một lần mỗi ngày. Tệp thật: 1.768 dải IPv4, 91 dải IPv6, trong đó 19 dải `/29`.
- Danh sách IP của abuse.ch không còn dùng được: [SSLBL](https://sslbl.abuse.ch/blacklist/sslipblacklist.csv) tự ghi đã ngừng ngày 03/01/2025 và không còn dòng nào; [Feodo Tracker](https://feodotracker.abuse.ch/blocklist/) ghi bộ dữ liệu đang trống.
- URLhaus và ThreatFox (tên miền, URL) cần khoá riêng đặt **trong đường dẫn**, và [điều khoản](https://abuse.ch/terms-of-use/) nói dùng thương mại có thể phải trả phí. Không có khoá thì không xem được định dạng tệp.

## Yếu tố quyết định

- Chiếm được `jobs` hay `api` không được sửa bảng tra do người vận hành nạp (T-13).
- INV-08: bản tải về đi đúng đường phát hành của mọi bảng.
- Cảnh báo phải tự giải thích được sau khi danh sách đổi (ADR-0032).
- Ít thứ phải vận hành nhất trên một máy.

## Phương án đã cân nhắc

1. `jobs` tải và ghi qua một hàm `SECURITY DEFINER` chỉ nhận bảng của danh sách tải; bật bằng web hay `siemctl`.
2. Cấp cho `siem_app` quyền ghi thẳng `lookup_versions`.
3. Không có việc nền: `siemctl feed update` chạy bằng cron của máy, bằng tài khoản quản trị.

## Quyết định

Đề xuất **phương án 1**.

| Hợp đồng | Đổi (chỉ thêm) |
|---|---|
| PostgreSQL | bảng `siem.feeds` (bật hay tắt, ai nhận điều khoản nào, khoá niêm, bản tải được nhận gần nhất, lỗi); bảng `siem.feed_tables` (chỉ migration ghi); hàm `siem.lookup_load_feed` |
| Quyền PostgreSQL | `siem_api` ghi cột bật, điều khoản, khoá của `feeds`, không đọc lại được khoá; `siem_app` ghi cột bản tải và lỗi, gọi được `lookup_load_feed`, không bật được danh sách nào |
| Topic `alert` | `Signal` thêm `feed_hits`: bảng, khoá đã khớp, các nguồn, ngày thêm. **Chỉ** cho bảng của danh sách tải |
| Sự kiện phát hiện | thêm `unmapped.feed_hits` |
| Bảng tra | bảng đi kèm mới `ip_xau` (`ip`, khoá `dia_chi`, cột `nguon`, `ngay_them`); `siemctl lookup load ip_xau` bị từ chối |
| Quyền người dùng | bật, tắt, đặt khoá đòi `rules.publish` |
| Lệnh | `siemctl feed list`, `enable`, `disable`, `key` |

- Địa chỉ tải nằm trong tệp đi kèm binary (`content/feeds/`), không ai khai được trên web, nên không có đường cho người dùng trỏ `jobs` đi đâu. Vẫn chặn địa chỉ nội bộ sau khi phân giải tên và ở mỗi lần chuyển hướng (T-37).
- Khoá của nguồn niêm bằng khoá bản cài, như bí mật của kênh thông báo.
- Dòng được chép vào cảnh báo chỉ là của bảng danh sách tải, vì đó là dữ liệu công khai. Chép cả dòng của bảng khác là đưa nội dung bảng tra tới người không có `rules.read` (T-82).
- Ở bản này chỉ khai sẵn **Spamhaus DROP** (IPv4 và IPv6). abuse.ch chưa khai.

**Cái mất:**

- abuse.ch chưa khai sẵn, yếu hơn câu ở ADR-0032: chưa có danh sách tên miền nào đi kèm, và danh sách IP duy nhất là dải bị chiếm hay do tội phạm thuê, không phải máy điều khiển botnet đang chạy. Khai thêm khi có người có khoá để xem định dạng thật.
- Không nạp tay thêm được IP vào `ip_xau`: muốn chặn địa chỉ riêng thì dùng bảng và luật của mình.
- `jobs` bị chiếm thì sửa được `ip_xau`: thêm dải để gây bão cảnh báo, hay xoá để làm mù. Nó vốn đã ghi được cảnh báo, nên đây là thêm một đường, không phải thêm một biên.
- `api` bị chiếm thì bật, tắt được danh sách và thay khoá.

### Xác nhận

`TestFeed_Grants_T13`: `siem_app` không ghi được `lookup_versions`, `lookup_load_feed` từ chối `dia_chi_mien`, `siem_app` không đặt được `enabled`. `TestFeed_Poisoned_T36`, `TestFeed_SSRF_T37`. `TestFeed_AlertKeepsRow`: đổi danh sách rồi cảnh báo cũ vẫn ghi nguồn và ngày thêm.

## Ưu nhược của từng phương án

### Hàm hẹp cho `jobs`

- Ưu: một máy không thêm tiến trình; quyền mới chỉ chạm hai bảng danh sách.
- Nhược: phép kiểm "bảng nào được ghi" nằm trong SQL, phải có bài thử giữ.

### Ghi thẳng `lookup_versions`

- Ưu: ít mã nhất.
- Nhược: chiếm được `jobs` thì thêm được địa chỉ của mình vào `dia_chi_mien`. Loại.

### Cron và `siemctl`

- Ưu: không thêm quyền nào cho dịch vụ.
- Nhược: không có màn hình bật như đã chốt; thêm một việc cài trên máy; cron chết thì không ai báo. Loại.

## Thông tin thêm

[LLD 12](../thiet-ke/12-matcher-va-bang-tra.md) mục 3.11.
