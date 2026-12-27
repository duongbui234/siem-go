# ADR-0048. Giờ cho người đọc theo một múi giờ của cả bản cài; luật vẫn chia cửa sổ theo UTC

- **Trạng thái:** Đề xuất. Phần chọn một múi giờ đã chốt (G3A-18, ddevtk, 27/12/2026); văn bản này chờ duyệt ở G3A-22
- **Ngày:** 27/12/2026
- **Người quyết định:** ddevtk
- **Thay thế:** không. Bổ sung ADR-0033, các hàm thời gian và `bin`, `timechart`

## Bối cảnh và vấn đề

ADR-0033 cho luật dùng `hour()`, `weekday()`, `strftime()` và cho gom theo ngày, nhưng không nói theo giờ nào. Mỗi nguồn đã có múi giờ riêng, song múi giờ đó chỉ để **đọc** giờ trong log.

```text
luật "đăng nhập ngoài giờ":  hour(time) < 6
truc-1 đăng nhập lúc 02:00 ở Hà Nội = 19:00 UTC ngày hôm trước
   theo UTC           → hour = 19: không khớp, lọt
   theo giờ Việt Nam  → hour = 2: khớp
timechart span=1d theo UTC → "một ngày" bắt đầu lúc 07:00 sáng
```

Thư, tin và câu "vì sao" hôm nay in giờ UTC, người đọc phải tự cộng 7.

## Yếu tố quyết định

- INV-08: một câu truy vấn có một nghĩa, không tuỳ ai bấm.
- INV-05: `alert_id` gồm đầu cửa sổ, nên cách chia cửa sổ không được đổi theo cấu hình.
- Mỗi bản cài phục vụ một tổ chức.

## Phương án đã cân nhắc

1. Một múi giờ cho cả bản cài.
2. Luôn UTC.
3. Theo từng người xem.

## Quyết định

Chọn **phương án 1**. Múi giờ là một tên IANA như `Asia/Ho_Chi_Minh`, khai lúc cài. `setup.sh` đề nghị múi giờ của máy; không khai thì là UTC.

| Thứ | Theo giờ nào |
|---|---|
| `hour`, `weekday`, `strftime` | Bản cài |
| `bin`, `timechart` với `span` từ một ngày trở lên | Bản cài: ngày bắt đầu lúc 00:00 ở đó |
| `span` dưới một ngày | UTC |
| Giờ trên web, trong thư, tin, câu "vì sao" | Bản cài, luôn in kèm độ lệch: `27/12 02:00 +07:00` |
| Cửa sổ, mốc, thời gian nguội của luật | UTC, như hôm nay |
| JSON của REST và webhook, kiểm toán, tệp bản lưu | UTC, RFC 3339, như hôm nay |
| Đọc giờ trong log không ghi múi giờ | Múi giờ của nguồn, như hôm nay |

- **Giá trị nằm trong bảng `siem.install`,** cạnh mã bản cài, không nằm ở tệp cấu hình của từng tiến trình. Hai bản `api` khai lệch nhau thì cùng một câu ra hai kết quả.
- Đổi bằng `siemctl`, tài khoản quản trị, có dòng kiểm toán. Lệnh in ra những luật có dùng hàm giờ và bắt gõ lại số luật đó: chúng đổi nghĩa ngay ở lần chạy kế.
- Bảng múi giờ của Go nhúng trong binary (`time/tzdata`); ClickHouse mang bảng của nó. Hai bảng có thể khác phiên bản, nên test so hai đường tính phải có vùng đổi giờ mùa hè.

### Hệ quả

- Tốt: luật "ngoài giờ" và biểu đồ theo ngày đúng như người trực nghĩ.
- Tốt: hai người chạy cùng một câu ra cùng một số.
- **Xấu: đổi múi giờ là đổi nghĩa luật và kết quả của câu đã lưu.** Cảnh báo cũ giữ nguyên.
- **Xấu: tổ chức có văn phòng ở nhiều múi giờ phải chọn một.** Luật "ngoài giờ" cho văn phòng kia phải tự cộng trừ.
- Xấu: vùng có giờ mùa hè thì có ngày 23 hay 25 giờ, và một giờ trong năm lặp hai lần.
- Xấu: `span=12h` ở Việt Nam cắt lúc 07:00 và 19:00, không cắt lúc nửa đêm.
- Xấu: thư đổi từ UTC sang giờ của bản cài ngay lần nâng cấp; ai đọc thư bằng máy thì phải sửa. JSON của webhook không đổi.

### Xác nhận

- `TestTwoPaths_TimeZone_INV08`: `hour`, `weekday`, `strftime`, `span=1d` ở UTC, `Asia/Ho_Chi_Minh`, `Asia/Kolkata`, `America/New_York`, quanh hai lần đổi giờ mùa hè; Go và ClickHouse ra cùng số.
- `TestRule_WindowIgnoresTimeZone_INV05`: đổi múi giờ rồi chạy lại cửa sổ cũ; `alert_id` không đổi, không có cảnh báo thứ hai.
- `TestReason_ShowsOffset`: giờ trong câu "vì sao" và thư luôn có độ lệch.

## Ưu nhược của từng phương án

### Một múi giờ cho bản cài

- Ưu: một câu một nghĩa, và nghĩa đó là giờ của người trực.
- Nhược: đổi về sau là đổi nghĩa luật.

### Luôn UTC

- Ưu: đơn giản nhất, không có giờ mùa hè.
- Nhược: mọi luật "ngoài giờ" phải tự cộng trừ, và viết sai thì lọt trong im lặng.

### Theo từng người

- Ưu: người ở đâu thấy giờ ở đó.
- Nhược: cùng một câu ra hai số giữa hai người; luật chạy không có "người xem", nên vẫn phải có một múi giờ thứ ba cho nó.

## Thông tin thêm

- [Kế hoạch 3A mục 3A.4](../ke-hoach/giai-doan-3a.md). Báo cáo theo lịch ở 6.5 có múi giờ riêng của từng báo cáo; ADR này không đổi điều đó.
