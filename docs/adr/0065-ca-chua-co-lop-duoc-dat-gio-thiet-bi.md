# ADR-0065. Ca "chưa có lớp" được đặt `time` của thiết bị, và chỉ `time`

- **Trạng thái:** Chấp nhận (ddevtk, 31/12/2026)
- **Ngày:** 30/12/2026
- **Người quyết định:** ddevtk
- **Thay thế:** một điểm của [ADR-0050](0050-dong-doc-duoc-chua-co-lop-ocsf.md), "ca lớp 0 không nhận `set`"; phần còn lại của ADR-0050 giữ nguyên

## Bối cảnh và vấn đề

[ADR-0050](0050-dong-doc-duoc-chua-co-lop-ocsf.md) cho ca `class: 0` chỉ có `name` và `when` ([ADR-0057](0057-hop-dong-parser-dot-c.md) thêm `keeps`, chỉ để khai tên trường): sự kiện ra giữ đúng phần header mà bộ đọc đã đọc. Với `windows_event`, giờ của thiết bị nằm trong phần đó (`TimeCreated`). Với chuỗi bộ đọc thì không: giờ nằm trong một trường của dòng mà chỉ `set` mới đọc được.

Nên những dòng sau mang giờ của header syslog, và **giờ nhận** khi không có header ([TD-106](../no-ky-thuat.md)):

| Dòng | Trường giờ bị bỏ qua |
|---|---|
| Cảnh báo IDS của Suricata (`eve.json`) | `timestamp` |
| Log UTM của FortiGate | `eventtime` |
| CEF, LEEF không có `dst` | `rt`, `devTime` |
| Mọi bản ghi auditd không phải đăng nhập | giây trong `audit(…)` |

Nạp bù một tệp cũ thì dòng thời gian sai, câu tìm theo khoảng giờ bỏ sót, và chuỗi sự việc của auditd (`EXECVE`, `PATH`) đứng khác giờ với đăng nhập ngay trước nó.

## Yếu tố quyết định

- Giờ của sự kiện vẫn đi qua hàng rào của T-28: lệch quá +15 phút hay −365 ngày thì dùng giờ nhận và gắn `time_suspect`.
- Ca lớp 0 không được thành chỗ ánh xạ: nó không có lớp nên không có gì để kiểm trường bắt buộc (ADR-0032, cổng 3).
- Một định dạng đổi phải lộ.
- Parser đã viết chạy không đổi.

## Phương án đã cân nhắc

1. Ca lớp 0 nhận `set` với đúng một đích là `time`.
2. Thêm khoá ở đầu tệp parser (`time: {from, as}`) áp cho mọi sự kiện của tệp.
3. Giữ nguyên.

## Quyết định

Đề xuất **phương án 1**.

```yaml
- name: canh-bao
  when: {field: event_type, eq: alert}
  class: 0
  set:
    time: {from: timestamp, as: time}
```

- `set` của ca lớp 0 chỉ nhận đích `time`, với `from` và `as` như mọi ca. Đích khác, `activity`, `sample` vẫn là lỗi biên dịch.
- Trường vắng hay rỗng: giữ giờ header, như mọi ca.
- Trường có mà không đọc được thành giờ: Base Event có `parse_error = value`, như ca có lớp, để thiết bị đổi dạng giờ không trôi qua im lặng.
- Trường đã đọc vẫn ở `unmapped` như trước: ca lớp 0 không "tiêu thụ" trường nào.
- Cổng 3 và 4 đòi mẫu của ca đó nêu `time`, khác giờ nhận giả, để thấy giờ lấy từ dòng.

### Hệ quả

- Tốt: bốn loại dòng ở bảng trên mang đúng giờ; không parser nào đổi nếu không thêm `set`.
- **Cái mất:** đổi định dạng tệp parser. Tệp dùng dạng mới không nạp được ở bản siem-go cũ.
- **Cái mất:** thiết bị có đồng hồ sai (trong khoảng T-28 cho qua) làm cảnh báo IDS đứng sai chỗ trên dòng thời gian, trong khi trước đó nó đứng ở giờ nhận. Luật chỉ đọc sự kiện mới trong 96 giờ (T-28), nên sự kiện mang giờ cũ hơn thế không được luật theo lịch xét; nó thành khoảng hở `too_old`.
- **Cái mất:** bản ghi Kafka đọc lại sau khi parser lên bản có `set.time` ra cùng `event_id` mà khác `time`. Kho chia phân vùng theo giờ, nên hai dòng có thể nằm ở hai phân vùng và không được gộp. Chỉ xảy ra với lô đang đọc dở đúng lúc nâng cấp; thêm `time` vào một ca đã có lớp cũng vậy.
- Sự kiện đã vào kho giữ giờ cũ.

### Xác nhận

Test bảng của `decl`: ca lớp 0 có `set.time` ra giờ của dòng, `set` đích khác là lỗi biên dịch, giờ hỏng ra `parse_error`; tệp golden của parser cũ không đổi byte nào; `TestNormalize_WrongClock_T28` thêm một ca lớp 0.

## Ưu nhược của từng phương án

### `set.time` ở ca lớp 0

- Ưu: nhỏ, khai theo từng ca nên mỗi dạng dòng lấy đúng trường của nó (Suricata `timestamp`, auditd giây trong `audit(…)` bắt bằng regex ở `when`).
- Nhược: phải viết ở từng ca; quên một ca thì ca đó vẫn mang giờ nhận.

### Khoá giờ ở đầu tệp

- Ưu: viết một lần; áp cả cho dòng không khớp ca nào.
- Nhược: một tệp nhiều dạng dòng thường có nhiều trường giờ (BIND đọc tệp và syslog), lại phải thêm danh sách dự phòng; dòng không khớp ca nào là dòng chưa hiểu, lấy giờ từ nó là tin một trường chưa ai kiểm.

### Giữ nguyên

- Ưu: không việc gì; giờ nhận không bị đồng hồ thiết bị làm sai.
- Nhược: nạp bù log cũ sai giờ, đúng lúc điều tra cần dòng thời gian nhất.

## Thông tin thêm

[LLD 13](../thiet-ke/13-kho-noi-dung-va-van-hanh.md) mục 3.2. Sổ nợ: TD-106. Chưa có mã; làm khi ADR này được chấp nhận.
