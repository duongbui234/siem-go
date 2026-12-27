# ADR-0045. Chỗ bản lưu bị phá được xác nhận theo từng tệp và từng phiên bản, chỉ bằng tài khoản quản trị

- **Trạng thái:** Chấp nhận (ddevtk, 27/12/2026), gồm ba chỗ yếu ở mục Hệ quả
- **Ngày:** 27/12/2026
- **Người quyết định:** ddevtk
- **Thay thế:** không. Bổ sung ADR-0044, phần "thấy tệp bị ẩn hay bị đè thì mở sự cố"

## Bối cảnh và vấn đề

Mỗi 24 giờ, việc `archive-audit` so kho đối tượng với những tệp đã ghi nhận. Thấy tệp mất thì mở `archive-missing`, thấy tệp bị đè hay bị ẩn thì mở `archive-tampered`. Cả hai đều gấp.

Hai sự cố này không có đường đóng:

- Tệp đã bị xoá hẳn thì không trở lại.
- Phiên bản đè lên bị khoá chống xoá tới 12 tháng, và khoá của `jobs` cố ý không gỡ được.

Một sự cố chỉ có tin lúc mở và một lời nhắc sau 24 giờ. Vì vậy từ ngày thứ hai, **lần phá tiếp theo không sinh tin nào**: nó chỉ làm con số trong sự cố cũ lớn lên. Kẻ phá chỉ cần đè một tệp vô hại trước, chờ hai ngày, rồi làm phần còn lại (TD-44).

Cần một cách nói "tôi đã xem chỗ này", sao cho chỗ khác vẫn kêu.

## Yếu tố quyết định

- T-34: xoá hay sửa bản lưu thì phải có người biết trong một ngày, kể cả lần thứ hai.
- T-46: chiếm được `jobs` thì không tự đóng được dấu vết của mình.
- Đã có một lệnh cùng loại là `siemctl reconcile ack`. Người vận hành không nên phải học hai cách.

## Phương án đã cân nhắc

1. Lượt soát ghi từng chỗ lệch vào một bảng; tài khoản quản trị đánh dấu đã xem trên đúng những dòng đó.
2. `siemctl` tự liệt kê kho đối tượng rồi ghi lại những gì nó thấy.
3. Mỗi tệp lệch là một sự cố riêng, không cần xác nhận.
4. Ghi một mốc "đã xem tới giờ này" hay "đã xem N tệp".

## Quyết định

Chọn **phương án 1**.

### Bảng

`siem.archive_findings`, mỗi dòng là một chỗ đang lệch:

| Cột | Là gì |
|---|---|
| `file_key` | Tên tệp, hay tên bản kê |
| `kind` | `missing` hay `tampered` |
| `version_id` | Phiên bản hay dấu xoá mới nhất đang che bản gốc. Rỗng khi `missing` |
| `found_at` | Lượt soát đầu tiên thấy nó |
| `acked_at` | Lúc người quản trị xác nhận; NULL là chưa |

Ba cột đầu là khoá chính. Đè lần nữa lên một tệp đã xác nhận thì có `version_id` mới, nên là một dòng mới và chưa ai xem. Tệp đã xác nhận là bị đè mà sau đó mất hẳn thì đổi `kind`, nên cũng vậy.

### Lượt soát

Trong một giao dịch: xoá dòng không còn lệch, thêm dòng mới thấy, rồi đếm dòng chưa xác nhận. Chỉ số đó thành sự cố. Không còn dòng nào chưa xác nhận thì sự cố đóng như mọi sự cố khác, và lần phá sau mở một sự cố **mới**, có tin mới.

### Quyền

`siem_app` đọc, thêm và xoá được dòng, nhưng không `UPDATE` được và không chèn được cột `acked_at`. Xoá một dòng đã xác nhận chỉ làm nó kêu lại, nên quyền xoá không giấu được gì. Chỉ tài khoản quản trị ghi được `acked_at`.

### Lệnh

```text
$ siemctl archive ack
2 chỗ lệch chưa ai xác nhận:
  events/…/0-1000.parquet.age: bị đè bằng một phiên bản mới hơn; phiên bản đã ghi vẫn còn
  events/…/1000-2000.parquet.age: không còn trên kho
Gõ lại số chỗ lệch để xác nhận: 2
Đã xác nhận 2 chỗ. Đang nhờ jobs soát lại…
Soát xong: không có chỗ lệch nào mới.
```

- Chỉ đóng đúng những dòng đã in ra hay đã đếm trong con số đó. Dòng được ghi vào giữa lúc đọc và lúc gõ thì còn nguyên.
- Quá 20 chỗ thì in 20 chỗ đầu và tổng số, như `archive status`.
- **Soát lại ngay sau khi xác nhận.** Chờ lượt định kỳ thì sự cố cũ còn mở tới 24 giờ, và một chỗ phá mới trong lúc đó chỉ nối vào sự cố cũ, không có tin. Soát ngay thì chỗ mới hiện trên màn hình của đúng người đang xem. `jobs` không chạy thì lệnh nói rõ là chưa soát lại được.
- `siemctl archive status` vẫn in chỗ đã xác nhận, ghi "đã xem". `siemctl archive verify` không đọc bảng này: tệp hỏng vẫn là hỏng, mã thoát vẫn là 1.

### Hệ quả

- Tốt: lần phá mới luôn có tin, kể cả khi các lần trước còn nằm trên kho cả năm.
- Tốt: danh sách đầy đủ nằm trong PostgreSQL; hôm nay chỉ 20 tệp đầu có tên.
- **Xấu: chưa xác nhận thì lần phá mới vẫn không có tin riêng.** Sự cố đang mở đã nói "có người phá, tới xem", và chỉ con số của nó đổi.
- **Xấu: xác nhận tất cả một lượt,** không chọn được từng tệp. Muốn để ngỏ một tệp thì chưa có cách.
- **Xấu: tin vào danh sách do `jobs` ghi.** Kẻ chiếm được `jobs` thôi không báo thì không ai thấy qua đường này. Hôm nay cũng đã vậy; `siemctl archive verify -all` là cách kiểm không cần `jobs`.
- Xấu: một dòng cho mỗi tệp lệch. Phá cả năm bản lưu là khoảng 420.000 dòng.

### Xác nhận

Chạy ở job `integration`, trên PostgreSQL và SeaweedFS thật:

- `TestArchiveAck_NewDamageReopens_T34`: đè một tệp, xác nhận, sự cố đóng; đè lần nữa **đúng tệp đó** thì sự cố mới mở. Làm lại với một tệp khác, và với tệp đã xác nhận rồi bị xoá hẳn.
- `TestArchiveAck_AppCannotAck_T46`: `siem_app` sửa `acked_at`, hay chèn dòng có sẵn `acked_at`, đều bị từ chối.
- `TestArchiveAck_OnlyWhatWasShown`: dòng ghi vào sau khi in danh sách thì không bị đóng.

## Ưu nhược của từng phương án

### Bảng do lượt soát ghi

- Ưu: cùng khuôn với `reconcile_excused` và `reconcile ack`; lệnh chạy ngay, không phải liệt kê kho.
- Nhược: một bảng mới, và tin vào `jobs`.

### `siemctl` tự liệt kê kho

- Ưu: không phải tin `jobs`.
- Nhược: một năm bản lưu là khoảng 420 lần hỏi kho trước khi in được dòng đầu. Hai nơi cùng quyết định "thế nào là lệch", và lệch nhau thì xác nhận xong mà sự cố không đóng.

### Mỗi tệp một sự cố

- Ưu: không cần bảng, không cần lệnh; tệp mới là có tin mới.
- Nhược: phá 1.000 tệp là 1.000 sự cố gấp. Chúng vẫn đứng mở 12 tháng, và đè lần nữa lên cùng một tệp vẫn im.

### Một mốc giờ hay một con số

- Ưu: một dòng là đủ.
- Nhược: không biết đã xem **cái gì**. Một chỗ cũ ra khỏi vùng soát đúng lúc một chỗ mới xuất hiện thì con số không đổi, và chỗ mới bị giấu.

## Thông tin thêm

- [LLD 05 mục 3.12](../thiet-ke/05-doi-soat-va-ban-luu.md), [TD-44](../no-ky-thuat.md). Khi có mã thì thêm phần này vào T-34 và T-46 ở [mô hình đe doạ](../mo-hinh-de-doa.md).
- `reconcile ack` có cùng khe hở giữa lúc xác nhận và lượt đối soát kế, nhưng lượt đó tới trong vài phút thay vì 24 giờ. ADR này không đổi nó.
- **Xét lại khi:** đã có đăng nhập và vai trò (giai đoạn 3): lúc đó nên ghi thêm ai đã xác nhận, và cho làm từ giao diện.
