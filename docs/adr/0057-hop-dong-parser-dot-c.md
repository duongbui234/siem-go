# ADR-0057. Hợp đồng parser của đợt C: bộ đọc nối nhau, `split_array`, trường `query.hostname`

- **Trạng thái:** Chấp nhận (ddevtk, 30/12/2026)
- **Ngày:** 30/12/2026
- **Người quyết định:** ddevtk
- **Thay thế:** không. Bổ sung ADR-0032, ADR-0036 mục 1; thêm **một ngoại lệ** cho ADR-0040

## Bối cảnh và vấn đề

Tệp parser hôm nay đọc được một trong hai thứ: `syslog` hay `windows_event`. Đợt C của giai đoạn 3B cần CEF, LEEF, `k=v`, CSV, JSON, và một dòng tách ra nhiều sự kiện ([LLD 13](../thiet-ke/13-kho-noi-dung-va-van-hanh.md) mục 3.1). Tệp parser là hợp đồng người dùng viết, nên hình của nó phải chốt trước mã.

Hai chỗ không hiển nhiên:

- ADR-0040 nói `raw_data` **luôn** là cả dòng đã nhận. Với `split_array`, một dòng 256 KiB có 1.000 phần tử sẽ thành 256 MB nếu con nào cũng giữ cả dòng.
- Parser DNS ghi tên miền vào cột `dns_query`, nhưng ngôn ngữ truy vấn chưa gọi tên được nó (chỉ `ioc=` đọc).

## Yếu tố quyết định

- INV-04: không mất dòng vì không hiểu.
- INV-10: một dòng không được làm phình bộ nhớ hay kho không có trần.
- INV-11: mã sự kiện con tất định.
- Tệp parser vẫn là tập phép đóng, không phải ngôn ngữ lập trình.

## Phương án đã cân nhắc

`raw_data` của sự kiện con:

1. Đúng các byte của phần tử.
2. Cả dòng, như ADR-0040.
3. Cả dòng cho con đầu, các con sau để trống.

Cách khai `split_array`: (a) một khoá ở đầu tệp; (b) một bộ đọc trong danh sách `read`; (c) một phép trong `set`.

Tên trường tìm cho tên miền DNS: `query.hostname` (tên OCSF) hay `dns_query` (tên cột).

## Quyết định

Đề xuất **phương án 1**, khai theo (a), tên `query.hostname`.

| Hợp đồng | Đổi (chỉ thêm) |
|---|---|
| Tệp parser, `read` | Danh sách tối đa ba: `syslog`, `windows_event`, `json`, `kv`, `csv`, `cef`, `leef`. Mục là tên, hay `{tên: {tham số}}`: `from` (mọi bộ đứng sau), `sep` (`kv`), `columns` (`csv`) |
| Không gian tên | Trường của mọi bộ đọc chung một không gian; trùng thì thêm `_2`. Trường không ca nào dùng vào `unmapped.<tên>`. Khoá của người gửi bắt đầu bằng `siem` thành `x_siem…` |
| `when` | Thêm dạng danh sách: mọi điều kiện đúng |
| `as: time` | Danh sách dạng giờ đóng, thử lần lượt |
| Ca | Khoá mới `keeps`: tên trường nguồn mà ca để ở `unmapped`. Khai, không lọc |
| Đầu tệp | Khoá mới `split_array: <trường mảng>`, chỉ khi bộ đọc cuối là `json` |
| Sự kiện con | `event_id` theo ADR-0036 mục 1. `raw_data` là đúng các byte của phần tử trong dòng đã che. Trường ngoài mảng chép vào từng con |
| Trần | 1.000 phần tử và 4 KiB trường ngoài mảng; quá thì cả dòng là một Base Event, `parse_error = split_limit` |
| Ngôn ngữ truy vấn, REST | Trường mới `query.hostname` (cột `dns_query`, có sẵn) |

Parser của người dùng đã có chạy không đổi.

### Hệ quả

- Tốt: một sự kiện con giữ đúng phần log nói về nó; kho không nhân dòng theo số phần tử.
- Xấu: **phần vỏ quanh mảng không còn nguyên văn.** Ai cần chữ ký hay băm trên cả dòng gốc thì không lấy lại được từ kho; trường ngoài mảng vẫn có ở từng con, đã giải mã. Với bản lưu Kafka còn trong hạn, dòng gốc vẫn ở `ingest.raw`.
- Xấu: `raw_data CONTAINS` trên chữ chỉ có ở phần vỏ không khớp.

### Xác nhận

`TestProcess_SplitArray_INV11`: đọc lại ra cùng mã; `raw_data` của con là đoạn của dòng. `TestDecl_DottedKeyConflict`. Test bảng ở biên 1.000 và 1.001. Tệp golden của parser cũ không đổi byte nào.

## Ưu nhược của từng phương án

### Byte của phần tử

- Ưu: cỡ lưu tỉ lệ với log thật; tìm chữ trả đúng sự kiện.
- Nhược: ngoại lệ của ADR-0040.

### Cả dòng cho mọi con

- Ưu: giữ ADR-0040 nguyên.
- Nhược: khuếch đại tới 1.000 lần do **người gửi** điều khiển (T-86); một chữ ở con này làm cả 1.000 con khớp.

### Cả dòng cho con đầu

- Ưu: còn dòng gốc trong kho.
- Nhược: `raw_data` rỗng là thứ mọi đường đọc hiện coi là không xảy ra; con đầu bị bỏ (`drop`) thì mất dòng gốc.
