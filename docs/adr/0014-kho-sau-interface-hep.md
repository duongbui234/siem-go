# ADR-0014. Kho sự kiện nằm sau interface hẹp: ClickHouse trước, spool viết bằng Go sau

- **Trạng thái:** Bị thay bởi ADR-0031 (ddevtk, 23/12/2026). Trước đó: Chấp nhận (ddevtk, 22/12/2026)
- **Ngày:** 22/12/2026
- **Người quyết định:** ddevtk

Thứ tự "ClickHouse trước, spool thu nhỏ sau" do ddevtk chốt ngày 22/12/2026. ADR này bổ sung ADR-0001, không thay nó: ClickHouse vẫn là kho duy nhất cho tới khi bước 8 có ADR riêng.

## Bối cảnh và vấn đề

Phần dạy Go nhiều nhất của nano là kho cột tự viết. Viết nó đầu tiên thì rất lâu mới có thứ chạy được, và không có gì để biết nó sai hay đúng. Bỏ hẳn nó thì mất phần đáng học nhất.

Câu hỏi: đặt ranh giới ở đâu để đổi kho mà không phải sửa cửa nhận, truy vấn và luật.

## Yếu tố quyết định

- INV-08: cùng truy vấn, cùng dữ liệu thì mọi bộ chạy ra cùng kết quả.
- Đổi kho ở bước 8 chỉ thêm mã, không sửa nơi dùng kho.
- Interface nhỏ, đặt ở phía người dùng, là thói quen Go đáng học ngay từ đầu.

## Phương án đã cân nhắc

1. Vài interface nhỏ ở phía người dùng; kho lọc sơ bộ, Go lọc lại.
2. Một interface lớn trong gói kho, có cả gộp và sắp xếp.
3. Sinh SQL trọn vẹn cho từng truy vấn, không có interface.

## Quyết định

Chọn **interface nhỏ ở phía người dùng**:

```go
// Trong gói ingest: cửa nhận chỉ cần ghi.
type Appender interface {
    // Append trả nil chỉ khi mọi sự kiện đã bền.
    Append(ctx context.Context, batchID string, evs []ocsf.Event) error
}

// Trong gói query: bộ chạy truy vấn chỉ cần đọc.
type Scanner interface {
    // Scan được trả thừa dòng, không được trả thiếu.
    Scan(ctx context.Context, p ScanPlan) iter.Seq2[Row, error]
}
```

Bộ lập lịch khai thêm phần riêng của nó (`detect.EventStore`, xem LLD). Một kiểu `*chstore.Store` thoả cả ba.

Quy tắc của `Scan` là điểm quyết định: kho **được trả thừa, không được trả thiếu**. Bộ chạy truy vấn luôn lọc lại bằng một hàm Go duy nhất, và gộp (`stats`) cũng bằng Go. ClickHouse chỉ là bộ lọc sơ bộ nhanh.

### Hệ quả

- Tốt: ngữ nghĩa nằm ở một chỗ. Phần nào của điều kiện không dịch được sang SQL thì bỏ qua, kết quả vẫn đúng.
- Tốt: ở bước 8, spool và ClickHouse chạy cùng bộ test, so từng dòng.
- Xấu: không tận dụng `GROUP BY` của ClickHouse, nên truy vấn gộp phải kéo dòng về Go. Có trần số dòng, chạm trần thì báo lỗi chứ không trả kết quả thiếu.

### Xác nhận

- F-02: chỉ `internal/storage/chquery` import `clickhouse-go` (`depguard`).
- Test `_INV08` so `Scan` cộng lọc lại với cách chạy không đẩy điều kiện nào xuống kho, trên cùng dữ liệu.
- `internal/query` không import `internal/storage` (F-01).

## Ưu nhược của từng phương án

### Interface nhỏ ở phía người dùng

- Ưu: mỗi gói chỉ biết thứ nó cần; test thay kho bằng slice trong bộ nhớ.
- Nhược: gộp ở Go chậm hơn ClickHouse với dữ liệu lớn.

### Interface lớn trong gói kho

- Ưu: kho tự tối ưu được cả câu.
- Nhược: spool phải viết đủ mọi toán tử trước khi chạy được câu đầu tiên; hai bản diễn giải ngữ nghĩa.

### Sinh SQL trọn vẹn

- Ưu: ít mã nhất, nhanh nhất.
- Nhược: học SQL thay vì Go; ngữ nghĩa là của ClickHouse, không mang sang spool được.
