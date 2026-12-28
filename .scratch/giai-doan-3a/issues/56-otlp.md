# 56: Nhận log của OpenTelemetry

**Status:** done
**Loại:** feat
**Khu vực:** ingest, normalize
**Thiết kế:** mục 3A.7 (OTLP) của [kế hoạch 3A](../../../docs/ke-hoach/giai-doan-3a.md); ca nano số 4. Chi tiết: [LLD 10](../../../docs/thiet-ke/10-dang-nhap-va-cua-nhan.md) mục 3.10
**Bài học:** `docs/bai-hoc/giai-doan-3a/56-protojson-khac-otlp.md`, vì sao `protojson` hiểu sai `traceId` mà không báo lỗi; băm trên dạng đã xếp lại

**What to build:** OpenTelemetry Collector gửi thẳng vào `POST /v1/logs`, bằng protobuf hay JSON.

**Blocked by:** 54 (nhận gzip)

**Kiểm nhanh:** chạy Collector ở lab với exporter `otlphttp`, tìm dòng nó gửi. **Chưa làm** (29/12/2026): chưa chạy với Collector thật; nên làm cùng ticket 59

- [x] `TestOTLP_200OnlyAfterDurable_INV01`; `TestOTLP_OursIs503_Nano4`. Bài đầu cắt đường tới Kafka bằng proxy của `testkit` thay vì giết broker của lab đang dùng chung
- [x] `TestOTLP_JSONEqualsProtobuf`: cùng lô, hai cách mã hoá, cùng `event_id`
- [x] `traceId` viết bằng hex đọc đúng; hex sai độ dài thì giữ bản ghi và gắn `parse_error`
- [x] Nhận đủ thì trả phản hồi rỗng, không đặt `partial_success`; phản hồi đúng kiểu nội dung của yêu cầu
- [x] Thuộc tính không đổi được nguồn (INV-03); tối đa 256 thuộc tính và 64 KiB mỗi bản ghi, quá thì cắt và gắn `parse_error`; `FuzzOTLPJSON`
- [x] Không kéo gRPC vào binary; có test đọc danh sách phụ thuộc
