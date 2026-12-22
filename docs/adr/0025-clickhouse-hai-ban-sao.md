# ADR-0025. ClickHouse chạy một shard, hai bản sao, ba Keeper riêng

- **Trạng thái:** Đề xuất. Suy ra từ ADR-0020, ADR-0021; văn bản chờ duyệt
- **Ngày:** 22/12/2026
- **Người quyết định:** ddevtk
- **Thay thế:** không. Bổ sung ADR-0001 (vẫn hiệu lực: kho là ClickHouse)

## Bối cảnh và vấn đề

ADR-0001 chọn ClickHouse nhưng không nói chạy mấy bản. Lab hiện có một bản. Mất máy giữ kho thì mất khả năng tìm kiếm và chạy luật cho tới khi khôi phục.

ClickHouse nhân bản **không đồng bộ**: một bản nhận dòng, báo xong, rồi bản kia mới chép. Hai bản sao vì thế có thể lệch nhau vài giây, hoặc lâu hơn khi có sự cố. Đọc nhầm bản sao trễ thì luật thấy ít dữ liệu hơn thật.

## Yếu tố quyết định

- Mất một máy thì vẫn tìm và vẫn chạy luật được.
- INV-06, INV-07: luật không bao giờ coi một cửa sổ là "đã tính" khi dữ liệu còn thiếu mà không ai biết.
- Đĩa là phần đắt nhất; thêm một bản sao là thêm cả một bộ đĩa.

## Phương án đã cân nhắc

1. Một shard, hai bản sao, ba Keeper.
2. Một shard, ba bản sao.
3. Hai shard trở lên.
4. Hai bản sao với `insert_quorum=2`.

## Quyết định

Chọn **phương án 1**: `ReplicatedMergeTree`, hai máy dữ liệu, ba tiến trình ClickHouse Keeper trên ba máy. Giữ nhánh **26.8 LTS**.

### Ghi

- `insert_quorum` không dùng. Độ bền do Kafka giữ; thiếu do đối soát bù (ADR-0024).
- Mỗi bản `event-sink` ưu tiên một bản sao cố định, lỗi thì sang bản kia. Danh sách địa chỉ và thứ tự nằm trong mã Go, không qua bộ cân bằng tải: cùng một khối gửi lại thì nên về đúng bản đã nhận nó.
- Một INSERT mỗi partition mỗi lần xả; `async_insert=0`.
- Cửa sổ nhớ token của ClickHouse tính theo số khối. Mặc định 10.000 khối:

| Partition | Xả mỗi | Nhớ được |
|---|---|---|
| 48 | 2 giây | 7 phút |
| 12 | 2 giây | 28 phút |
| 12 | 5 giây | 69 phút |

Chọn 12 partition, xả mỗi 2 đến 5 giây, và đặt `replicated_deduplication_window=50000` cho dư. Quá cửa sổ thì vẫn không sai: dòng trùng có cùng `event_id`.

### Đọc

| Ai đọc | `max_replica_delay_for_distributed_queries` | `fallback_to_stale_replicas_for_distributed_queries` | Khi mọi bản đều trễ |
|---|---|---|---|
| Luật theo lịch | 60 | 0 | Lỗi `ALL_REPLICAS_ARE_STALE`; giữ nguyên mốc, thử lại |
| Đối soát | Hỏi thẳng từng bản sao | | |
| Ô tìm kiếm | 60 | 1 | Vẫn trả, kèm cờ "kết quả có thể thiếu" |

Mặc định của ClickHouse là cho đọc bản trễ tới 300 giây và **im lặng** dùng bản trễ khi không còn bản nào khác. Với luật thì đó là bỏ sót cảnh báo mà không ai biết. `prefer_localhost_replica=0` để ngưỡng trễ được áp cho mọi bản.

### Khi một bản sao chết

Đo ngày 22/12/2026, hai bản sao, ch1 chết khi ch2 chưa chép xong một khối:

1. ch2 tự coi là trễ và độ trễ cứ tăng (6, 17, 27, 73 giây), vì nó chờ một khối chỉ ch1 có. Quá ngưỡng thì mọi truy vấn của luật lỗi 369.
2. `SYSTEM DROP REPLICA 'ch1' FROM TABLE ...` trên ch2; khoảng một phút sau khối kia bị đánh dấu mất hẳn, độ trễ về 0, luật chạy lại.
3. Đọc bù từ Kafka trả lại đúng khối đã mất.

Quy trình: ch1 chỉ khởi động lại thì chờ, không làm gì. ch1 mất hẳn (đĩa hỏng) thì **đọc bù trước, bỏ bản sao sau**, rồi dựng máy mới. Đây là một runbook, không tự động: máy không phân biệt được "chết hẳn" với "đang khởi động lại", và bỏ nhầm thì mất dữ liệu chưa chép.

### Khi nào đổi

- **Ba bản sao:** khi thời gian chép lại một bản dài hơn mức chịu được. 17 TB ở 1 GB/giây là khoảng 4,7 giờ; suốt thời gian đó chỉ còn một bản.
- **Nhiều shard:** khi một máy không ghi hoặc không quét kịp, dự kiến quanh 10.000 EPS. Khoá chia là `event_id`.
- **Không dùng** nhân bản zero-copy trên S3: chưa được coi là sẵn sàng cho production.

### Hệ quả

- Tốt: mất một máy dữ liệu, tìm kiếm và luật chạy tiếp bằng bản còn lại.
- Tốt: nâng phiên bản từng máy một.
- Xấu: gấp đôi đĩa nóng, thêm ba Keeper.
- Xấu: Keeper mất đa số thì đọc được nhưng không ghi được (đã đo: INSERT treo tới hết hạn). Kafka đệm lại.
- Xấu: hai bản sao lệch nhau là trạng thái bình thường, mọi chỗ đọc đều phải nghĩ tới.

### Xác nhận

- F-19: tắt từng máy khi đang ghi; `_INV12` đúng, tìm kiếm trả kết quả trong 60 giây.
- Test: làm một bản sao trễ 120 giây; luật theo lịch không tăng mốc, ô tìm kiếm có cờ.
- Diễn tập runbook bỏ bản sao trong giai đoạn 4.

## Ưu nhược của từng phương án

### Hai bản sao

- Ưu: ít đĩa nhất mà vẫn chịu được mất một máy.
- Nhược: trong lúc dựng lại chỉ còn một bản.

### Ba bản sao

- Ưu: đang dựng lại vẫn còn hai bản.
- Nhược: thêm 50% đĩa; ở 1.000 EPS thời gian dựng lại đã ngắn.

### Nhiều shard

- Ưu: tăng sức ghi và quét.
- Nhược: gấp đôi số máy, mọi truy vấn thành truy vấn phân tán.

### insert_quorum

- Ưu: "ghi xong" nghĩa là hai bản.
- Nhược: hai máy mà quorum bằng 2 thì chết một máy là ngừng ghi.
