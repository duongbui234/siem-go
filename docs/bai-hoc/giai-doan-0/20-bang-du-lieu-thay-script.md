# Bài 20. Bảng dữ liệu thay cho script: struct, slice, và đơn vị nằm trong kiểu

## 1. Ticket này làm gì

Năm topic trước đây do một script shell tạo, với số partition và thời gian giữ gõ tay. Giờ danh sách nằm trong Go và `siemctl migrate up` tạo nó từ hai con số người cài khai: tải và độ dài một dòng log.

```bash
make lab-up      # lab mới; lab cũ còn topic 48 partition thì phải make lab-down trước
```

```text
kafka topic ingest.raw: created with 12 partitions, replication 3, keeping 53431579 bytes per partition, at most 168h0m0s
kafka topic events.norm: created with 12 partitions, replication 3, keeping 79753847 bytes per partition, at most 168h0m0s
kafka topic alert: created with 6 partitions, replication 3, keeping 8388608 bytes per partition, at most 168h0m0s
…
kafka keeps 72 hours of logs at 5 events/s with 310-byte log lines; a higher rate or longer lines shorten that
```

## 2. Đi theo một đầu vào

Đầu vào: `design_eps: 5`, `design_log_bytes: 310`, kiểu `lab`. `kafkax.Topics` (tệp `topics.go`):

```go
replicas, minInSync, flush := int16(3), 2, false
if p == install.Single {                       // lab → không vào
	replicas, minInSync, flush = 1, 1, true
}
raw, norm := compression(load.EPS)             // 5 < 100 → 95, 130 (tức nén 0,95 và 1,3 lần)
// ingest.raw:
total := float64(load.EPS) * keepSeconds * float64(shell+load.LogBytes) * 100 / float64(ratio100)
//        5 × 259200 × (160 + 310) × 100 / 95 = 641.178.947 byte
return int64(math.Ceil(total / mainPartitions)) // /12, làm tròn lên → 53431579
```

`alert` đi đường khác: `5 × 1 MiB = 5 MiB`, dưới sàn 8 MiB, nên ra `8388608`.

Chạy lại lệnh trên một topic mà ai đó đã đặt `retention.bytes=999999999`. `planTopic` (tệp `topicadmin.go`):

```go
change := TopicChange{Spec: spec, Set: spec.configs(), Was: map[string]string{}} // Set: mọi mục mong muốn
// have != nil: topic đã có; 12 partition và 3 bản sao đúng → không lỗi
for _, k := range slices.Sorted(maps.Keys(change.Set)) {
	now, want := have.configs[k], change.Set[k]  // "999999999", "53431579"
	switch {
	case now == want:                            // không
		delete(change.Set, k)
	case stronger(k, now, want, have.replicas):  // có: giữ lâu hơn
		delete(change.Set, k)
		change.Kept = append(change.Kept, k+"="+now+", computed "+want)
	default:                                     // không tới
		change.Was[k] = now
	}
}
// Set rỗng → "unchanged; kept retention.bytes=999999999, computed 53431579"
```

## 3. Khái niệm Go mới

### Danh sách là giá trị

```go
return []TopicSpec{
	spec(n.IngestRaw, mainPartitions, perPartition(load, rawShell, raw), mainRetention),
	// …
}
```

`Topics` trả một slice struct. `siemctl` dùng nó để tạo, bước kiểm lúc khởi động (ticket 21) dùng nó để so. Một chỗ sửa, hai nơi đổi theo. Script shell trước đây giữ số ở hai tệp (`lab-topics.sh` và `lab-check.sh`), và không gì bắt chúng khớp nhau.

`spec` là một closure: hàm khai bên trong `Topics`, dùng được `replicas`, `flush` của hàm ngoài. Giống arrow function trong TypeScript. Khác ở chỗ biến ngoài được giữ **theo tham chiếu**, không phải bản chụp.

### Đơn vị nằm trong kiểu

```go
const day = 24 * time.Hour          // kiểu time.Duration, giá trị tính bằng nano giây
mainRetention = 7 * day
// …
cfgRetentionMs: strconv.FormatInt(s.Retention.Milliseconds(), 10),
```

`time.Duration` là `int64` đếm nano giây. Kiểu riêng của nó ngăn cộng nhầm với số trần, và `.Milliseconds()` nói rõ đơn vị đang lấy ra. Bẫy: ép `int64(s.Retention)` vẫn biên dịch và cho số lớn gấp một triệu (mục 5 thử đúng lỗi này). Trong TypeScript, `number` không mang đơn vị nào.

`Partitions int32`, `Replicas int16` trùng kiểu mà giao thức Kafka dùng, nên không chỗ nào phải ép.

### Phần quyết định là hàm thuần

`planTopic` chỉ nhận spec và trạng thái, không gọi Kafka. Chín ca của `TestPlanTopic_INV01` chạy trong vài mili giây. Đọc và sửa Kafka nằm ở `TopicAdmin.Plan` và `Apply`. Cách tách này đã gặp ở [bài 08](08-cau-hinh-va-ham-quyet-dinh.md).

## 4. Vì sao không làm cách khác

**Đọc từng topic rồi sửa luôn.** Topic thứ ba lệch partition thì hai topic đầu đã bị đổi. `migrate` đọc và so cả năm trước, lỗi thì không sửa gì, và nêu mọi chỗ lệch một lượt.

**Luôn đặt đúng số tính ra.** Người vận hành nâng `retention.bytes` để giữ lâu hơn, rồi chạy `migrate` khi nâng cấp: Kafka xoá phần vượt ngay lập tức. Không tự giảm thì hỏng theo hướng tốn đĩa, và số đang giữ được in ra.

## 5. Thử phá

1. Trong `TopicSpec.configs`, thay `s.Retention.Milliseconds()` bằng `int64(s.Retention)`:

   ```text
   --- FAIL: TestPlanTopic_INV01/chưa_có
       … retention.ms:3600000000000 … muốn … retention.ms:3600000 …
   ```

2. Trong `stronger`, đổi `h == -1 || h > w` thành `h > w`: "không giới hạn" bị coi là nhỏ và bị hạ.

   ```text
   topicadmin_internal_test.go:87: Create = false, Set = map[retention.bytes:1000]; muốn false, map[]
   ```

3. Trong `planTopic`, tắt nhánh `stronger` (thêm `&& false`). Trên Kafka thật:

   ```text
   siemctl_integration_test.go:274: retention.bytes của ingest.raw = 53431579, muốn giữ 999999999
   ```

## 6. Tự kiểm

1. Vì sao `siemctl` không tự thêm partition cho topic đang có ít hơn mức cần?
2. `perPartition` tính bằng `float64` thay vì `int64`. Được gì?
3. Một máy trả lời "chưa có topic" trong khi topic đã có. `Apply` xử lý thế nào?

<details><summary>Đáp án 1</summary>

Khoá được băm theo số partition. Thêm partition thì cùng một khoá sang chỗ khác, và thứ tự theo khoá gãy (ADR-0021). Đó là việc phải có chủ đích.

</details>

<details><summary>Đáp án 2</summary>

`eps × 259200 × byte × 100` với tải lớn có thể vượt `int64` và thành số âm mà không báo gì. `float64` mất vài byte lẻ ở cỡ hàng chục GB, không đáng kể.

</details>

<details><summary>Đáp án 3</summary>

`CreateTopics` trả `TOPIC_ALREADY_EXISTS`. `reconcile` chờ tới khi thấy topic rồi so và chỉnh như một topic đã có.

</details>
