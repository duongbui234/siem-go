# Bài 34: Chia khoảng và bước

## 1. Ticket này làm gì

Kẻ thử mật khẩu 12 lần, từ 09:03:50 tới 09:06:20. Luật đòi 10 lần trong 5 phút. Với cửa sổ sát nhau `09:00–09:05`, `09:05–09:10` thì mỗi bên được 6: không cửa sổ nào đủ, không cảnh báo nào (TD-15).

Giờ luật có khoá `step`: cứ mỗi bước lại mở một cửa sổ mới, các cửa sổ **gối** nhau. Đợt dài không quá `window − step` chắc chắn nằm trọn trong một cửa sổ. Chạy thử (cần lab đang bật):

```bash
go test -count=1 -run TD15 -v ./internal/detect/
go test -count=1 -tags integration -run 'TD15|OverlapStillOne' -v ./internal/detect/
# --- PASS: TestRule_BurstAcrossBoundary_TD15
```

## 2. Đi theo một đầu vào

`window: 5m`, `step: 1m`, ngưỡng 10. Đầu vào là 12 lần ở trên, rải đều (cách nhau 13,6 giây): 6 lần trước 09:05, 6 lần sau.

`windowEvaluator.touched` (`internal/detect/evaluate.go`) hỏi kho xem sự kiện mới chạm những **bước** nào, rồi `covering` suy ngược ra cửa sổ (tách thành hàm riêng ở ticket 37, để lần thử luật dùng chung):

```go
steps, err := w.events.TouchedWindows(ctx, r.Plan.Filter, ingest, oldest, r.step())
// → [09:03, 09:04, 09:05, 09:06]                  // các phút có sự kiện mới

// covering(r, steps):
step := r.step()                                   // 1m
for _, b := range steps {
	for back := time.Duration(0); back < r.Window; back += step {
		windows = append(windows, b.Add(-back))    // b, b−1m, b−2m, b−3m, b−4m
	}
}
// b=09:03 → 09:03 09:02 09:01 09:00 08:59
// b=09:04 → 09:04 09:03 09:02 09:01 09:00        // trùng gần hết
slices.SortFunc(windows, time.Time.Compare)
return slices.CompactFunc(windows, time.Time.Equal), nil
// → 08:59, 09:00, …, 09:06: tám cửa sổ, mỗi cái một câu ClickHouse
```

Tính trọn từng cửa sổ:

| Cửa sổ | Số lần | Kêu? |
|---|---|---|
| 08:59–09:04 | 1 | |
| 09:00–09:05 | 6 | |
| 09:01–09:06 | 10 | ✔ |
| 09:02–09:07 | 12 | ✔ |
| 09:03–09:08 | 12 | ✔ |
| 09:04–09:09 | 11 | ✔ |
| 09:05–09:10 | 6 | |
| 09:06–09:11 | 2 | |

Bốn cửa sổ kêu, mỗi cái một tín hiệu. Cảnh báo thì chỉ một, nhờ thời gian nguội của bài 32:

```go
// 09:01: chưa có gì → tạo A (cửa sổ 09:01–09:06)
// 09:02, 09:03, 09:04: cùng địa chỉ, giao với [09:01, nguội) → nhập vào A, merged_windows = 3
// đếm lại trên [09:01, 09:09): 12 event_id khác nhau   // không phải 10+12+12+11 = 45
```

**Vì sao phải suy ngược.** Giả sử 6 lần đầu đã tới kho từ mười phút trước, 6 lần sau giờ mới tới. Lần chạy này chỉ thấy bước `09:05`, `09:06` là "mới". Cửa sổ chứa đủ 12 lại **bắt đầu trước đó** (09:02, 09:03). Vòng `back` chính là thứ kéo chúng ra. `TestRule_BurstArrivesInTwoBatches_TD15` canh đúng chỗ này.

## 3. Khái niệm Go mới

### Giá trị không (zero value), và một lỗi thật đã làm máy hết RAM

Trong Go, biến nào cũng có giá trị ngay cả khi không ai gán: số là `0`, chuỗi là `""`, con trỏ là `nil`. Một test cũ dựng luật bằng tay:

```go
detect.Rule{ID: "do-mat-khau", Window: 5 * time.Minute /* không có Step */}
// → Step = 0
for back := time.Duration(0); back < r.Window; back += r.Step { // back += 0: không bao giờ tới Window
	windows = append(windows, b.Add(-back))                    // thêm mãi
}
```

Vòng này đã chạy thật trong lúc làm ticket: `detect.test` ăn 16 GB rồi bị kernel giết, 2 lần, kéo theo cả phiên làm việc. Không panic, không lỗi biên dịch.

Cách sửa: không đọc `r.Step` trực tiếp, mà qua một phương thức biến mọi giá trị vô nghĩa thành giá trị an toàn:

```go
func (r Rule) step() time.Duration {
	if r.Step <= 0 || r.Step > r.Window {
		return r.Window // không gối
	}
	return r.Step
}
```

So với TypeScript: thiếu `step` thì là `undefined`, `back += undefined` ra `NaN`, `NaN < window` là `false`, vòng lặp **dừng**. Go thì `0` là một số hợp lệ, vòng lặp **chạy mãi**. Vì vậy khi thêm một trường vào struct, hãy hỏi: "nếu nó bằng 0 thì sao?".

Mẹo khi chạy test nghi có vòng lặp hỏng: đặt trần RAM, để chỉ test chết.

```bash
systemd-run --user --scope -p MemoryMax=8G -p MemorySwapMax=0 -- go test -timeout 2m ./...
```

### Gộp các khoảng rồi bỏ trùng

`slices.SortFunc` rồi `slices.CompactFunc` là cách làm "tập hợp" khi cần cả thứ tự. `CompactFunc` chỉ bỏ các phần tử trùng **đứng liền nhau**, nên phải sắp trước. So với TypeScript: `[...new Set(xs)].sort()`, nhưng `Set` so `Date` theo tham chiếu nên không bỏ được gì.

### Test tính chất

Thay vì vài ví dụ chọn tay, `TestRule_Evaluate_BurstWithinWindow_TD15` kiểm **một câu luôn đúng**: "đợt dài đúng `window − step`, bắt đầu ở bất cứ đâu, có một cửa sổ chứa trọn".

```go
for _, step := range []time.Duration{30 * time.Second, time.Minute, 150 * time.Second, 5 * time.Minute} {
	for offset := time.Duration(0); offset < 10*time.Minute; offset += 7 * time.Second {
		// hai sự kiện ở hai đầu đợt; sự kiện đầu đã tới từ lâu
		// → phải có một lần khớp đếm đủ 2
```

7 giây không chia hết cho bước nào, nên điểm bắt đầu rơi vào đủ mọi chỗ so với ranh giới.

## 4. Vì sao không làm cách khác

- **Cửa sổ trượt theo từng sự kiện** (với mỗi sự kiện, đếm 5 phút trước nó). Bắt được mọi đợt dài tới đúng `window`, nhưng không viết được thành một câu `GROUP BY`, mỗi sự kiện một lần đếm.
- **Cộng hai cửa sổ sát nhau khi tổng đủ ngưỡng.** 9 lần lúc 09:00 và 1 lần lúc 09:09 thành "10 trong 5 phút": sai.
- **`step` thật nhỏ cho chắc.** Mỗi sự kiện bị tính `window/step` lần. Đo ở 1.000 sự kiện/giây (bảng ở LLD 09 mục 3.3): 1m tốn 241 ms mỗi lần chạy, 30s tốn 304 ms và lúc bù trễ thì chạm trần 2.000 lần khớp. Vì vậy `step` không được nhỏ hơn `window/10`.
- **`siemctl smoke` tính trước mã cảnh báo** như cũ. Giờ cửa sổ nào tạo cảnh báo là tuỳ lúc `jobs` chạy, nên lệnh tìm theo luật và tên máy (`alert.Store.ByEntity`).

## 5. Thử phá

Đã chạy cả bốn, rồi trả mã về như cũ.

1. `evaluate.go`: `back < r.Window` thành `back < step` (không suy ngược). Đỏ: `TestRule_Evaluate_BurstWithinWindow_TD15`, `TestRule_BurstArrivesInTwoBatches_TD15`. Đáng chú ý: `TestRule_BurstAcrossBoundary_TD15` **vẫn xanh**, vì cả đợt nạp một lần. Test đúng ví dụ trong kế hoạch chưa đủ.
2. `rule.go`: mặc định `step` bằng `window`. Đỏ: `TestRuleFile_Step_TD15`.
3. `cooldown.go`: đếm lại từ đầu cửa sổ tạo cảnh báo, không nhìn `first_event_time`. Đỏ: `TestSpans_EarlierWindowMerged`.
4. `alert.go`: `ByEntity` bỏ điều kiện thực thể. Đỏ: `TestSmoke_OverlappingWindows`.

Lỗi thứ năm không cần dựng lại: bỏ chốt trong `step()` là lỗi hết RAM ở mục 3.

## 6. Tự kiểm

1. `window: 10m`, `step: 2m`. Một sự kiện ở 09:07 nằm trong những cửa sổ nào?
2. Cùng luật đó, đợt dài bao nhiêu thì chắc chắn bị bắt?
3. Đợt 12 lần ở mục 2 để lại mấy tín hiệu, mấy cảnh báo? Số trên cảnh báo là bao nhiêu?
4. Vì sao sửa lỗi hết RAM trong `step()` mà không chỉ sửa cái test thiếu `Step`?

<details>
<summary>Đáp án</summary>

1. Bắt đầu lúc 09:06, 09:04, 09:02, 09:00, 08:58.
2. Tới 8 phút.
3. Bốn tín hiệu (bốn cửa sổ đủ ngưỡng), một cảnh báo, số 12.
4. Sửa test thì người sau dựng `Rule` bằng tay lại đạp đúng hố đó. Sửa ở chỗ đọc thì giá trị 0 không còn nguy hiểm.

</details>
