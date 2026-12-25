# Bài 29. Ngẫu nhiên mà chạy lại được

## 1. Ticket này làm gì

[Bài 28](28-boc-net-conn.md) giết ở mười ba khe đã nghĩ ra trước. Ticket này giết ở những chỗ không ai nghĩ ra: chọn ngẫu nhiên tiến trình, gói thứ mấy, sau bao lâu, lặp hàng trăm lần trong lúc log đang chảy. Mỗi kịch bản sinh từ một hạt giống, nên hỏng ở đâu thì chạy lại đúng chỗ đó.

```sh
make lab-up
make chaos POINTS=20 SEED=7
```

```text
đã kiểm 20/20 điểm sau 1m38s: 2 chết đúng gói, 18 giết theo đồng hồ
--- PASS: TestChaos_F15
```

## 2. Đi theo một đầu vào

Điểm số 7 của hạt giống 7. Kịch bản sinh từ đúng hai số đó:

```go
func chaosStepAt(seed uint64, n int) chaosStep {        // (7, 7)
	r := rand.New(rand.NewPCG(seed, uint64(n)))          // một bộ sinh riêng cho điểm này
	targets := []string{"ingest", "ingest", "ingest", /* … */ "all"}
	return chaosStep{
		target: targets[r.IntN(len(targets))],           // "all"
		k:      1 + r.IntN(chaosMaxPacket),              // chết trước gói đi ra thứ k
		window: time.Duration(r.Int64N(int64(chaosWindow))), // hạn đồng hồ, dưới 10 giây
	}
}
```

Không điểm nào đọc bộ sinh của điểm khác. Vì vậy `FROM=7 POINTS=1` ra đúng kịch bản này mà không phải chạy điểm 0 tới 6.

`chaosRun.point` làm năm việc:

```go
c := r.cluster(t, step.target)                  // "all" → bản cài một tiến trình, dựng ở lần cần đầu
victim.arm(t, afterPrefix+strconv.Itoa(step.k)) // gửi "kill after:<k>" vào stdin của con
for waiting := true; waiting; {
	c.post(t, parts[0])                         // mỗi lần một dòng; lỗi thì nhớ vào unsent
	select {
	case <-victim.done:                         // con tự chết ở gói k
		waiting = false
	case <-deadline:                            // hết hạn: sẽ giết từ ngoài
		waiting = false
	case <-pace.C:                              // chưa: gửi dòng kế
	}
}
r.reap(t, victim, step)                         // đòi kết thúc bằng SIGKILL, dù ai giết
c.restart(t, step.target)
for _, p := range append(unsent, parts...) {    // đúng byte, đúng mã lô
	c.mustPost(t, p)
}
```

`reap` gọi `Kill` cho mọi trường hợp. Con đã tự chết thì lời gọi trả lỗi "process already finished" và bỏ qua được; cái quyết định là tín hiệu trong `ExitError`. Con thoát vì panic sẽ có mã thoát chứ không có tín hiệu, và bài hỏng.

Cứ 50 điểm, `check` chờ hệ thống đứng yên rồi so mọi đợt đã gửi. Đợt của điểm `n` mang địa chỉ suy từ `n` (`10.1.0.7` cho điểm 7), nên câu lỗi chỉ thẳng ra điểm cần chạy lại:

```text
điểm 7 (all): 1/20 dòng đã nhận 200 không có trong kho; cảnh báo đếm [19], kho có 19 sự kiện, muốn một cảnh báo đếm 20
make chaos SEED=7 FROM=7 POINTS=1
```

Đó là kết quả thật khi cố ý cho `ingest` trả 200 mà không chờ Kafka. Chạy lại dòng in ra năm lần thì cả năm lần hỏng như nhau, mỗi lần khoảng 8 giây.

## 3. Khái niệm Go mới

**`math/rand/v2` với hạt giống.** `rand.NewPCG(a, b)` nhận **hai** số làm trạng thái đầu; cùng cặp thì cùng chuỗi, trên mọi máy. `Math.random()` của JavaScript không đặt hạt giống được. Bẫy: các hàm cấp gói (`rand.IntN`) được gieo ngẫu nhiên và không lặp lại được, phải dùng phương thức của `*rand.Rand` mình tạo.

**Cái hạt giống không cho.** Nó cố định ta làm gì và lúc nào theo gói. Nó không cố định bộ lập lịch của Go, của hệ điều hành hay của Kafka xen các tiến trình thế nào. Một lỗi đua có thể hiện một lần trong năm lần chạy lại.

**`time.After` và `time.NewTicker` trong `select`.** `deadline` là một kênh nhận đúng một lần; `pace.C` nhận đều đặn. Một vòng `select` chờ cả ba sự kiện (con chết, hết hạn, tới lượt gửi) mà không cần goroutine nào thêm. Ở Node bạn sẽ ghép `Promise.race` với `setInterval` rồi tự dọn.

**GitHub Actions theo lịch.** `.github/workflows/nightly.yml` dùng `on.schedule` với cú pháp cron theo giờ UTC, và `matrix.shard` chia 1.000 điểm thành bốn job chạy song song. Lịch chỉ chạy trên nhánh mặc định và có thể trễ khi hàng đợi đầy.

## 4. Vì sao không làm cách khác

- **Một bộ sinh cho cả lượt.** Ngắn hơn, nhưng muốn tới điểm 412 phải chạy đủ 411 điểm trước để bộ sinh ở đúng trạng thái.
- **Hạn đồng hồ cố định 10 giây.** Tải của một điểm hết sau vài giây, nên mọi cú giết theo đồng hồ sẽ rơi vào lúc hệ thống đứng yên. Hạn ngẫu nhiên, với tải rải suốt hạn, cho cú giết rơi vào giữa dòng chảy.
- **Dựng bản cài mới cho mỗi điểm.** Sạch hơn, nhưng mất khoảng mười giây mỗi điểm và không bao giờ thử được lỗi tích luỹ, như cảnh báo cũ bị nhân đôi sau nhiều lần giết.

## 5. Thử phá

Đã tự thử ngày 25/12/2026: sửa `publish.Batch.Send` cho trả `nil` ngay, không chờ Kafka, rồi `make chaos POINTS=20 SEED=7`. Lượt đỏ ở điểm 7 như đoạn ở mục 2. Mười chín điểm còn lại không mất gì dù mã sai: cú giết phải rơi đúng khe giữa câu trả lời 200 và lúc Kafka nhận. Đó là lý do lượt đêm chạy 1.000 điểm, và lý do vẫn cần các khe đặt tên của bài 28.

## 6. Tự kiểm

1. Vì sao `chaosStepAt` không nhận một `*rand.Rand` dùng chung?
   <details><summary>Đáp</summary>Kết quả của điểm n sẽ phụ thuộc số lần các điểm trước đã rút số, nên không chạy lại riêng nó được.</details>
2. Tiến trình bị giết theo đồng hồ và tiến trình tự chết ở gói k được xử lý khác nhau không?
   <details><summary>Đáp</summary>Không. Cả hai phải kết thúc bằng SIGKILL; khác nhau chỉ ở hai bộ đếm, để một lượt không có lần nào chết đúng gói bị coi là bộ đếm hỏng.</details>
3. Vì sao mỗi 50 điểm lại kiểm cả những đợt cũ?
   <details><summary>Đáp</summary>Một lần luật chạy lại muộn có thể sinh bản trùng cho cảnh báo của đợt cũ. Chỉ kiểm đợt mới thì không thấy.</details>
4. Bài kéo `next_run_at` về bây giờ ở điểm của `jobs`. Việc đó bỏ qua cơ chế nào của sản phẩm?
   <details><summary>Đáp</summary>Lùi dần sau khi sập (ADR-0041): giết <code>jobs</code> liên tiếp thì luật bị lùi 5 phút, 30 phút. Cơ chế đó có bài <code>synctest</code> riêng ở ticket 25.</details>
