# Bài 04. Con trỏ nguyên tử, generics, ticker và đồng hồ giả

## 1. Ticket này làm gì

Gói mới [internal/snapshot](../../../internal/snapshot/snapshot.go) giữ cả bảng nguồn trong bộ nhớ, làm mới mỗi 5 giây, từ chối bản trông như hỏng, và lưu bản đang giữ xuống đĩa. [internal/source](../../../internal/source/table.go) đưa vào một `Loader` đọc bảng từ PostgreSQL. `siemctl source confirm` chấp nhận một bảng nhỏ đi nhiều. `normalizer` dùng bản chụp từ [bài 05](05-interface-o-phia-nguoi-dung.md); ticket đó cũng đổi chỗ ghi con trỏ thành `publish`, để báo "đã có bản đầu tiên".

```console
$ go test -race ./internal/snapshot/
ok  	github.com/duongbui234/siem-go/internal/snapshot
$ bin/siemctl source confirm
version 4 confirmed: 1 sources, 2 identities; processes accept it within 10 seconds
```

Tệp mà một lượt đọc ghi ra, từ bảng có một nguồn, một chứng chỉ và một token đã thu hồi (cắt bớt):

```text
siem-snapshot 1 4efceaa18c75f032239be7e014854b53773119f7f2304cefb30c303c243f30cf
{"install":"3f0a9d1e-…","version":4,"checked_at":"2026-12-24T12:34:40.117273339Z",
 "table":{"storage_classes":{"0":90},
          "sources":{"bastion":{"id":"bastion","parser":"sshd","timezone":"UTC",…}},
          "identities":{"e2150cf0f017…":{"kind":"token",…,"revoked_at":"2026-12-24T19:24:01.137755+07:00"}, …}}}
```

Chỉ có mã băm, không có token.

## 2. Đi theo một đầu vào

Đầu vào: đang giữ phiên bản 811 với 40 nguồn, 56 danh tính (đó là `newLoader` trong test). Ai đó xoá nhầm, bảng còn 19 nguồn, phiên bản 812. Lượt kế tiếp chạy `round` rồi `refresh`:

```go
meta, err := h.cfg.Loader.Meta(ctx)          // {Install: A, Version: 812, Confirmed: 0}
// err nil → không vào
if err := h.checkInstall(meta); err != nil { // cùng bản cài → không vào
// …
cur := h.cur.Load()                          // bản đang giữ: version 811
if !force && cur != nil && meta.Version == cur.version && time.Since(h.lastFull) < fullReadEvery {
	// 812 != 811 → không vào: phải đọc cả bảng
}
value, meta, err := h.cfg.Loader.Load(ctx)   // 19 nguồn, 56 danh tính
// …
sizes := h.cfg.Sizes(value)                  // [{sources 19 100} {identities 56 200}]
if err := checkLimits(sizes); err != nil {   // không rỗng, không vượt trần → không vào
// …
if cur != nil && meta.Confirmed != meta.Version {      // 0 != 812 → vào
	if err := checkShrink(cur.sizes, sizes, meta.Version); err != nil { // 19*2 = 38 < 40 → lỗi
		return err                                      // dừng ở đây
	}
}
```

Con trỏ `h.cur` không đổi, nên mọi người đọc vẫn thấy 40 nguồn. `report` đếm `siem_snapshot_rejected_total{reason="shrunk"}` và ghi một dòng ERROR nói:

```text
rejected: sources went from 40 to 19; if this is intended, run `siemctl source confirm` (version 812)
```

Sau lệnh đó `confirmed` là 812. Lượt sau: phiên bản vẫn khác 811 nên đọc lại, điều kiện `0 != 812` thành `812 != 812` là sai, `checkShrink` không chạy, và bản mới được nhận:

```go
h.publish(&state[T]{value: &value, sizes: sizes, version: meta.Version, confirmed: time.Now()}) // h.cur.Store: đổi một con trỏ
h.lastFull = time.Now()
h.persist(ctx, value, meta.Version)          // tệp tạm → fsync → đổi tên → fsync thư mục
```

## 3. Khái niệm Go mới

### `atomic.Pointer`

```go
cur atomic.Pointer[state[T]]
// …
s := h.cur.Load()   // đọc con trỏ
h.cur.Store(&state[T]{…})   // đổi sang bản khác
```

Nhiều goroutine đọc trong lúc một goroutine đổi, không cần khoá. Điều kiện để đúng: **thứ được trỏ tới không bao giờ bị sửa**. Muốn đổi tuổi của bản, mã dựng một `state` mới trỏ vào cùng `value`.

Node chạy một luồng nên gán biến là đủ. Go có nhiều luồng thật: gán con trỏ thường trong khi goroutine khác đọc là data race, `go test -race` bắt được.

### Generics một tham số kiểu

```go
type Loader[T any] interface {
	Meta(ctx context.Context) (Meta, error)
	Load(ctx context.Context) (T, Meta, error)
}

type Holder[T any] struct { … }
```

`Holder[source.Table]` là một kiểu cụ thể: `Get` trả `*source.Table`, không cần ép kiểu. Giống `Loader<T>` của TypeScript. Khác ở hai chỗ: `any` nghĩa là "kiểu nào cũng được" (không phải `any` tắt kiểm kiểu của TypeScript, giá trị kiểu `T` hầu như chỉ truyền đi được), và kiểu `T` còn tồn tại lúc chạy chứ không bị xoá đi.

Vì `Holder` không biết `T` có gì, nó nhận hàm `Sizes func(T) []Size` để đếm. `source.Table.Sizes` là một method, viết như thế thành một hàm nhận `Table` làm tham số đầu (method expression).

### `time.Ticker` và `select`

```go
ticker := time.NewTicker(refreshEvery)
defer ticker.Stop()
for ctx.Err() == nil {
	if err := h.round(ctx); err != nil {
		return err
	}
	select {
	case <-ctx.Done():   // đang tắt
	case <-ticker.C:     // đủ 5 giây
	case <-h.kick:       // có người gọi Refresh
	}
}
```

`select` chờ kênh nào tới trước. Một lượt chạy lâu hơn 5 giây thì ticker bỏ nhịp chứ không xếp hàng, nên hai lượt không chồng nhau. `setInterval` của Node thì vẫn gọi tiếp khi lần trước chưa xong.

`Refresh` để lại một kênh kết quả trong `h.waiters` rồi gõ `h.kick` (kênh đệm 1, gõ không được thì đã có người gõ). `round` lấy danh sách người chờ **trước khi** đọc, nên ai đăng ký sau đó đợi lượt kế tiếp.

### `testing/synctest`

Test cần 60 giây mà chạy trong vài mili giây:

```go
synctest.Test(t, func(t *testing.T) {
	// …
	time.Sleep(55 * time.Second)  // đồng hồ giả: nhảy ngay
	synctest.Wait()               // chờ mọi goroutine đứng yên
	wantRows(t, h, 40, 56)
})
```

Trong "bong bóng", đồng hồ chỉ tiến khi mọi goroutine đều đang chờ. Vì vậy `age == 3*time.Second` so bằng được, không cần sai số. `jest.useFakeTimers` làm việc tương tự, nhưng ở đây goroutine thật chạy thật, chỉ thời gian là giả.

Bẫy: goroutine còn chạy khi hàm trong bong bóng kết thúc làm test hỏng. Helper `run` đăng ký `t.Cleanup` để huỷ ctx và chờ `Run` trả về.

## 4. Vì sao không làm cách khác

**`sync.RWMutex` quanh một `map`.** Đúng, nhưng mỗi yêu cầu HTTP phải khoá, và sửa map tại chỗ cho người đọc thấy bảng dở. Đổi cả con trỏ thì người đọc thấy bản cũ hoặc bản mới, không bao giờ nửa này nửa kia.

**Nhận mọi bảng PostgreSQL trả về.** Một lệnh `DELETE` nhầm sẽ làm mọi máy bị 401 trong 10 giây, và máy gửi log coi 401 là lỗi của mình, có thể bỏ log. Giữ bản cũ và kêu thì còn thời gian sửa.

## 5. Thử phá

Đã chạy thử trên bản sao của mã (`go test -overlay`). Chạy `go test -race ./internal/snapshot/`.

1. Trong `checkLimits`, đổi `s.N == 0 && !s.MayBeEmpty` thành `s.N < 0` (lúc viết bài chỉ có `s.N == 0`; `MayBeEmpty` thêm ở 3B cho bảng parser). `TestSnapshot_EmptyTable_T33` và `TestSnapshot_NeverHadOne` đỏ.
2. Trong `refresh`, bỏ `&& time.Since(h.lastFull) < fullReadEvery`. `TestSnapshot_FullReadEvery60s` đỏ.
3. Trong `source.Loader.Load`, bỏ `IsoLevel: pgx.RepeatableRead`. `TestLoader_OneMomentInTime` đỏ (chạy `go test -race -tags integration ./internal/source/`): phiên bản và bảng lệch nhau.

## 6. Tự kiểm

1. Bảng bị từ chối thì "tuổi" của bản đang giữ về 0 hay tiếp tục tăng? Vì sao điều đó quan trọng?

<details><summary>Đáp án</summary>Tiếp tục tăng, vì chỉ bản được nhận hay phiên bản không đổi mới đặt lại <code>confirmed</code>. Sau 60 giây, token lạ nhận 503 thay vì 401: hệ không còn chắc mình biết hết token.</details>

2. PostgreSQL chết và tiến trình khởi động lại. Dữ liệu lấy từ đâu, và `Ready` trả gì?

<details><summary>Đáp án</summary><code>New</code> đọc tệp trong <code>state_dir</code> trước khi ai gọi PostgreSQL. Có tệp tốt thì <code>Get</code> có dữ liệu và <code>Ready</code> là true, tuổi tính từ <code>checked_at</code>.</details>

3. Vì sao `save` ghi vào tệp tạm rồi đổi tên, không ghi thẳng vào tệp?

<details><summary>Đáp án</summary>Mất điện giữa lúc ghi thẳng thì còn lại tệp dở, và bản cũ đã mất. Đổi tên là một bước: người đọc thấy tệp cũ hoặc tệp mới, nguyên vẹn.</details>

4. `h.alarmed` là một `map` mà không có khoá. Vì sao được?

<details><summary>Đáp án</summary>Chỉ <code>New</code> (trước khi ai dùng) và goroutine của <code>Run</code> đụng tới nó.</details>
