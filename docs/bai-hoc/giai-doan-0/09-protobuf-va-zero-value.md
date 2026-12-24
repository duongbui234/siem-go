# Bài 09: Mã sinh từ protobuf, zero value, `errors.As`

> **Từ ticket 20 của giai đoạn 1:** gói `alertcase` và target `alert-case` đã gỡ. Phần nói về chúng trong bài mô tả mã ở commit `bd56294`. Cách ghi cảnh báo hiện tại ở [bài 20](../giai-doan-1/20-giao-dich-va-upsert.md).

## 1. Ticket này làm gì

Mỗi bản ghi trên Kafka giờ mang hai trường mới: `install_id` (bản cài nào ghi nó) và `source_auth` (nguồn được xác thực bằng gì). Bên đọc (`normalizer`, `event-sink`, `alert-case`) gặp mã của bản cài khác thì **dừng**, không ghi gì, không commit. Khai mã đó ở `install.accept_ids` thì chạy tiếp và đọc đủ.

```sh
make lab-up
go test -count=1 -tags integration -run InstallMismatch ./internal/e2e/ ./internal/sink/
```

Lỗi người vận hành thấy:

```text
record carries install_id 0b9d6c1e-52a4-4f0f-8a37-c1d2e3f40516, this installation is 6f1c2a9e-0d4b-4c7a-9b1e-2f5a8c3d7e10 (topic ingest.raw, partition 3, offset 42)
```

## 2. Đi theo một đầu vào

Đầu vào: một bản ghi `ingest.raw` do **bản cài khác** ghi (mã `0b9d…`), nằm giữa hai bản của mình (`6f1c…`).

Cửa nhận đóng mã vào từng bản ghi (`internal/ingest/envelope/envelope.go`, `Build`):

```go
InstallId:  c.Install[:],   // uuid.UUID là [16]byte; [:] biến mảng thành slice 16 byte
SourceAuth: c.Auth,         // SOURCE_AUTH_MTLS = 2, gateway đặt từ chứng chỉ của kết nối
```

`normalizer` đọc nó (`internal/normalize/normalize.go`, `Process`):

```go
var env ingestv1.RawRecord
proto.Unmarshal(r.Value, &env)          // env.InstallId = 16 byte "0b9d…"

switch err := n.gate.Check(env.GetInstallId()); {   // *MismatchError, vì "0b9d…" ≠ "6f1c…"
case errors.Is(err, install.ErrMalformed):          // không: mã đủ 16 byte
	return n.dead(r, tid, StageNormalize, reasonInstall), nil
case err != nil:                                    // có: vào đây
	return Result{}, fmt.Errorf("%w (topic %s, partition %d, offset %d)", err, r.Topic, r.Partition, r.Offset)
}
```

`Gate.Check` (`internal/platform/install/gate.go`):

```go
got, err := uuid.FromBytes(id)      // 16 byte → được; 0 hay 15 byte → ErrMalformed
switch {
case got == g.id:                   // không. Mảng [16]byte so được bằng ==
	return nil
case slices.Contains(g.accept, got): // không: accept_ids rỗng
	// …
default:
	return &MismatchError{Got: got, Want: g.id}     // nhánh chạy
}
```

Lỗi đi ngược lên `Service.handle` (`service.go`). Hàm này xử lý **cả lô** rồi mới ghi:

```go
for _, r := range recs {                  // lô 3 bản
	res, err := s.n.Process(ctx, …)       // bản 0: được; bản 1: lỗi
	if err != nil {
		return err                        // thoát ở đây: bản 0 chưa được produce
	}
	// …gom vào out
}
s.produce(ctx, p, out)                    // không tới được
s.cons.Commit(cctx, recs...)              // không tới được
```

Kết quả: `events.norm` trống, topic lỗi trống, offset đứng yên. Khởi động lại năm lần vẫn y vậy.

`event-sink` làm cùng cách trong `Writer.Write` (`internal/sink/writer/writer.go`): giải mã hết lô, lỗi không phải `*row.Reject` thì trả ngay, trước `sendDead` và `insert`. `alert-case` trước đây giải mã và ghi từng bản một, nên ticket này tách ra `Loop.decode` (giải mã hết lô) rồi mới tới `handle`.

## 3. Khái niệm Go mới

### Mã sinh từ protobuf

Sửa tệp `.proto`, chạy `make proto-gen`, `buf` sinh lại `gen/…/*.pb.go`. Không sửa tay các tệp đó. Mỗi trường có một **số**, và trên dây chỉ có số, không có tên:

```protobuf
bytes install_id = 20;
SourceAuth source_auth = 21;
```

Mã sinh cho mỗi trường một hàm `GetX` chịu được con trỏ `nil`:

```go
func (x *RawRecord) GetInstallId() []byte {
	if x != nil {
		return x.InstallId
	}
	return nil
}
```

Trong Go, gọi method trên con trỏ `nil` là hợp lệ, miễn method không đọc trường qua nó. TypeScript muốn vậy phải viết `rec?.installId`.

`enum` của protobuf thành một kiểu số riêng, **không** phải danh sách đóng. `SourceAuth(99)` vẫn là giá trị hợp lệ của kiểu đó và đọc từ Kafka lên được. Vì vậy `Process` kiểm cả "bằng 0" lẫn "không có tên trong `SourceAuth_name`". `enum` của TypeScript cũng không chặn số lạ, nhưng Go còn không có kiểu union để trình biên dịch nhắc.

### Zero value

Biến chưa gán trong Go có sẵn giá trị "không": `0`, `""`, `false`, `nil`. Không có `undefined`. Protobuf 3 đi theo: trường bằng zero value **không được ghi ra**.

```go
proto.Marshal(&ingestv1.RawRecord{SourceId: "web01"})
// 22 05 77 65 62 30 31                          (chỉ có source_id)
proto.Marshal(&ingestv1.RawRecord{SourceId: "web01", SourceAuth: 0, InstallId: []byte{}})
// 22 05 77 65 62 30 31                          (y hệt: zero value không chiếm byte nào)
proto.Marshal(&ingestv1.RawRecord{SourceId: "web01", SourceAuth: 2, InstallId: mine[:]})
// 22 05 77 65 62 30 31 a2 01 10 6f 1c … 10 a8 01 02
//                      └ trường 20, dài 16 byte      └ trường 21 = 2
```

Hệ quả: bên đọc **không phân biệt được** "bên ghi quên đặt" với "bên ghi đặt 0". Nên giá trị 0 của mọi enum được dành làm "chưa biết" (`SOURCE_AUTH_UNSPECIFIED`), và bản ghi mang nó bị coi là hỏng. Nếu 0 là `TOKEN` thì bản ghi quên đặt sẽ tự nhận là đã xác thực bằng token.

Đọc bản ghi cũ (không có trường 20) cũng không lỗi: `InstallId == nil`, `len` bằng 0, rồi `Check` trả `ErrMalformed`. Ngược lại, chương trình cũ đọc bản ghi mới thì bỏ qua số 20 và 21. Đó là lý do thêm trường không phá gì, và `buf breaking` cho qua.

### Kiểu lỗi riêng và `errors.As`

`error` là interface một method. Lỗi nào cần mang dữ liệu thì làm struct:

```go
type MismatchError struct{ Got, Want uuid.UUID }

func (e *MismatchError) Error() string { … }
```

Bọc bằng `%w` thì lỗi gốc còn nguyên bên trong, lấy lại được bằng `errors.As`:

```go
wrapped := fmt.Errorf("%w (topic %s, …)", g.Check(other[:]), "ingest.raw")
var m *install.MismatchError
errors.As(wrapped, &m)   // true, m.Got = 0b9d6c1e-…

// Go 1.26: cùng việc đó, không cần khai biến trước.
m, ok := errors.AsType[*install.MismatchError](wrapped)   // ok = true
```

Mã của repo dùng `errors.AsType` (`consume.go`, `writer.go`); bước `modernize` của `make check` bắt đổi sang nó.

Đổi `%w` thành `%v` thì chữ in ra giống hệt, nhưng `errors.As` trả `false`, `m` vẫn `nil`. Đây là bẫy hay gặp nhất: nhìn log không thấy khác.

- `errors.Is(err, install.ErrMalformed)`: hỏi "có phải đúng **giá trị** lỗi này không".
- `errors.As` và `errors.AsType`: hỏi "trong chuỗi có lỗi **kiểu** này không", và đưa nó ra.

So với NestJS: `errors.AsType` giống `if (err instanceof MismatchError)`, còn `%w` giống `new Error(msg, { cause: err })`. Khác là Go đi dọc chuỗi `cause` giúp.

## 4. Vì sao không làm cách khác

**Đẩy bản ghi lạ vào topic lỗi rồi đi tiếp.** Mã lạ không phải một bản ghi xấu lẻ loi mà là dấu hiệu hai bản cài đang dùng chung topic, hay cấu hình sai. Đi tiếp thì toàn bộ luồng của bản cài kia bị đổ vào topic lỗi, commit qua, và người vận hành chỉ thấy một số đếm tăng. Dừng lại thì dữ liệu còn nguyên trong Kafka tới hết hạn giữ (72 giờ).

**Dừng ngay ở bản lạ, giữ phần đã làm trước nó.** Đã thử (mục 5): `events.norm` nhận bản đầu rồi mới dừng. Nếu phần đó được ghi mà offset chưa commit, mỗi lần bộ quản lý tiến trình khởi động lại là thêm một dòng trùng. Kiểm cả lô trước thì không có gì để trùng.

`install_id` chỉ chặn **nhầm cấu hình**. Kẻ ghi được vào Kafka đọc được topic, nên chép được mã. Chặn kẻ đó là việc của mTLS và quyền theo topic (giai đoạn 5, T-29).

## 5. Thử phá

Cả ba đã chạy thử, rồi trả mã về như cũ.

1. Trong `Process` (`normalize.go`), đổi `case errors.Is(err, install.ErrMalformed):` thành `case err != nil:` và xoá nhánh dưới. `go test -run TestProcess_InstallID ./internal/normalize/`:

   ```text
   --- FAIL: TestProcess_InstallID/mã_lạ
       install_test.go:55: Process = <nil>, muốn *MismatchError của 0b9d6c1e-…
   ```

2. Trong `Loop.decode` (`alertcase/consume`), gặp mã lạ thì trả `out[:i]` kèm lỗi, và cho `Run` xử lý phần đó trước khi trả lỗi. `go test -run ForeignInstall ./internal/alertcase/consume/`:

   ```text
   consume_test.go:299: đã ghi 1 cảnh báo, commit [5]; muốn không gì
   ```

3. Trong `Service.handle` (`normalize/service.go`), gọi `s.produce` và `Commit` cho `out` trước `return err`. `go test -tags integration -run InstallMismatch ./internal/e2e/`:

   ```text
   install_test.go:116: …-events.norm có 1 bản ghi, muốn 0
   install_test.go:125: normalizer đã commit tới 1 ở partition 1, muốn chưa nhích
   ```

## 6. Tự kiểm

1. Vì sao `source_auth = 0` không được mang nghĩa `TOKEN`?

<details><summary>Đáp án</summary>Zero value không được ghi ra dây, nên "quên đặt" và "đặt 0" giống hệt nhau. Bên ghi quên đặt sẽ được coi là đã xác thực bằng token.</details>

2. `var r *ingestv1.RawRecord` rồi gọi `r.GetInstallId()` thì sao? Còn `r.InstallId`?

<details><summary>Đáp án</summary><code>GetInstallId()</code> trả <code>nil</code>, vì hàm kiểm <code>x != nil</code>. Đọc thẳng <code>r.InstallId</code> thì panic.</details>

3. Người vận hành khai `accept_ids` cho `normalizer` mà quên `event-sink` (chạy riêng, cấu hình riêng). Chuyện gì xảy ra?

<details><summary>Đáp án</summary><code>normalizer</code> chép mã lạ sang sự kiện, nên <code>event-sink</code> gặp nó và dừng. Không mất dữ liệu; khai thêm rồi chạy lại. Chỉ gỡ <code>accept_ids</code> khi <code>events.norm</code> hết lag.</details>

4. Vì sao `Check` trả `ErrMalformed` cho mã 15 byte thay vì `*MismatchError`?

<details><summary>Đáp án</summary>Đó là một bản ghi hỏng, không phải một bản cài khác. Nó vào topic lỗi và partition đi tiếp; dừng cả đường vì một bản ghi rác là tự làm mình ngừng phục vụ.</details>
