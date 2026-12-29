# Bài 02. Lỗi canh gác, giao dịch giữ khoá, và đọc lỗi của PostgreSQL

> Ticket 03 đổi `write` từ `pgx.BeginFunc` sang tự gọi `Begin` và `Commit`, để tách được lỗi của `COMMIT` ([bài 03](03-ngau-nhien-va-bam.md)). Thứ tự các câu lệnh không đổi.

## 1. Ticket này làm gì

Nguồn log giờ tạo, sửa và xem được bằng `siemctl source`, dữ liệu nằm trong bốn bảng PostgreSQL mới. Chưa tiến trình nào đọc chúng. Gói mới [internal/source](../../../internal/source/source.go) là nơi duy nhất viết SQL lên các bảng đó.

Chạy thử trên lab đã `make migrate`:

```console
$ make build
$ eval "$(make -s lab-env)"
$ bin/siemctl source create bastion -parser sshd
source bastion created
$ bin/siemctl source create web-09 -parser syslog3164 -tz Asia/Ho_Chi_Minh
source web-09 created
$ bin/siemctl source list
SOURCE   PARSER      TIMEZONE          CLASS  CREATED               MASK
bastion  sshd        UTC               0      2026-12-24T09:38:39Z  on
web-09   syslog3164  Asia/Ho_Chi_Minh  0      2026-12-24T09:38:39Z  on
```

Lời báo `source bastion created` đi ra stderr. Stdout chỉ có dữ liệu người dùng hỏi, như bảng của `list`.

## 2. Đi theo một đầu vào

Đầu vào: kho đã có `bastion`, số phiên bản đang là 1, và ta gõ lại đúng lệnh tạo nó:

```console
$ bin/siemctl source create bastion -parser sshd
siemctl: create source "bastion": already exists
$ echo $?
1
```

**Bước 1, đọc dòng lệnh** (`parseSourceCommand`, tệp [internal/siemctl/source.go](../../../internal/siemctl/source.go)). `Run` đã cắt chữ `source`:

```go
cmd := sourceCommand{verb: args[0]} // args = [create bastion -parser sshd] → verb "create"
rest := args[1:]                    // [bastion -parser sshd]
// …
cmd.id, rest = rest[0], rest[1:]    // id "bastion", còn [-parser sshd]
// … flags.Parse(rest) → *parser = "sshd"
flags.Visit(func(f *flag.Flag) {    // chỉ đi qua cờ đã gõ: một mình "parser"
	switch f.Name {
	case "parser":
		cmd.change.Parser = parser  // vào
	// "tz", "class" không gõ → Timezone và StorageClass vẫn nil
	}
})
```

Sau đó `runSource` nối PostgreSQL, tạo `Store` với ba parser `[sshd syslog3164 syslog5424]`, và gọi `CreateSource` với `{ID: "bastion", Parser: "sshd", Timezone: "UTC", StorageClass: 0}`.

**Bước 2, giao dịch** (`CreateSource` và `write`, tệp `internal/source/source.go`):

`check(&src.Timezone, &src.StorageClass)` trả `nil`: cả hai hợp lệ. Parser được xét bên trong giao dịch (`checkParser`), vì từ 3B nó có thể là parser người vận hành thêm, nằm ở `siem.parsers`. `CreateSource` gọi `write` với một hàm `fn`; `write` mở giao dịch bằng `pgdb.Transact` (`internal/platform/pgdb/tx.go`) rồi chạy, theo thứ tự:

```go
tx, err := db.Begin(ctx)                                                       // BEGIN (trong Transact)
// …
defer func() { _ = tx.Rollback(ctx) }()                                        // chạy khi Transact trả về
tag, err := tx.Exec(ctx, "UPDATE siem.config_versions SET version = version + 1 WHERE kind = 'sources'")
// version 1 → 2, chưa commit; dòng này bị khoá tới hết giao dịch
// …
if tag.RowsAffected() != 1 {                                                   // 1 → không vào
// …
if err := fn(tx); err != nil {                                                 // fn lỗi → vào, trả err
	return err
}
```

```go
// fn, trong CreateSource:
var n int
if err := tx.QueryRow(ctx, "SELECT count(*) FROM siem.sources").Scan(&n); err != nil { // n = 1
	return err
}
if n >= MaxSources {                                                           // 1 >= 10000: không vào
	return fmt.Errorf("%w: %d sources", ErrTooMany, n)
}
_, err := tx.Exec(ctx,
	"INSERT INTO siem.sources (source_id, parser, timezone, storage_class) VALUES ($1, $2, $3, $4)",
	src.ID, src.Parser, src.Timezone, src.StorageClass)
// PostgreSQL: duplicate key value violates unique constraint "sources_pkey" (SQLSTATE 23505)
return err
```

`fn` trả lỗi nên `Transact` trả về trước `Commit`, và `defer` gọi `ROLLBACK`: số phiên bản trở về 1. Không có gì được ghi. Từ ticket 3A-02, `siemctl` gọi cả việc này bên trong một giao dịch có dòng kiểm toán; khi đó `BEGIN` ở đây là một savepoint, và lỗi thì cũng không có dòng kiểm toán nào.

**Bước 3, đổi lỗi** (`constraintError`):

```go
var pgErr *pgconn.PgError
if !errors.As(err, &pgErr) {      // err là PgError → không vào, pgErr đã trỏ tới nó
	return err
}
switch pgErr.ConstraintName {     // "sources_pkey"
case "sources_pkey":
	return ErrExists              // bỏ lỗi của PostgreSQL, trả lỗi của gói
```

```go
return fmt.Errorf("create source %q: %w", src.ID, constraintError(err))
// → `create source "bastion": already exists`, và errors.Is(…, ErrExists) đúng
```

**Bước 4, mã thoát.** `asUsage` hỏi `errors.Is` với bốn lỗi "giá trị sai". `ErrExists` không nằm trong đó, nên lỗi đi ra nguyên vẹn và `ExitCode` trả 1. Gõ `-parser nginx` thì `checkParser` ở bước 2 trả `ErrUnknownParser`, giao dịch huỷ cùng số phiên bản vừa tăng, và mã thoát là 2.

## 3. Khái niệm Go mới

`errors.Is` và `%w` đã nói ở [bài 19 của giai đoạn 0](../giai-doan-0/19-loi-canh-gac.md), `errors.As` ở [bài 09](../giai-doan-0/09-protobuf-va-zero-value.md), giao dịch pgx ở [bài 13](../giai-doan-0/13-giao-dich-pgx.md). Bài này ghép chúng lại.

### Đổi lỗi ở biên của gói

`siemctl` không cần biết SQL. Gói `source` đọc lỗi của PostgreSQL rồi đổi thành lỗi canh gác của mình:

```go
var (
	ErrExists = errors.New("already exists")
	ErrTooMany = errors.New("limit reached")
	// …
)
```

`errors.As(err, &pgErr)` đi theo chuỗi bọc, tìm một lỗi có kiểu `*pgconn.PgError` và gán vào `pgErr`. Trong đó có `Code` (mã SQLSTATE) và `ConstraintName`. Ta hỏi tên ràng buộc, không chỉ hỏi mã: 23505 nghĩa là "trùng khoá" của **bất kỳ** bảng nào, còn `sources_pkey` chỉ có một nghĩa. PostgreSQL tự đặt tên này theo tên bảng và cột.

Trong NestJS, chỗ tương đương là một exception filter đổi `QueryFailedError` có `code === '23505'` thành `ConflictException`.

Bẫy: `%v` thay cho `%w` cho ra **đúng câu chữ đó** nhưng cắt chuỗi bọc, nên `errors.Is` trả sai.

### Khoá một dòng để các lệnh ghi xếp hàng

Trần 10.000 nguồn là "đếm rồi mới chèn". Hai lệnh chạy cùng lúc có thể cùng đếm ra 9.999. `write` chặn điều đó bằng cách làm câu `UPDATE` **trước** mọi việc khác:

```text
lệnh A                                lệnh B
BEGIN                                 BEGIN
UPDATE config_versions  (khoá dòng)   UPDATE config_versions → đứng chờ A
count → 9999                          …
INSERT                                …
COMMIT                  (nhả khoá)    → chạy tiếp
                                      count → 10000, thấy cả dòng của A
                                      ErrTooMany → ROLLBACK
```

Dòng `count → 10000` đúng là nhờ mức cô lập mặc định của PostgreSQL (Read Committed): mỗi câu lệnh nhìn dữ liệu đã commit tại lúc **câu đó** bắt đầu, không phải lúc giao dịch bắt đầu.

So với TypeORM, đây là `pessimistic_write`, chỉ khác là khoá lấy bằng chính câu ta đằng nào cũng phải chạy.

### Con trỏ để nói "không đưa"

```go
type Change struct {
	Parser       *string
	Timezone     *string
	StorageClass *int
}
```

Lớp thời hạn 0 là một lớp thật, nên kiểu `int` không nói được "đừng đổi". `*int` nói được: `nil` là không đổi, con trỏ tới 0 là đổi thành 0. pgx gửi `nil` thành `NULL`, và `coalesce($4, storage_class)` giữ giá trị đang có.

TypeScript có `Partial<Source>` với `undefined`. Go không có `undefined`: mọi biến đều có zero value.

Phía dòng lệnh có cùng vấn đề, và `flags.Visit` giải nó: nó chỉ đi qua cờ người dùng đã gõ. `flags.VisitAll` đi qua mọi cờ, kể cả cờ còn giá trị mặc định.

## 4. Vì sao không làm cách khác

**Kiểm tên nguồn bằng regexp trong Go.** Bảng đã có `CHECK` làm việc đó, và nó chặn cả dòng chèn tay bằng `psql`. Thêm bản thứ hai thì hai bản sẽ lệch: Go cho qua một tên mà bảng từ chối, hoặc ngược lại.

**Dùng mức cô lập `SERIALIZABLE` thay cho khoá dòng.** Cũng chặn được hai lệnh cùng chèn, nhưng bên thua nhận lỗi 40001 "không xếp tuần tự được" và phải tự chạy lại giao dịch. Khoá dòng thì bên sau chỉ chờ.

## 5. Thử phá

Đã chạy thử trên bản sao của mã (`go test -overlay`). Chạy `go test -race -tags integration ./internal/source/ ./internal/siemctl/`.

1. Trong `write`, chuyển `fn(tx)` lên **trước** câu `UPDATE`. `TestStore_SourceLimitHoldsUnderConcurrency` đỏ: `2 lệnh tạo được, muốn đúng 1` và `bảng có 10001 nguồn, muốn 10000`. Số lệnh lọt qua đổi theo từng lần chạy.
2. Sửa `case "sources_pkey":` thành tên khác. `TestSourceCreate_RejectsBadInput` đỏ, lỗi thô của PostgreSQL lộ ra: `duplicate key value violates unique constraint "sources_pkey" (SQLSTATE 23505)`.
3. Trong `CreateSource`, đổi `%w` thành `%v` ở câu bọc cuối. `TestSourceCreate_ReservedNames` đỏ: câu chữ vẫn đúng nhưng mã thoát thành 1 thay vì 2.

## 6. Tự kiểm

1. Lệnh tạo hỏng ở `INSERT`. Số phiên bản sau đó là bao nhiêu, và vì sao điều đó quan trọng?

<details><summary>Đáp án</summary>Giữ nguyên, vì câu tăng số nằm cùng giao dịch nên bị huỷ theo. Nếu số tăng mà dữ liệu không đổi thì tiến trình đọc lại vô ích; chiều ngược lại mới nguy hiểm: dữ liệu đổi mà số không tăng thì tiến trình không biết.</details>

2. Kho đang có 9.999 nguồn, hai lệnh tạo chạy cùng lúc. Lệnh sau đứng chờ ở câu nào?

<details><summary>Đáp án</summary>Ở câu <code>UPDATE config_versions</code>, trước khi đếm. Khi được chạy tiếp, nó đếm ra 10.000.</details>

3. Tiến trình bị chiếm, kẻ tấn công dùng kết nối `siem_app` gọi `CreateSource`. Chuyện gì xảy ra?

<details><summary>Đáp án</summary>Câu đầu tiên, <code>UPDATE config_versions</code>, bị từ chối với <code>permission denied</code>: migration <code>00003</code> đã <code>REVOKE</code> quyền ghi. <code>TestAppRole_CannotIssueToken_T05</code> thử từng bảng.</details>

4. Vì sao `NewStore` sao chép slice `parsers`?

<details><summary>Đáp án</summary>Slice chỉ là cái nhìn vào một mảng dùng chung (<a href="../giai-doan-0/07-kieu-rieng.md">bài 07</a>). Giữ thẳng thì người gọi sửa mảng của họ là đổi được danh sách <code>Store</code> chấp nhận.</details>
