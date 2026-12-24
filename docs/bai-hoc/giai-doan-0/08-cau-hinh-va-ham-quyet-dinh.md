# Bài 08. Thẻ struct, `errors.Join` và hàm quyết định thuần

> **Từ ticket 20 của giai đoạn 1:** gói `alertcase` và target `alert-case` đã gỡ. Chỗ bài nói `alert-case`, giờ đọc là `api` (hàm `checkStore`). Cách ghi cảnh báo hiện tại ở [bài 20](../giai-doan-1/20-giao-dich-va-upsert.md).

## 1. Ticket này làm gì

Mỗi bản cài có một mã (`install.id`) và một kiểu cài (`single`, `lab`, `cluster`). Mã nằm ở ba chỗ: cấu hình, PostgreSQL và ClickHouse. `siemctl migrate up` ghi nó ở lần cài đầu; về sau ba chỗ lệch nhau thì không chương trình nào chạy tiếp. PostgreSQL gom về một schema `siem` với role `siem_app`.

```console
$ go run ./cmd/siem-go -target=all
siem-go: invalid config: install.id (SIEM_INSTALL_ID) is not set: copy the id printed by siemctl migrate up
install.profile (SIEM_INSTALL_PROFILE) is not set: want single, lab or cluster
…
exit status 2

$ make migrate                                     # lab: mã nằm trong deploy/lab/siem.yaml
$ SIEM_INSTALL_ID=0b9d6c1e-52a4-4f0f-8a37-c1d2e3f40516 make migrate
siemctl: install identity, nothing was changed: install id mismatch: install.id in the configuration has 0b9d6c1e-… but PostgreSQL has 7a1e4c52-…
install id mismatch: install.id in the configuration has 0b9d6c1e-… but ClickHouse has 7a1e4c52-…
```

## 2. Đi theo một đầu vào

Tình huống: bản cài đã chạy với mã `6f1c2a9e…`, rồi ai đó gắn nhầm một ổ trống vào ClickHouse. PostgreSQL vẫn là cái cũ. `up` trong [internal/siemctl/siemctl.go](../../../internal/siemctl/siemctl.go) đọc ba chỗ, rồi giao cho `resolveInstall` trong [install.go](../../../internal/siemctl/install.go) quyết:

```go
state := installState{
	config:        6f1c2a9e,      // install.id trong YAML
	postgres:      6f1c2a9e,      // install.Load đọc bảng siem.install
	store:         uuid.Nil,      // m.InstallID: database chưa có bảng install
	profile:       "lab",
	storedProfile: "lab",
	newStore:      false,         // không có cờ -new-store
}

func resolveInstall(s installState, newID func() (uuid.UUID, error)) (installPlan, error) {
	// …
	for _, k := range known {                 // cấu hình, PostgreSQL, ClickHouse
		switch {
		case k.id == uuid.Nil:                // vòng 3 (ClickHouse): vào nhánh này, bỏ qua
		case id == uuid.Nil:
			id, first = k.id, k.where         // vòng 1: id = 6f1c2a9e, first = "install.id in the configuration"
		case k.id != id:                      // vòng 2: 6f1c2a9e == 6f1c2a9e → không vào
			errs = append(errs, /* install id mismatch */)
		}
	}
	if s.postgres != uuid.Nil && s.profile != s.storedProfile { // "lab" == "lab" → không vào
		// …
	}
	// errs rỗng, PostgreSQL có mã, kho trống, không có -new-store → VÀO
	if len(errs) == 0 && s.postgres != uuid.Nil && s.store == uuid.Nil && !s.newStore {
		errs = append(errs, /* … if this store is really new, run again with -new-store */)
	}
	if len(errs) > 0 {
		return installPlan{}, errors.Join(errs...) // trả ở đây; newID không được gọi
	}
	// …
}
```

`up` nhận lỗi và dừng **trước** `m.Up`: ClickHouse mới không có thêm bảng nào. Thêm `-new-store` thì `newStore: true`, điều kiện trên sai, hàm trả `installPlan{id: 6f1c2a9e, writeStore: true}`: chỉ ghi vào kho.

## 3. Khái niệm Go mới

**Thẻ struct (struct tag).** Chuỗi sau mỗi trường là siêu dữ liệu mà thư viện đọc lúc chạy:

```go
type Install struct {
	ID         string          `koanf:"id"`
	Profile    install.Profile `koanf:"profile"`
	DesignEPS  int             `koanf:"design_eps"`
	// …
}
```

`koanf` đọc thẻ để biết khoá `install.design_eps` trong YAML đổ vào trường nào, và tự đổi chuỗi `"5"` từ biến môi trường thành số `5`. Gần giống decorator `@Expose({ name: 'design_eps' })` của `class-transformer`, nhưng thẻ chỉ là chuỗi: không có mã nào chạy khi khai, và gõ sai thẻ thì trình biên dịch không biết. `TestLoad` là thứ bắt được.

Trường phải viết hoa (xuất khẩu) thì thư viện mới gán được. Viết thường thì bị bỏ qua, không báo lỗi.

**`errors.Join`.** Gộp nhiều lỗi thành một, mỗi lỗi một dòng. `errors.Join()` của một danh sách rỗng là `nil`, nên viết được thế này mà không cần `if len(errs) > 0`:

```go
missing := func(cond bool, key, env, hint string) {
	if cond {
		errs = append(errs, fmt.Errorf("%s (%s) is not set: %s", key, env, hint))
	}
}
missing(in.Profile == "", "install.profile", /* … */)
// …
return errors.Join(errs...)   // nil khi đủ
```

`errors.Is` và `errors.As` vẫn tìm được từng lỗi bên trong. Gần với `AggregateError` của JavaScript; `class-validator` cũng gom lỗi như vậy trước khi trả 400.

Bẫy: `missing` là hàm ẩn danh sửa biến `errs` bên ngoài (closure), giống JavaScript. `errs = append(…)` gán lại chính biến đó, không phải bản sao.

**Hàm quyết định thuần.** `up` làm nhiều việc: khoá, đọc ba hệ, ghi ba hệ. Phần khó là **quyết** ghi gì, nên nó được tách thành hàm chỉ nhận giá trị và trả giá trị. Không kết nối, không file, không đồng hồ; cả `uuid.NewRandom` cũng được truyền vào:

```go
plan, err := resolveInstall(state, uuid.NewRandom)                 // thật
got, err := resolveInstall(s, func() (uuid.UUID, error) { return fresh, nil }) // test: biết trước mã sinh ra
```

Nhờ vậy cả bảng quyết định của LLD 02 mục 3.3 thành một test dạng bảng 17 hàng, chạy trong vài mili giây, không cần lab. Trong NestJS bạn sẽ mock ba repository; ở đây không có gì để mock.

**Zero value làm "chưa có".** `uuid.UUID` là mảng 16 byte; `uuid.Nil` là 16 byte 0, cũng là giá trị khi không gán gì. `installState{profile: install.Lab}` nghĩa là "cả ba chỗ trống" mà không phải viết ba trường. Đổi lại, mã toàn 0 không dùng làm mã thật được, và `config` từ chối nó.

## 4. Vì sao không làm cách khác

**Chỉ ghi mã vào PostgreSQL.** Gắn nhầm ổ ClickHouse thì không ai biết: dữ liệu mới ghi vào kho trống, tìm kiếm thấy như mất sạch dữ liệu cũ.

**Ghi PostgreSQL trước, kho sau.** Chết giữa chừng sẽ để lại "PostgreSQL có mã, kho trống", đúng hình của gắn nhầm ổ. Người vận hành phải đoán. Ghi kho trước thì hai tình huống không bao giờ giống nhau.

**Không khoá gì khi ghi.** Hai `siemctl migrate up` chạy cùng lúc trên bản cài mới sẽ sinh hai mã và ghi cả hai vào kho; lần chạy sau nào cũng lỗi "more than one install id". `pg_advisory_lock` trên một kết nối quản trị là đủ, đóng kết nối là nhả.

## 5. Thử phá

Đã thử cả ba:

1. Trong `resolveInstall`, bỏ `&& !s.newStore`. `TestResolveInstall` đỏ ở hai hàng `… với -new-store`.
2. Cho `MissingInstall` trả `errs[0]` thay vì `errors.Join`. `TestMissingInstall/trống_cả_mục` và `TestRun_MissingInstallIsUsageError` đỏ: lỗi chỉ nêu `install.id`, người vận hành phải sửa từng mục một.
3. Xoá dòng `REVOKE … ON siem.install` trong `migrations/postgres/siem/00001_quyen.sql`. `TestAppRole_CannotChangeSchema_T12` đỏ: `siem_app: UPDATE siem.install SET profile = 'single': lỗi <nil>`.

## 6. Tự kiểm

1. Vì sao `siemctl` không đòi `install.id` còn `siem-go` thì đòi?
2. `var errs []error; return errors.Join(errs...)` trả gì?
3. `alert-case` kiểm mã ở đâu, và database trống thì lỗi nói gì?

<details>
<summary>Đáp án</summary>

1. Lần cài đầu chưa có mã nào; `siemctl` là bên sinh ra và in nó.
2. `nil`. `errors.Join` không có lỗi nào khác `nil` thì trả `nil`.
3. Trong `New`, qua `checkInstall`, trước khi mở cổng hay đọc Kafka. Bảng chưa có dòng nào: `this database has no install id: run siemctl migrate up`.

</details>
