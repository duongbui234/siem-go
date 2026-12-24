# Bài 01. Giải mã nghiêm ngặt, `go list`, đổi tên theo lỗi biên dịch

## 1. Ticket này làm gì

Target `ingest-gateway` thành `ingest`, `detection-scheduler` thành `jobs`, khoá `ingest.listen_addr` thành `ingest.syslog_tls_addr`. Khoá lạ trong tệp cấu hình giờ làm chương trình không chạy; trước đó nó bị bỏ qua im lặng. Biến môi trường `SIEM_*` lạ chỉ để lại một dòng WARN. Tên ba nhóm đọc Kafka giữ nguyên, vì Kafka nhớ vị trí đã đọc theo tên nhóm.

```console
$ go run ./cmd/siem-go -list-targets
alert-case
event-sink
ingest
jobs
normalizer
```

Đó là kết quả lúc làm ticket 01. Từ ticket 20, `alert-case` đã thành `api` ([bài 20](20-giao-dich-va-upsert.md)).

## 2. Đi theo một đầu vào

Tệp cấu hình của một người chưa biết tên khoá đã đổi, lại gõ thiếu một chữ:

```yaml
ingest:
  listen_addr: :6514        # tên cũ
  tls_crt: /c/ingest.crt    # đúng ra là tls_cert
```

`Load` trong [internal/platform/config/config.go](../../../internal/platform/config/config.go) gộp ba nguồn rồi giải mã:

```go
k := koanf.New(".")
k.Load(confmap.Provider(defaults, "."), nil)  // ingest = {syslog_tls_addr: 127.0.0.1:6514, queue_bytes: …}
k.Load(file.Provider(path), yaml.Parser())    // ingest có thêm listen_addr, tls_crt
// … vòng đọc env: chạy này không có biến SIEM_* nào khớp envKeys
var c Config
unknown, err := decode(k, &c)                 // err = nil, unknown = 2 lỗi
return c, errors.Join(append(unknown, c.validate())...) // validate() = nil, Join bỏ nil → còn 2 dòng
```

Bên trong `decode`:

```go
var meta mapstructure.Metadata
err = k.UnmarshalWithConf("", c, koanf.UnmarshalConf{Tag: "koanf", DecoderConfig: &mapstructure.DecoderConfig{
	DecodeHook:       mapstructure.StringToTimeDurationHookFunc(), // "30s" → time.Duration
	WeaklyTypedInput: true,                                        // "5" → 5
	Metadata:         &meta,
}})
// c.Ingest.SyslogTLSAddr = "127.0.0.1:6514": giá trị của listen_addr KHÔNG vào đâu cả
// meta.Unused = ingest.tls_crt và ingest.listen_addr, thứ tự ngẫu nhiên
slices.Sort(meta.Unused)                      // ["ingest.listen_addr", "ingest.tls_crt"]
for _, key := range meta.Unused {
	unknown = append(unknown, fmt.Errorf("unknown config key %q", key))
}
```

Kết quả:

```text
siem-go: invalid config: unknown config key "ingest.listen_addr"
unknown config key "ingest.tls_crt"
exit status 2
```

`go run` in thêm `exit status 2`; 2 là mã "dùng sai", vì `app.Run` bọc lỗi của `Load` trong `UsageError`.

Đầu vào thứ hai: cấu hình đúng, nhưng môi trường có `SIEM_ADMIN_ADR=:9999` (thiếu chữ D) và `SIEM_PASSWORD_SIEM_APP=x`:

```go
cfg, err := config.Load(env, *configPath)                // nil: biến lạ không phải lỗi
// …
if unknown := config.UnknownEnv(env); len(unknown) > 0 { // ["SIEM_ADMIN_ADR"]
	// SIEM_PASSWORD_… có tiền tố của siemctl → bỏ qua
	log.WarnContext(ctx, "ignoring unknown SIEM_ environment variables", logging.KeyEnvVars, unknown)
}
```

Dòng log (rút gọn, bỏ `time` và `instance_id`):

```json
{"level":"WARN","msg":"ignoring unknown SIEM_ environment variables","target":"jobs","env_vars":["SIEM_ADMIN_ADR"]}
```

Chỉ có tên. Giá trị không bao giờ vào log: biến gõ sai tên vẫn có thể đang mang mật khẩu.

## 3. Khái niệm Go mới

**Giải mã nghiêm ngặt.** Bài [08 của giai đoạn 0](../giai-doan-0/08-cau-hinh-va-ham-quyet-dinh.md) đã nói thẻ struct. Điều mới: mặc định, bộ giải mã của Go **bỏ qua** khoá không khớp trường nào. `encoding/json` cũng vậy, muốn chặn phải gọi `Decoder.DisallowUnknownFields()`. Ở đây `koanf` dùng thư viện `mapstructure`, và `Metadata.Unused` là danh sách khoá nó không dùng tới, kèm đường dẫn đủ (`ingest.tls_crt`). Trong NestJS đó là `new ValidationPipe({ whitelist: true, forbidNonWhitelisted: true })`.

Bẫy: `mapstructure` so tên khoá **không phân biệt hoa thường**. `TLS_Cert` vẫn vào `tls_cert`, không bị coi là lạ. Nhưng `Admin:` viết hoa thì bị báo, vì mặc định đã tạo sẵn khoá `admin`, bộ giải mã lấy khoá khớp đúng và bỏ khoá kia.

**`go list`.** Hỏi bộ công cụ Go về gói và module, gần với `npm ls`. Bốn câu đã dùng ở ticket này:

```console
$ go list ./internal/platform/...                        # có những gói nào
github.com/duongbui234/siem-go/internal/platform/config
…
$ go list -m -f '{{.Dir}}' github.com/knadh/koanf/v2     # mã của phụ thuộc nằm ở đâu, để mở ra đọc
$ go list -m -f '{{.Indirect}}' github.com/go-viper/mapstructure/v2
false                                                    # trước ticket là "// indirect" trong go.mod
$ go list -f '{{join .Imports "\n"}}' ./internal/platform/config   # gói này import gì
```

`-f` nhận một mẫu `text/template` chạy trên struct mô tả gói. `-m` hỏi về module thay vì gói. Khi mã của mình bắt đầu `import` một thư viện trước đó chỉ được kéo theo, `go mod tidy` bỏ chữ `// indirect`.

**Đổi tên theo lỗi biên dịch.** Đổi `Ingest.ListenAddr` thành `SyslogTLSAddr` rồi chạy `go vet ./...`, trình biên dịch chỉ ngay chỗ còn dùng tên cũ:

```text
internal/ingest/gateway.go:123:17: ic.ListenAddr undefined (type config.Ingest has no field or method ListenAddr)
```

Hai giới hạn:

- `go build ./...` không biên dịch tệp test. `go vet` thì có, nhưng tệp mang `//go:build integration` chỉ được nhìn khi thêm `-tags integration`.
- **Chuỗi thì trình biên dịch không thấy.** `"ingest-gateway"` hay `"SIEM_INGEST_LISTEN_ADDR=…"` vẫn biên dịch được. Chúng được tìm bằng `git grep` và bằng test (`TestRun_ListTargets`, bảng kiến trúc). TypeScript cũng thế, trừ khi chuỗi nằm trong một union type.

## 4. Vì sao không làm cách khác

**Tự giữ danh sách khoá hợp lệ.** Một `map[string]bool` cạnh struct, hoặc tự duyệt thẻ bằng `reflect`. Đó là nguồn sự thật thứ hai: nó có thể khác bộ giải mã về hoa thường hay struct lồng, và sẽ có ngày một khoá được báo là hợp lệ mà không đổ vào đâu.

**Biến môi trường lạ cũng là lỗi.** Kubernetes tự đặt `SIEM_API_SERVICE_HOST` cho mọi pod khi có service tên `siem-api`. Tiến trình sẽ không khởi động vì một biến không ai gõ.

**Giữ tên cũ làm bí danh.** Chưa ai cài siem-go, nên bí danh chỉ là mã phải nuôi mãi. Khoá cũ giờ báo lỗi và nêu đúng tên nó.

## 5. Thử phá

Đã thử cả ba:

1. Trong `decode`, bỏ dòng `Metadata: &meta,`. `TestLoad_UnknownKeyRejected` đỏ cả sáu ca, ví dụ `Load("ingest:\n  tls_crt: /c/ingest.crt\n") = nil`.
2. Đổi `const Group = "normalizer"` trong `normalize/service.go` thành `"normalize"`. `TestConsumerGroups_Frozen` đỏ. Ngoài đời: nhóm mới không có vị trí đã đọc, `normalizer` đọc lại 72 giờ log.
3. Trong `UnknownEnv`, bỏ `|| slices.Contains(siemctlOnly, name)` và cả dòng khai `siemctlOnly` (Go không biên dịch biến khai mà không dùng). `TestUnknownEnv` đỏ, thừa `SIEM_CLICKHOUSE_ADMIN_USER`, `SIEM_CLICKHOUSE_ADMIN_PASSWORD`, `SIEM_POSTGRES_ADMIN_DSN`.

## 6. Tự kiểm

1. Người vận hành giữ tệp cũ có `ingest.listen_addr: :6514`. Nếu khoá lạ vẫn bị bỏ qua thì cửa syslog nghe ở đâu?
2. Vì sao khoá lạ là lỗi mà biến môi trường lạ chỉ là cảnh báo?
3. `go build ./...` xanh sau khi đổi tên một trường. Đã chắc không còn chỗ dùng tên cũ chưa?

<details>
<summary>Đáp án</summary>

1. Ở mặc định `127.0.0.1:6514`: chỉ máy đó nối được, mọi nguồn bên ngoài bị từ chối, và log khởi động không báo gì.
2. Tệp cấu hình chỉ người vận hành viết. Môi trường còn có người khác viết vào (Kubernetes, shell dùng chung với `siemctl`).
3. Chưa. Tệp test, tệp có build tag, và chuỗi trong mã đều lọt. Chạy `go vet -tags integration ./...` rồi `git grep` tên cũ.

</details>
