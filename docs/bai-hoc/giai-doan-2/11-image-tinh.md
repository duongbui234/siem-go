# Bài 11. Image chỉ có hai binary

## 1. Ticket này làm gì

siem-go chạy được như một bản cài thật trên một máy, bằng hai lệnh: một lệnh sinh cấu hình, một lệnh dựng image rồi chạy. Kafka, ClickHouse, PostgreSQL và siem-go là bốn container; lab vẫn chạy cạnh đó mà không đụng nhau.

```sh
deploy/single/setup.sh $HOME/siem-go-single
make single-up SINGLE_DIR=$HOME/siem-go-single
```

```text
up: siem-go đang chạy, nhưng chưa có nguồn log nào nên http://127.0.0.1:9465/readyz còn 503. Tạo nguồn đầu tiên: …
```

`make single-check` thử cả vòng đời trong một dự án riêng rồi xoá sạch, một tới hai phút.

## 2. Đi theo một đầu vào

Đầu vào: DSN PostgreSQL của `api`, có mật khẩu ở trong. `setup.sh` ghi nó vào `secrets.env` ở máy chủ, và nó phải tới được `api` mà `docker inspect` không thấy. Compose chép nó thành một tệp trong container:

```text
-r-------- 65532/65532  107  secrets/SIEM_API_POSTGRES_DSN
-r-------- 65532/65532  104  secrets/SIEM_POSTGRES_DSN
-r-------- 65532/65532  226  secrets/ingest.key            … và hai mật khẩu ClickHouse
```

Biến môi trường của container chỉ có `SIEM_SECRETS_DIR=/run/secrets`. `app.Run` gọi `WithSecretFiles` trước khi đọc cấu hình:

```go
for _, kv := range env {
	name, value, _ := strings.Cut(kv, "=") // "SIEM_SECRETS_DIR=/run/secrets" → tên, giá trị
	inEnv[name] = true
	if name == EnvSecretsDir { dir = value } // dir = "/run/secrets"
}
if dir == "" { return env, nil }          // không vào: chạy trong container
entries, err := os.ReadDir(dir)           // 5 tệp, xếp theo tên
for _, e := range entries {
	name := e.Name()
	if !strings.HasPrefix(name, "SIEM_") { continue } // chỉ ingest.key vào đây: nó là khoá TLS, không phải biến
	if inEnv[name] { … }                               // không: DSN không có trong môi trường
	value, err := readSecretFile(…)                    // 107 byte
	out = append(out, name+"="+value)                  // env dài thêm một dòng "SIEM_API_POSTGRES_DSN=…"
}
```

Từ đây `config.Load` thấy một biến môi trường như mọi khi. Nó kiểm thêm một điều, vì kiểu cài là `single`:

```go
if strings.Contains(s.value.Reveal(), public) // mật khẩu ngẫu nhiên không chứa giá trị nào của repo → đi tiếp
```

Nếu shell còn giữ `make lab-env` và lọt được vào đây thì nhánh đó chạy, và tiến trình dừng với mã 2:

```text
siem-go: invalid config: api.postgres_dsn: holds a secret published in this repository, which only install.profile=lab may use
```

## 3. Khái niệm Go mới

**Binary tĩnh.** `node app.js` cần Node và `node_modules`. Go biên dịch mọi thứ vào một tệp, gồm cả runtime. Gần như: mặc định, gói `net` có thể gọi hàm phân giải tên của hệ điều hành viết bằng C (cgo), nên binary vẫn cần `libc`:

```text
$ ldd bin/siem-go                      $ ldd siem-go        # lấy ra từ image, build với CGO_ENABLED=0
libc.so.6 => /lib/…/libc.so.6          not a dynamic executable
/lib64/ld-linux-x86-64.so.2
```

`CGO_ENABLED=0` thay phần C đó bằng mã Go. Nhờ vậy image dựng được từ `scratch`, tức là một thư mục rỗng: không shell, không `libc`, không `ls`. Đem binary bên trái vào `scratch` thì được một câu lỗi rất dễ hiểu nhầm:

```text
exec /dong: no such file or directory
```

Tệp có ở đó. Thứ không có là `ld-linux-x86-64.so.2`, chương trình nạp mà binary động nhờ tới.

**Những thứ `scratch` không có mà Go vẫn hỏi tới.** Chứng chỉ gốc (gọi HTTPS ra ngoài): `Dockerfile` chép vào. Dữ liệu múi giờ (`time.LoadLocation("Asia/Ho_Chi_Minh")`): gói `source` đã nhúng bằng `import _ "time/tzdata"`. `/etc/passwd`: không có, nên `USER` phải là số, `65532:65532`.

**`-trimpath`.** Go ghi đường dẫn tệp nguồn vào binary để in trong stack trace. Không có cờ này thì đường dẫn là của máy build:

```text
/home/ddevtk/code/siem-go/…/internal/app/app.go          bin/siem-go
github.com/duongbui234/siem-go/internal/app/app.go       binary trong image
```

**`debug.ReadBuildInfo`.** `go build` trong một cây git tự ghi phiên bản và mã commit vào binary. Xem bằng `go version -m`, hay đọc lúc đang chạy:

```text
mod     github.com/duongbui234/siem-go  v0.1.1-0.20261225081132-5041ba4c8463+dirty
build   vcs.revision=5041ba4c84634fdb2ea231bdaa78ea061f052bc7
build   vcs.modified=true
```

`buildinfo.Version` trong `internal/platform/buildinfo` dùng nó cho số đo `siem_build_info`, nên nhìn `/metrics` là biết đang chạy commit nào. `package.json` thì có `version` do người gõ; ở đây công cụ tự ghi, nên không quên được.

**`-ldflags "-X …"`.** Trong image thì cách trên không dùng được: `.git` không có ở đó, Go ghi `(devel)`. `Dockerfile` nhận mã commit từ bên ngoài và nhờ trình liên kết đặt giá trị cho một biến:

```go
var linked string // -X github.com/duongbui234/siem-go/internal/platform/buildinfo.linked=v0.1.0-17-g5041ba4-dirty
```

`-X` chỉ đặt được biến `string` ở mức gói. Gõ sai tên biến thì không có lỗi nào, biến cứ trống. Vì vậy `single-check` đọc `/metrics` và so với `git describe`.

## 4. Vì sao không làm cách khác

- **Đưa `.git` vào image để Go tự ghi.** Đã thử. Image `golang:alpine` không có lệnh `git` nên vẫn ra `(devel)`. Cài thêm `git` thì ra mã commit, nhưng luôn kèm `+dirty`: `.dockerignore` bỏ khoảng 300 tệp tài liệu và cấu hình, và git coi đó là 300 tệp bị xoá. Thêm nữa, 26 MB lịch sử đi vào mỗi lần build.
- **Để `siem-go` ở mạng Compose rồi mở cổng.** `api` chỉ chịu nghe loopback vì chưa có TLS. Cổng Docker chuyển vào địa chỉ của container, không phải loopback của nó, nên không ai gọi được 8087. `siem-go` chạy thẳng ở mạng máy chủ thì luật đó giữ nguyên.
- **Gắn thẳng `secrets.env` vào container.** Tệp là 0600 của người cài, còn tiến trình là uid 65532: không đọc được. Nới quyền tệp thì ai trên máy cũng đọc được.
- **`docker compose up -d` là đủ.** Compose cho biến của shell thắng tệp `--env-file`. `compose.sh` xoá các biến đó trước. Và đổi `siem.yaml` thì `up -d` không thấy gì khác, để yên container cũ: `up.sh` tạo lại `siem-go` mỗi lần.

## 5. Thử phá

Đã tự thử ngày 25/12/2026. Bốn dòng đầu cần Docker, mỗi lần một tới hai phút.

| Đổi | Thấy gì |
|---|---|
| Bỏ `KAFKA_LOG_FLUSH_INTERVAL_MESSAGES` | `single-check`: chỉ `__consumer_offsets` hỏng, `flush.messages=9223372036854775807`. Năm topic của sản phẩm vẫn đạt vì có cấu hình riêng |
| Đưa một mật khẩu vào `environment` | `single-check`: "bí mật trong docker inspect", nêu cả hai tên cùng giá trị đó |
| Bỏ `KAFKA_LOG_DIRS` | `single-check`: "events.norm là một topic mới: volume không giữ gì" |
| Bỏ `USER 65532:65532` | `up.sh` hỏng. Root trong container đã bị bỏ mọi quyền đặc biệt (`cap_drop: ALL`), nên không đọc nổi tệp 0400 của người khác |
| Không xoá biến của shell trong `compose.sh` | `single-config-check`: bốn chỗ hỏng, trong đó tên dự án thành `khong-phai-toi` |
| Đưa DSN quản trị vào `environment` của `siemctl`, hay vào `secrets` của `siem-go` | `single-config-check` hỏng, nêu tên bí mật. Bản đầu của hai bài không thấy: `siemctl` chỉ sống vài giây nên không ai soi nó |
| Cho `openssl` hỏng ở mật khẩu thứ hai lúc chạy `setup.sh` | Bản đầu ghi mật khẩu rỗng cho `siem_reader` và vẫn thoát 0: `set -e` chỉ nhìn phép gán cuối của `a=$(…) b=$(…)`, và không nhìn vào heredoc. Giờ nó dừng, không ghi tệp |
| `out := env` thay vì chép, trong `WithSecretFiles` | `TestWithSecretFiles_T11`: "ghi vào mảng của người gọi" |
| Bỏ `c.publicSecrets()` | `TestLoad_PublicSecretsRefused_T11`: "Load() = nil, muốn từ chối bí mật đã công khai" |
| Kiểu `single` không đòi `flush.messages` | `TestGuard_SingleNeedsFlush_INV01`: tiến trình vẫn chạy 30 giây với topic không fsync |

`single-check` còn từng để lại rác mà vẫn in "đã dọn sạch". Image Kafka tự khai ba volume; hai cái không ai đặt tên, nên mỗi lần tạo container Docker sinh hai volume mới và `down` không xoá. Script chỉ dọn thứ mang nhãn của dự án, mà volume không tên thì không mang nhãn đó. Sửa ở gốc: `tmpfs` cho hai chỗ ấy, và bài đòi mọi volume phải có tên.

Dòng thứ ba sinh ra một phép kiểm mới. Trước đó bài chỉ hỏi "3 sự kiện cũ còn không", và chúng nằm ở ClickHouse: Kafka mất sạch thì `migrate up` tạo lại topic và mọi thứ vẫn xanh. Giờ bài so cả mã của topic.

Bài cũng từng chập chờn, vì chính nó: `curl … | grep -q` với `pipefail`. `grep -q` thoát ngay ở dòng khớp, `curl` còn đang ghi nên lỗi, và một lần khớp thành một lần hỏng. Ghi ra tệp rồi mới tìm.

## 6. Tự kiểm

1. Chạy binary trong `scratch` mà nhận `no such file or directory`, dù tệp có thật. Thiếu gì?
   <details><summary>Đáp</summary>Trình nạp <code>ld-linux-x86-64.so.2</code>: binary được build với cgo. Kiểm bằng <code>ldd</code>, sửa bằng <code>CGO_ENABLED=0</code>.</details>
2. `/metrics` nói `version="dev"` trên một máy thật. Có thể vì sao?
   <details><summary>Đáp</summary>Build ngoài cây git và không truyền <code>-ldflags</code>, hay gõ sai tên biến sau <code>-X</code>: trình liên kết không báo lỗi. Lúc đó không biết đang chạy commit nào.</details>
3. Vì sao một tên có ở cả môi trường lẫn thư mục bí mật là lỗi, thay vì cho một bên thắng?
   <details><summary>Đáp</summary>Hai giá trị khác nhau thì chắc chắn một cái là nhầm, và chương trình không biết cái nào. Chọn im lặng là chạy bằng mật khẩu mà người vận hành không ngờ tới.</details>
4. Đổi `SIEM_SINK_CLICKHOUSE_PASSWORD` trong `secrets.env` rồi `docker restart`. `siem-go` dùng mật khẩu nào?
   <details><summary>Đáp</summary>Mật khẩu cũ. Compose chép tệp vào lúc <b>tạo</b> container; phải tạo lại nó, bằng <code>up.sh</code>.</details>
