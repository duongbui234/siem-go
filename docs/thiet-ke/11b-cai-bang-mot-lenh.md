# LLD 11b. Cài bằng một lệnh (đợt A, ticket 02 tới 04)

**Trạng thái:** Đủ tiêu chí, viết theo uỷ quyền ngày 27/12/2026. Là phần 3B.10 của [LLD 11](11-noi-dung-va-cai-dat.md), để thành tệp riêng vì các khối khác của LLD 11 đang được viết song song.

**Thuộc giai đoạn:** [giai đoạn 3B](../ke-hoach/giai-doan-3b.md), đợt A, khối A1. **Ticket:** 02, 03, 04. Đọc kế hoạch mục 3B.10, câu G3B-2, [ADR-0030](../adr/0030-ba-mien-loi-hai-kieu-cai.md) và [ADR-0032](../adr/0032-cai-xong-la-dung-duoc.md) trước.

## Tiêu chí đủ thiết kế

- [x] 1. Mục tiêu, không phải mục tiêu, `INV-xx` và mối đe doạ (mục 1)
- [x] 2. Phương án đã loại (mục 9)
- [x] 3. Hợp đồng đã chạy thử (mục 3.0)
- [x] 4. Trình tự có nhánh lỗi (mục 3.4, 5)
- [x] 5. Danh tính lấy từ đâu (mục 4)
- [x] 6. Mọi trần có số và hành vi khi chạm (mục 3.5, 5)
- [x] 7. Metric và log (mục 6)
- [x] 8. Kế hoạch test (mục 8)
- [x] 9. Chuyển đổi từ mã hiện có (mục 7)
- [x] 10. Việc còn mở không chặn mã (mục 10)
- [x] 11. Chỗ phải hỏi riêng đã nêu ở mục 11; không cái nào đổi hợp đồng dữ liệu hay API

## 1. Phạm vi

**Mục tiêu:** trên máy Linux đã có Docker, một lệnh `siemctl install` đi từ thư mục trống tới bản đang chạy, có người quản trị và một sự kiện đã tìm thấy. Chạy lại được, không đè dữ liệu cũ, không báo xong khi chưa thấy bằng chứng. Giữ INV-01 (dùng đúng tệp Compose đang có, Kafka vẫn fsync từng lô), INV-09, INV-10, và T-05, T-12, T-21, T-64.

**Không làm ở đây:** nâng cấp, tự quay lui và tiếp quản bản cài bằng script (ticket 48); `doctor` (49); `install --demo` và trang việc cần làm (50); tải GeoIP (15); phát hành image lên registry (chưa ticket nào, TD-75); lịch sao lưu và khôi phục thử bằng systemd (vẫn là `deploy/single/*.timer`); đổi chứng chỉ (5.1).

## 2. Chạy thử khi xong

```sh
v=$(git describe --tags --always --dirty)
make image IMAGE=siem-go:$v && make image-postgres
id=$(docker create siem-go:$v) && docker cp "$id:/siemctl" ./siemctl && docker rm "$id"   # siemctl đúng bản của image
sudo install -d -o "$(id -un)" -g "$(id -gn)" /etc/siem-go
./siemctl install
```

Lệnh kết thúc bằng địa chỉ web, mật khẩu in một lần, và câu "bản cài này không chịu được mất máy".

## 3. Thiết kế

### 3.0 Đã thử trước (ngày 30/12/2026)

- `syscall.Adjtimex` đọc được không cần quyền root; trên máy này `maxerror` 0,9 giây khi `timedatectl` báo đã đồng bộ.
- Docker 29.10.2, Compose 5.8.1: `docker version --format {{.Server.Version}}`, `docker compose version --short`, `docker image inspect` trả đúng như mục 3.5 dùng; image thiếu thì lệnh thoát khác 0.
- Đường bí mật qua môi trường của lệnh `compose` (mục 3.7) là đường `deploy/single/compose.sh` đang dùng hằng ngày.
- Chạy thật cả lệnh trên dự án và cổng riêng: xem mục 3.13.

### 3.1 Tổ chức

| Chỗ | Việc |
|---|---|
| `internal/installer` (mới) | Mười bước: kiểm máy, dò dữ liệu cũ, bí mật, chứng chỉ, tệp cấu hình, gọi Docker, đọc phiên bản đang chạy. Docker, phép đo máy và lời gọi HTTP đi qua interface, nên test không cần máy thật |
| `deploy` (gói Go mới ở gốc) | Chỉ `embed` `single/compose.yaml`, `kafka/log4j2.yaml`, `clickhouse/config.d/siem.xml`. Bộ cài và script đọc **cùng một** tệp nên hai đường không lệch nhau |
| `internal/siemctl` | `install` (không có từ con thì gọi bộ cài); hai thứ mới bộ cài gọi từ trong container: `user first-admin`, `smoke -no-notify`; và `compose` cho người vận hành |
| `internal/auth` | `Store.FirstAdmin`: người quản trị đầu tiên, phải đổi mật khẩu |
| `internal/app`, `internal/storage` | `api` và `jobs` kiểm mã bản cài trong ClickHouse (mục 3.12) |

`internal/installer` không import `storage`, `chmigrate` hay `pgx`: tạo bảng, tạo quản trị và gửi sự kiện thử chạy bằng `siemctl` **bên trong** image đang cài (`compose run --rm siemctl …`). Nhờ vậy bảng, luật hạt giống và lược đồ luôn cùng bản với tiến trình sẽ chạy.

### 3.2 Thư mục cài

```text
/etc/siem-go/
  siem.yaml              0644  cấu hình, không có bí mật. Ghi một lần, không bao giờ ghi đè
  compose.env            0644  tên dự án, image, dải mạng, cổng. Bản ghi của lần cài: chạy lại thì đọc từ đây
  installed              0644  chỉ có khi đã cài xong: phiên bản và giờ
  secrets/               0700  mỗi bí mật một tệp 0600, tên tệp là tên biến
  certs/                       ca.key, ingest.key (0600), names, public/{ca.crt, ingest.crt} (0644)
  stack/single/compose.yaml    tệp của sản phẩm, chép đè mỗi lần chạy
  stack/kafka/log4j2.yaml
  stack/clickhouse/config.d/siem.xml
```

`stack/` giữ đúng hình cây của `deploy/` vì `compose.yaml` gắn hai tệp bằng đường dẫn tương đối `../`.

### 3.3 Lệnh và cờ

```text
siemctl install [-dir /etc/siem-go] [-project siem-go] [-subnet 10.91.83] [-port-offset 0]
                [-image siem-go:<phiên bản của siemctl>] [-postgres-image siem-go-postgres:local]
                [-name tên]… [-ip địa chỉ]…
siemctl compose [-dir /etc/siem-go] <đối số của docker compose>…
```

- Lần đầu các cờ được ghi vào `compose.env`, cùng cổng đã cộng độ lệch. Lần sau không cần gõ lại; gõ một giá trị khác giá trị đã ghi là lỗi, không phải đổi cấu hình, vì `siem.yaml`, CA và volume đã sinh theo giá trị cũ. Riêng hai cờ image đổi được tới khi có `installed`: lần cài hỏng vì image thì dựng image khác rồi chạy lại.
- Môi trường của `compose` đặt **mọi** `SINGLE_*` mà `compose.yaml` có giá trị mặc định, và truyền `-p <dự án>`: giá trị mặc định trong tệp đó là của bản cài bằng script đang chạy hằng ngày, bỏ sót một biến là chạm vào bản ấy.
- Cổng: `ingest` 8444, syslog TLS 6514, web 8086, quản trị 9464, PostgreSQL 5434, ClickHouse 8125 và 19002, cộng `-port-offset`. Dải mạng mặc định khác `10.91.84` của bản cài bằng script.
- `-dir` nằm trong một cây git thì từ chối: bí mật không được lọt vào commit.
- `compose` chạy `docker compose` với đúng tệp, biến và bí mật của bản cài. Đó là đường chạy lệnh quản trị: `siemctl compose run --rm siemctl user password admin`.

### 3.4 Trình tự

| Bước | Làm | Đã xong thì nhận ra bằng | Hỏng thì |
|---|---|---|---|
| 0 Đọc thư mục cài | từ chối cây git và bản cài bằng script; đọc `compose.env` và `installed` | luôn chạy | Dừng; chưa đo, chưa ghi gì |
| 1 Kiểm máy | mục 3.5, chạy **mọi** phép kiểm rồi mới dừng | luôn chạy | In từng chỗ thiếu kèm số đo và số cần; chưa ghi gì |
| 2 Dữ liệu cũ | mục 3.6 | luôn chạy | Dừng, in cách chép khoá về; chưa ghi gì |
| 3 Bí mật | sinh tệp còn thiếu trong `secrets/` | tệp đã có thì giữ | Dừng |
| 4 Mã bản cài, CA, chứng chỉ, `siem.yaml`, `stack/`, `compose.env` | mục 3.8 | tệp đã có và còn dùng được thì giữ | Dừng |
| 5 Ba kho | `compose up -d --wait --wait-timeout 300 kafka clickhouse postgres` | Compose tự nhận ra | In lỗi của Docker, gợi ý `siemctl compose logs` |
| 6 Bảng, topic, mã bản cài | `run siemctl migrate up`; rồi `install timezone <múi của máy> -if-unset` | `migrate` chạy lại được, và từ chối khi mã ở cấu hình, PostgreSQL, ClickHouse lệch nhau | `migrate` hỏng thì dừng. Múi giờ chỉ là cách in giờ: hỏng thì cảnh báo rồi đi tiếp |
| 7 Quản trị | `run siemctl user first-admin admin`, thêm `-reissue` khi chưa có `installed` | đã có quản trị thì không làm gì (mục 3.11) | Dừng; đã lỡ đặt mật khẩu thì vẫn in |
| 8 Tiến trình Go | token sự kiện thử (`smoke setup`, một lần, cất ở `secrets/SINGLE_SMOKE_TOKEN`); `compose up -d --no-deps siem-go`, thêm `--force-recreate` khi chưa có `installed`; chờ `/readyz` 200 tối đa 120 giây; so phiên bản (mục 3.10) | tệp token đã có; Compose tự nhận ra | Dừng, không ghi `installed` |
| 9 Sự kiện thử | `run siemctl smoke -no-notify` | luôn chạy | Dừng, không ghi `installed` |
| 10 Việc tiếp | ghi `installed`, in địa chỉ web, mật khẩu, câu về mất máy | | |

Mật khẩu quản trị in ở bước 10, hoặc ngay trước thông báo lỗi nếu một bước sau bước 7 hỏng hay người chạy bấm Ctrl-C. Tiến trình bị `SIGKILL` thì không in được; lần chạy sau cấp mật khẩu mới.

Hai lệnh trả bí mật qua stdout (`user first-admin`, `smoke setup`): stdout không bao giờ được chép thẳng ra màn hình, và thứ không đúng dạng một từ thì không coi là bí mật.

Nguồn `smoke` làm bảng nguồn không còn rỗng, mà bảng rỗng là dấu hiệu nối nhầm database (T-33). Bộ cài vẫn tạo nó, vì bước 6 vừa buộc mã bản cài ở cấu hình, PostgreSQL và ClickHouse phải khớp.

`smoke -no-notify` đi sáu trong bảy chặng, tới luật kêu và đóng cảnh báo thử. Chặng "báo tin" đòi một kênh, mà bản mới cài chưa có kênh nào.

### 3.5 Kiểm máy

| Phép kiểm | Đo bằng | Từ chối khi |
|---|---|---|
| Docker | `DOCKER_HOST` hay context, `docker version`, `docker compose version` | Daemon không ở máy này (chỉ nhận `unix://`, T-69), không nối được, Engine dưới 28 (không đưa bí mật vào image `scratch` được), Compose dưới 2.24 |
| Image | `docker image inspect` | Thiếu; hay nhãn phiên bản của image siem-go khác phiên bản của `siemctl` |
| CPU | `runtime.NumCPU` | Dưới 4 luồng |
| RAM | `MemTotal` của `/proc/meminfo` | Dưới 7,5 GiB. Máy bán là "8 GB" báo ít hơn 8 vì nhân và card đồ hoạ giữ lại một phần |
| Đĩa | `statfs` trên `DockerRootDir`, nơi volume nằm | Trống dưới 20 GiB; dưới 100 GiB thì cảnh báo "chỉ giữ được ít ngày" |
| Đồng hồ | `adjtimex`: `maxerror` từ 16 giây, cùng ngưỡng `timedatectl` dùng | Chưa đồng bộ. Không gọi ra mạng để đo |
| Cổng | nghe thử rồi đóng | Cổng bận. Cổng đang do container của chính dự án này giữ thì bỏ qua, để chạy lại được |

### 3.6 Dữ liệu cũ

- Thư mục có `secrets.env`, hay một `compose.env` mà dòng đầu không phải `# Do siemctl install sinh`: đây là bản cài bằng `setup.sh`. Từ chối **trước khi kiểm máy** (đo tiếp thì người chạy chỉ thấy "cổng bận" vì chính bản đó đang giữ cổng); tiếp quản là ticket 48.
- Có volume `<dự án>_kafka`, `_clickhouse` hay `_postgres` mà thiếu (hay rỗng) `siem.yaml`, `certs/public/ca.crt` hay một tệp bí mật (trừ token sự kiện thử, sinh lại được): **dừng**, in tên từng tệp thiếu và hai đường đi: chép lại từ bản sao, hay tự xoá volume khi chắc chắn không cần dữ liệu. `siemctl` không bao giờ tự xoá volume.

Sinh mật khẩu mới cho một kho cũ là tự khoá mình ở ngoài, và `SIEM_INSTALL_KEY` mới thì mọi bí mật trong PostgreSQL thành rác.

### 3.7 Bí mật

- `secrets/` giữ bí mật gốc: mật khẩu quản trị ClickHouse và PostgreSQL, năm mật khẩu tài khoản `siem_*` (24 byte ngẫu nhiên, hex), `SIEM_INSTALL_KEY` (32 byte), token sự kiện thử. DSN và ba biến `SIEM_*_CLICKHOUSE_PASSWORD` **tính** từ chúng mỗi lần chạy, không cất bản thứ hai.
- Vào container bằng `secrets: {environment: …}` của Compose: giá trị đi qua **môi trường của tiến trình `docker compose`**, không qua dòng lệnh, không nằm trong `compose.yaml` hay `compose.env`, và `docker inspect` không in ra.
- Môi trường đưa cho `compose` dựng lại từ đầu: mọi biến `SIEM_*`, `SINGLE_*`, `COMPOSE_*` của người gọi bị bỏ.
- Đầu ra của bộ cài không có bí mật nào, trừ mật khẩu quản trị đầu tiên, in một lần.

### 3.8 Chứng chỉ và địa chỉ nghe

- CA ECDSA P-256, 825 ngày, `pathlen:0`, giới hạn tên **critical** (T-64): `localhost`, `127.0.0.1`, `::1`, tên máy, và các `-name`, `-ip`. Tên máy không hợp lệ cho chứng chỉ thì bỏ qua và nói ra.
- Một chứng chỉ lá 365 ngày (không dài hơn CA) cho cả ba cổng. Web chạy TLS kể cả khi chỉ nghe `127.0.0.1`.
- Không có `-name`, `-ip`: `ingest`, syslog TLS và web chỉ nghe `127.0.0.1`. Có thì ba cổng đó nghe mọi địa chỉ. Cổng quản trị và ba kho luôn chỉ ở `127.0.0.1`; Kafka không mở cổng nào.
- Chạy lại: khoá có mà chứng chỉ chưa thì ký tiếp bằng khoá đó; thiếu chứng chỉ lá thì cấp lại nếu còn `ca.key`; thêm một tên mà CA không được ký thì từ chối.

### 3.9 Chạy lại

Không có tệp nhật ký bước nào: mỗi bước tự hỏi trạng thái thật (tệp có chưa, container chạy chưa, quản trị có chưa). Mỗi tệp ghi bằng `atomicfile` (tệp tạm, `fsync`, đổi tên), và tệp đúng nội dung rồi thì không ghi lại. Chỗ duy nhất nhớ là `installed`, ghi sau bước 9, dùng cho hai việc: phiên bản khác bản đã cài xong thì từ chối và chỉ sang `upgrade`; chưa cài xong thì được cấp lại mật khẩu quản trị chưa ai đổi và tạo lại container `siem-go`.

### 3.10 Phiên bản đang chạy

Sau `up`, bộ cài không tin lệnh vừa chạy:

1. Container `siem-go` của dự án đang chạy, và mã image của nó bằng mã của image vừa chọn.
2. `GET http://127.0.0.1:<quản trị>/metrics` có `siem_build_info{target="all",version="<phiên bản của siemctl>"} 1`.

Một trong hai sai là hỏng: container cũ còn chạy, hay một tiến trình khác giữ cổng quản trị.

Lời gọi HTTP đó nằm riêng ở `internal/installer/httpget.go`, tệp duy nhất của gói được linter cho dùng `http.Client`: đích cố định ở `127.0.0.1`, không theo chuyển hướng, thân tối đa 4 MiB.

### 3.11 Quản trị đầu tiên

`FirstAdmin(login, reissue)` trong một giao dịch, kèm một dòng kiểm toán `user.create`:

- Chưa có quản trị nào đang hoạt động: tạo `admin`, mật khẩu máy chủ sinh, `must_change_password`, hạn 72 giờ.
- Đã có: không làm gì, không in gì. Ngoại lệ `reissue` (bản cài **chưa xong**): nếu `admin` vẫn chưa đổi mật khẩu đầu tiên thì cấp mật khẩu mới, đóng phiên, và ghi `user.password`, vì lần trước có thể bị giết sau khi tạo mà trước khi in.
- Tài khoản khẩn cấp không tính là quản trị. Tên `admin` đã thuộc về người khác vai trò thì báo lỗi, không nâng quyền người đó.

Quyền quản trị còn đòi mã hai lớp; web dẫn đi đăng ký sau khi đổi mật khẩu (LLD 10).

### 3.12 Kho dữ liệu sai hay trống

`event-sink` đã kiểm mã bản cài trong ClickHouse trước khi đọc bản ghi nào (LLD 02 mục 3.9). Thêm cho `api` và `jobs`:

- Một vòng kiểm chạy cạnh target, hỏi `SELECT DISTINCT install_id FROM install` bằng chính tài khoản đọc của target.
- Kho **trả lời** mà không có bảng, bảng trống hay mã khác: tiến trình thoát, nói cả hai mã.
- Kho không trả lời được (chết, sai mật khẩu): không chặn gì, hỏi lại giãn dần tới 30 giây. `api` và `jobs` phải sống khi ClickHouse chết (ADR-0029).

`siem_search` chỉ được đọc `events`, nên migration `0008` cấp thêm `SELECT` trên `install`. Bảng đó chỉ có mã bản cài, vốn nằm trong `siem.yaml` ai cũng đọc được.

**Giới hạn:** ổ ClickHouse trống **thật** thì các tài khoản SQL cũng không còn (chúng nằm trong ổ đó), nên mọi target nhận "sai mật khẩu" chứ không phải "sai mã". Không gì ghi hay đọc được, `event-sink` giữ log trong Kafka và `/readyz` báo ClickHouse hỏng, nhưng tiến trình không thoát (TD-74).

### 3.13 Đã chạy thật

Ngày 30/12/2026, sau ticket 03, trên máy làm việc (cạnh bản cài hằng ngày, không đụng tới nó): dự án `siemthu3b`, dải `10.91.97`, `-port-offset 20000`, thư mục tạm.

- Kiểm máy đạt; bí mật, CA, chứng chỉ, `siem.yaml` sinh ra; ba kho khoẻ; bảng (cả `0008`), 5 topic, luật hạt giống và múi giờ xong. Lệnh thoát 1 với câu "chưa dựng phần còn lại", đúng như mã ticket 03.
- Chạy lại hai lần: mọi tệp giữ nguyên nội dung, quyền và giờ sửa; container không tạo lại.
- `openssl verify -verify_hostname localhost` đạt; giới hạn tên của CA là critical. `secrets/` 0700, tệp bí mật và khoá 0600.
- `docker inspect` của mọi container: không thấy giá trị bí mật nào, không thấy dòng nào của khoá lá.
- `siemctl compose ps`: chỉ có cổng ở `127.0.0.1`, Kafka không mở cổng. `compose run --rm siemctl user list` chạy được.
- Dọn bằng `siemctl compose down --volumes`.

Cùng ngày, sau ticket 04, trên một dự án trống mới:

- Từ thư mục trống tới "đã cài xong" mất 53 giây (image đã có sẵn trên máy). Sự kiện thử đi hết sáu chặng, chặng luật lâu nhất (33 giây).
- Phiên bản đọc lại đúng: với image store của containerd trên Docker 29, `image inspect .Id` và `.Image` của container cho cùng một mã.
- Chạy lại trên bản đã xong: không tệp nào đổi, container không tạo lại, không in mật khẩu.
- Đăng nhập web bằng mật khẩu in ra: bị đưa tới "Đổi mật khẩu đầu tiên", trang khác không vào được. Kiểm toán có `user.create admin` và `smoke.setup`.
- `/readyz` trả `ready` kèm `"profile":"single"` và câu không chịu được mất máy.
- Không giá trị nào trong `secrets/`, hai khoá riêng hay mật khẩu quản trị xuất hiện trong `docker logs` và `docker inspect` của bốn container.
- `SIGKILL` lúc đang bật siem-go, chạy lại, `SIGINT` giữa sự kiện thử (mật khẩu vẫn được in, không có `installed`), chạy lại: xong.

Chưa thử: `-name`/`-ip` trên mạng thật, mở web từ máy khác, máy trống, bản `siemctl` khác phiên bản với image đã cài xong (mới có test).

## 4. Danh tính

- **Mã bản cài:** UUID ngẫu nhiên, sinh một lần vào `siem.yaml`; `migrate` chép vào PostgreSQL và ClickHouse và từ chối khi lệch.
- **Người làm trong kiểm toán:** `SIEM_OPERATOR` là người đã gõ lệnh (`SUDO_USER`, không có thì `USER`), như `compose.sh`.
- **Nguồn sự kiện thử:** `smoke`, theo token mà chỉ container `siem-go` cầm. Không đổi gì về nguồn của log (INV-03).

## 5. Khi lỗi

| Tình huống | Người chạy thấy | Trạng thái để lại |
|---|---|---|
| Máy không đủ | Mọi chỗ thiếu, mã thoát 1 | Không tệp nào |
| Mất tệp khoá mà còn volume | Tên tệp thiếu và cách chép về | Không tệp nào |
| Không tạo được `-dir` | Lệnh `sudo install -d …` | Không tệp nào |
| Kho không khoẻ trong 300 giây | Lỗi của Compose | Tệp và container giữ nguyên; chạy lại là đi tiếp |
| `/readyz` không 200 trong 120 giây | Thân trả lời cuối cùng | Như trên |
| Phiên bản đang chạy khác | Cả hai phiên bản | Không ghi `installed` |
| Chặng sự kiện thử hỏng | Dòng "HỎNG" của `smoke`, mật khẩu quản trị | Không ghi `installed` |
| Bấm Ctrl-C | "interrupted …, run siemctl install again to finish", mật khẩu nếu đã đặt | Chạy lại lệnh |
| Bị giết giữa chừng | | Chạy lại lệnh |

## 6. Quan sát

Bộ cài in tiến độ ra stdout, mỗi phép kiểm và mỗi bước một dòng tiếng Việt, lỗi trả về bằng tiếng Anh. Không metric mới. Kiểm toán: `migrate.up`, `smoke.setup`, `user.create`, `alert.close` như các lệnh đó vẫn ghi. Vòng kiểm kho của `api`, `jobs` log ERROR một lần khi không xác minh được, không kèm bí mật.

## 7. Chuyển đổi từ mã hiện có

| Mã | Việc |
|---|---|
| `deploy/single/*.sh` | Giữ nguyên tới ticket 48; bản hằng ngày không đổi |
| `deploy/single/compose.yaml` | Không sửa: bộ cài đặt đúng các biến nó đòi |
| `.dockerignore` | Cho `deploy/*.go` và ba tệp được nhúng vào image |
| `migrations/clickhouse/0008` | `GRANT SELECT` trên `install` cho `siem_search`; luồng gộp đánh số lại nếu trùng |

## 8. Test

| Kiểm | Tên |
|---|---|
| Mỗi điều kiện kiểm máy hỏng một cách, kèm số đo và số cần | `TestPreflight_Refuses` |
| Còn volume mà mất khoá; bản cài bằng script | `TestInstall_RefuseLostKey` (ca nano 21), `TestInstall_RefuseScriptInstall` |
| `api`, `jobs`, `event-sink` trên kho trống hay của bản cài khác | `TestStart_WrongDataVolume` (ca nano 5, integration) |
| Giết ở từng lần ghi tệp và từng lệnh `compose` rồi chạy lại; lần chạy thứ hai không đổi tệp nào | `TestInstall_Rerun` |
| Cổng chỉ ở loopback; có `-ip` thì đúng ba cổng mở | `TestInstall_OnlyLoopback` |
| Không bí mật trong dòng lệnh, `compose.env`, `compose.yaml`, đầu ra | `TestInstall_NoSecretLeaks_T05` |
| CA giới hạn tên; tên ngoài danh sách không kiểm được | `TestPKI_NameConstraints_T64` |
| Container cũ còn chạy, hay cổng quản trị trả bản khác | `TestInstall_VerifyRunningVersion` (ca nano 20) |
| Sự kiện thử hỏng thì không báo xong, vẫn in mật khẩu | `TestInstall_SmokeFail` |
| Quản trị đầu tiên bắt đổi; cấp lại chỉ khi chưa đổi | `TestFirstAdmin` (integration) |
| `/readyz` không lên 200 | `TestInstall_NotReady` (synctest) |
| Ctrl-C giữa sự kiện thử | `TestInstall_Interrupted` |
| Cài xong rồi chạy lại | `TestInstall_SummaryAndRerunWhenDone` |
| Stdout của lệnh trả bí mật có thứ lạ | `TestInstall_UnexpectedSecretOutput` |
| `user first-admin` để lại đúng dòng kiểm toán | `TestSiemctl_EveryMutationAudited` (integration) |

## 9. Phương án đã loại

- **Viết lại tệp Compose bằng Go cho bộ cài:** hai bản của cùng một stack, sửa một nơi quên nơi kia. Nhúng đúng tệp đang chạy hằng ngày.
- **Chạy `migrate` ngay trong `siemctl` trên máy chủ:** ngắn hơn, nhưng luật hạt giống nằm trong image và bản trên máy chủ có thể khác bản sẽ chạy.
- **Tệp bí mật gắn thẳng vào container:** Compose không đổi được chủ tệp, nên uid 65532 không đọc được tệp 0600 của người cài.
- **Nhật ký bước đã xong:** nói dối khi ai đó xoá container hay volume sau đó. Hỏi trạng thái thật.
- **Đo lệch giờ bằng NTP:** thêm một chỗ tự gọi ra ngoài, trái G3B-6.
- **Kiểm kho của `api`, `jobs` trước khi khởi động và chờ tới khi ClickHouse trả lời:** `jobs` sẽ không gửi được cảnh báo đúng lúc ClickHouse chết.

## 10. Nợ và việc còn mở

- TD-75: chưa có image phát hành, nên người cài phải tự dựng (`make image`, `make image-postgres`). Tiêu chí "máy ảo trống trong 30 phút kể cả tải" chưa đạt được tới khi có.
- TD-76: bản cài bằng `siemctl install` **chưa có lịch sao lưu** nào; `compose` được đặt `SINGLE_ARCHIVE_MODE=off`, `SINGLE_BACKUP_REV=off`. Kế hoạch mục 3B.10 đòi "lịch sao lưu bật sẵn", mà chưa ticket nào nhận việc đó.
- TD-74: ổ ClickHouse trống thật làm target chờ thay vì thoát.
- Việc thử 6 của kế hoạch (IP nguồn UDP và `ufw` ở mạng máy chủ) cần máy thứ hai.
- G3B-6 đòi lệnh cài nói về việc tải GeoIP hằng tháng; câu đó thêm cùng ticket 15.

## 11. Cần ddevtk xem

- Không có `-name`, `-ip` thì cả ba cổng nhận chỉ nghe `127.0.0.1`, như `setup.sh`. Muốn mặc định mở cho mạng nhà thì đổi một dòng, nhưng đó là mở biên B2 cho mọi bản cài.
- Ca nano 5 (mục 3.12): ổ trống thật không làm `api`, `jobs`, `event-sink` thoát. Muốn đúng chữ "không chạy" thì cần một tài khoản ClickHouse khai trong cấu hình máy chủ, tức thêm một bí mật và một ADR.
- `siem_search` được thêm quyền đọc bảng `install`.
- Sao lưu (TD-76): đề nghị thêm vào ticket 48, trước khi xoá `setup.sh` và các unit của systemd. Cái mất nếu để vậy: bản cài bằng `siemctl install` hỏng đĩa là mất cảnh báo, người dùng và token. Đừng cài bản giữ log thật bằng lệnh mới trước khi việc này xong.
