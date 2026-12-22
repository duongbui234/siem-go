# Học Docker qua mini-siem

Bạn vừa đóng VS Code nhưng quạt laptop vẫn quay. Tám container còn chạy. Bạn muốn tắt chúng tối nay và mở lại ngày mai, với nguyên dữ liệu Kafka. Bạn chọn `stop`, `down` hay `make lab-down`?

**Chọn `stop` nếu muốn giữ container.** Trong lab đã khảo sát, cả ba broker ghi dữ liệu bên ngoài volume dự kiến. `down` xóa container, còn `make lab-down` xóa thêm volume. [Mục 9](#9-dieu-tra-du-lieu-kafka) hướng dẫn tự chứng minh điều này trước khi tin bất kỳ bảng hướng dẫn nào.

Bài thực hành dùng mã nguồn tại `9c2dc23`, Ubuntu và Docker Compose v5.5.1 ngày 15/12/2026. Các số đo là ảnh chụp thời điểm đó. Khi đọc lại, hãy ưu tiên mã nguồn và kết quả đo trên máy mình. Đây là tài liệu học tập, các quyết định kiến trúc nằm ở [ADR](adr/README.md).

## Cách dùng bài học

- **Có 10 phút trước khi làm việc?** Đọc bảng dưới, [mục 14](#14-vong-doi) và [mục 15](#15-so-tay-lenh).
- **Đang phân vân giữa `docker compose start` và `docker compose up -d`?** Xem [ví dụ đổi cổng và cách xem trước thay đổi](#chon-start-hay-up).
- **Học lần đầu?** Đi theo thứ tự. Trước mỗi lệnh, dự đoán nó chạy ở đâu, đọc hay ghi gì và kết quả nào sẽ làm bạn đổi ý.
- **Đang gặp sự cố?** Đi thẳng tới [mục 18](#18-chuan-doan). Nếu máy giật theo đợt, đọc [mục 16](#16-do-tai).
- **Ôn lại?** Làm [bảy bài thực hành](#19-thuc-hanh) trước khi mở đáp án. Trong VS Code nhấn `Ctrl+Shift+V` để xem bản trình bày.

| Chặng              | Nội dung                                                                                                                                                                         |
| ------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Hiểu hệ thống    | [1. Kiến trúc](#1-kien-truc) · [2. Docker](#2-docker) · [3. Cấu trúc repo](#3-cau-truc-repo) · [4. Compose](#4-compose) · [5. PostgreSQL](#5-postgresql)                       |
| Theo dấu dữ liệu | [6. Volume](#6-volume) · [7. Network](#7-network) · [8. Kafka](#8-kafka) · [9. Điều tra dữ liệu Kafka](#9-dieu-tra-du-lieu-kafka) · [10. Hai kho dữ liệu](#10-hai-kho)       |
| Vận hành          | [11. Quan sát](#11-quan-sat) · [12. Thứ tự khởi động](#12-khoi-dong) · [13. Makefile](#13-makefile) · [14. Vòng đời](#14-vong-doi) · [15. Sổ tay lệnh](#15-so-tay-lenh) |
| Đi sâu            | [16. Đo tải](#16-do-tai) · [17. Dockerfile](#17-dockerfile) · [18. Chẩn đoán](#18-chuan-doan)                                                                                 |
| Tự học            | [19. Thực hành](#19-thuc-hanh) · [20. Lộ trình 14 buổi](#20-lo-trinh) · [21. Đánh giá và cải tiến](#21-danh-gia)                                                        |

### Chuẩn bị một lần cho mỗi terminal

Mở terminal trên **máy Ubuntu**. Mọi khối lệnh shell trong bài chạy từ thư mục `deploy/lab` trừ khi có ghi khác. Các lệnh `make -C ../..` chạy ở gốc repo rồi trả bạn về chỗ cũ.

```bash
cd ~/code/mini-siem/deploy/lab
pwd
docker context show
docker version
docker compose version
docker compose config --quiet
docker compose config --services
docker compose ps -a
```

| Bạn thấy gì?                                         | Diễn giải và bước tiếp                                                                                              |
| ------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------- |
| `docker version` có cả Client và Server            | CLI liên lạc được với Docker daemon. Kiểm tra context có đúng máy định dùng, nhất là khi có máy từ xa. |
| `config --quiet` im lặng, mã thoát 0               | Compose đọc được cấu hình. Chưa chứng minh service chạy được.                                                |
| `config --services` có 8 tên, `ps -a` có 8 dòng | Có đủ container. Xem tiếp trạng thái từng dòng.                                                                   |
| Có tên service nhưng `ps -a` trống                | Kiểm tra `docker compose ls -a` và context trước. Nếu chắc chắn là lab mới, xem [mục 13](#13-makefile).        |
| Có container `Exited`                                | Xem log và mã thoát trước khi quyết định `start`.                                                               |

**Quy ước.** Các khối kiểm tra mặc định chỉ đọc trạng thái hoặc gửi truy vấn đọc, vẫn có thể tốn CPU và sinh log. **Thay đổi** báo trước thao tác ảnh hưởng máy, tệp hoặc dịch vụ. **Mất dữ liệu** chỉ xuất hiện trong phần giải thích, không đưa vào chuỗi lệnh thực hành. Ví dụ YAML và Dockerfile minh họa cách đọc, không cần chép đè cấu hình.

<a id="1-kien-truc"></a>

## 1. Kiến trúc từ một dòng log

Dùng một sự kiện giả xuyên suốt bài. Lúc 09:00, máy `web01` của khách hàng `acme` gửi một dòng đăng nhập thất bại. Ta muốn biết sự kiện đã tới đâu, có bị ghi hai lần không và tìm lại thế nào.

```text
Nguồn web01 ──mTLS──► Ingest Gateway ──► Kafka / ingest.raw
                                              │
                                         Normalizer
                                              │
                                      Kafka / events.norm
                                        ┌─────┴──────┐
                                        ▼            ▼
                                    Event Sink    Bộ phát hiện
                                        │            │ nếu khớp luật
                                        ▼            ▼
                                    ClickHouse    Kafka / alert
                                                     │
                                                Alert & Case
                                                     ▼
                                                 PostgreSQL
```

Đây là **luồng thiết kế** đã rút gọn từ [kiến trúc backend](03-kien-truc-backend.md). Ingest xác định tenant từ danh tính kết nối. Normalizer chuyển dữ liệu về dạng sự kiện thống nhất. Một lần đăng nhập thất bại có thể được lưu mà chưa tạo cảnh báo. Một log không hợp lệ có thể đi vào nhánh lỗi thay vì xuất hiện ở `events.norm`.

**Đối chiếu với mã chạy được.** [Compose](../deploy/lab/compose.yaml) dựng tám container hạ tầng. [Bảng target của Go](../internal/app/targets.go) nối `ingest-gateway` và `normalizer` với hàm tạo thật. Tại mốc khảo sát, `event-sink`, `detection-scheduler` và `alert-case` còn dùng `newIdle`. Các target này có thể báo sẵn sàng rồi chờ tắt. Vì vậy, tám dòng xanh chưa chứng minh log đã vào ClickHouse hay tạo được cảnh báo.

| Service                               | Image theo tag ở mốc khảo sát                 | Câu hỏi nó giúp trả lời                          |
| ------------------------------------- | ------------------------------------------------- | ------------------------------------------------------ |
| `kafka-1`, `kafka-2`, `kafka-3` | `apache/kafka:4.4.0`                            | Ai giữ sự kiện khi bên đọc chậm?                |
| `clickhouse`                        | `clickhouse/clickhouse-server:26.8.62.8-alpine` | Có bao nhiêu sự kiện theo nguồn và thời gian?   |
| `postgres`                          | `postgres:18.7-alpine`                          | Tenant, nguồn và trạng thái xử lý thuộc về ai? |
| `prometheus`                        | `prom/prometheus:v3.17.0`                       | Chỉ số đã thay đổi thế nào qua thời gian?     |
| `grafana`                           | `grafana/grafana:13.4.0`                        | Xem các chỉ số và trace ở đâu?                  |
| `jaeger`                            | `jaegertracing/jaeger:2.23.0`                   | Một yêu cầu đã dành thời gian ở bước nào?   |

**Thử giải thích bằng lời.** Nếu dừng ứng dụng Go trên máy, dịch vụ nào vẫn chạy? Cả tám container có vòng đời riêng. Đóng terminal đã khởi động Compose ở chế độ nền cũng không dừng chúng.

<a id="2-docker"></a>

## 2. Docker từ image đến tiến trình

Gõ `docker compose ps` trên Ubuntu, Docker CLI đọc cấu hình project, hỏi daemon trong context hiện tại và trình bày kết quả. Khi chạy container Linux trên Ubuntu, tiến trình dùng chung kernel của host. Namespace tách góc nhìn về tiến trình, mạng và filesystem. Cgroup giúp đo và giới hạn tài nguyên. Các tiến trình vẫn cạnh tranh CPU, RAM và ổ đĩa vật lý.

```text
Dockerfile ──build──► Image ◄──pull── Registry
                       │
               create rồi start
                       │
            ┌──────────┼──────────┐
            ▼          ▼          ▼
         kafka-1    kafka-2    kafka-3
          lớp ghi    lớp ghi    lớp ghi
            │          │          │
         mount 1    mount 2    mount 3
```

| Khái niệm           | Hình dung bằng dự án                                                                                                           |
| --------------------- | ---------------------------------------------------------------------------------------------------------------------------------- |
| Registry              | Nơi phân phối image. Docker Hub lưu các image dùng trong lab.                                                                |
| Image                 | Các lớp tệp chỉ đọc và thông tin chạy. Ba Kafka dùng chung một image.                                                   |
| Container             | Một thực thể tạo từ image, có ID, cấu hình, lớp ghi và trạng thái. Có thể tồn tại khi đã dừng.                  |
| Service               | Mô tả cách chạy một thành phần trong Compose. `kafka-1` là tên service, `mini-siem-lab-kafka-1-1` là tên container. |
| Dockerfile            | Công thức build image. Có thể dùng image có sẵn mà không viết Dockerfile.                                                |
| Volume và bind mount | Đưa dữ liệu hoặc cấu hình vào một đường dẫn bên trong container.                                                     |
| Network và port      | Một bên quyết định đường đi giữa dịch vụ, bên kia xác định điểm nhận kết nối.                                 |

```bash
docker image ls
docker ps
docker ps -a
docker compose images
docker system df
```

`docker ps` xem toàn bộ daemon, `docker compose ps` lọc theo project. Đừng cộng kích thước ba dòng image Kafka thành dung lượng đĩa thực tế. Các lớp image có thể dùng chung, còn RAM của ba JVM và dữ liệu từng broker được tính riêng. [Cách Docker chạy container](https://docs.docker.com/engine/containers/run/) giải thích các thành phần này.

<a id="3-cau-truc-repo"></a>

## 3. Cấu trúc repo và cách lần từ lệnh tới mã

| Muốn biết điều gì?                                      | Tệp cần mở từ gốc dự án                                                                               |
| ------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------ |
| Một lệnh làm bao nhiêu việc?                            | [Makefile](../Makefile), tìm `LAB_COMPOSE`                                                                 |
| Image, cổng, healthcheck, volume nào được khai báo?    | [deploy/lab/compose.yaml](../deploy/lab/compose.yaml)                                                         |
| Topic nào được tạo và giữ bao lâu?                   | [scripts/lab-topics.sh](../scripts/lab-topics.sh)                                                             |
| Kiểm tra lab có ghi dữ liệu không?                      | [scripts/lab-check.sh](../scripts/lab-check.sh)                                                               |
| Chứng chỉ mẫu và registry nguồn được sinh thế nào? | [scripts/lab-certs.sh](../scripts/lab-certs.sh)                                                               |
| Prometheus đang thu thập từ đâu?                        | [deploy/lab/prometheus.yml](../deploy/lab/prometheus.yml)                                                     |
| Vì sao Grafana biết địa chỉ Jaeger?                     | [deploy/lab/grafana/datasources.yaml](../deploy/lab/grafana/datasources.yaml)                                 |
| Binary Go chọn vai trò nào?                               | [main.go](../cmd/mini-siem/main.go), [app.go](../internal/app/app.go), [targets.go](../internal/app/targets.go) |
| Producer đợi ai xác nhận?                                | [internal/platform/kafkax/kafkax.go](../internal/platform/kafkax/kafkax.go)                                   |
| Thiết kế dự kiến và cổng chuẩn nằm đâu?            | [Kế hoạch mục 7](plan.md) và [ADR Kafka](adr/0004-kafka-va-postgresql.md)                                  |

**Mẹo đọc repo mới.** Bắt đầu từ lệnh người vận hành dùng rồi lần đến file thực thi. Với Makefile này có thể xem trước bằng `make -n`. Đọc cả script con vì Make chỉ in tên script. Ở repo lạ, hãy đọc Makefile trước, một số biểu thức Make có thể chạy ngay cả khi xem trước.

```bash
make -C ../.. -n lab-up
make -C ../.. -n lab-down
```

Bạn phải nhìn thấy `--volumes` ở dòng thứ hai. Đây là lý do không suy đoán độ an toàn dựa vào tên lệnh.

<a id="4-compose"></a>

## 4. Compose và ba lớp cấu hình

1. **Tệp tác giả viết** chứa YAML, phần dùng chung, biến và đường dẫn tương đối.
2. **Mô hình Compose đã xử lý** cho biết lần triển khai tiếp theo dự định tạo gì.
3. **Container và tiến trình thật** phản ánh lần tạo trước, cấu hình mặc định của image và trạng thái hiện tại.

```bash
docker compose ls -a
docker compose config --services
docker compose config --images
docker compose config --volumes
docker compose config --networks
docker compose ps -a
docker inspect mini-siem-lab-postgres-1 --format '{{.Config.Image}}'
```

Dùng `docker compose config` để xem đầy đủ tại máy riêng. Kết quả có thể chứa mật khẩu đã được thay thế. Khi chia sẻ, chỉ lấy trường cần thiết. `config --networks` trả tên logic `default`, còn network Docker thực tế thường là `mini-siem-lab_default`.

### Đọc YAML bằng một đoạn rút gọn

```yaml
name: mini-siem-lab
x-kafka: &kafka
  image: apache/kafka:4.4.0
  restart: "no"
services:
  kafka-1:
    <<: *kafka
    hostname: kafka-1
  kafka-2:
    <<: *kafka
    hostname: kafka-2
```

- `name` nhóm các tài nguyên. Nếu dùng `-p` hoặc `COMPOSE_PROJECT_NAME`, kiểm tra lại tên hiệu lực. Đổi tên có thể khiến bạn nhìn sang bộ volume khác.
- `services` là ánh xạ tên sang định nghĩa service. Thụt lề bằng dấu cách quyết định cấu trúc YAML. Dấu gạch đầu dòng tạo danh sách.
- `x-kafka` là khối mở rộng. `&kafka` đặt tên cho khối, `*kafka` tham chiếu đến nó, `<<` trộn các khóa vào từng service. Sau khi trộn, cả hai đều có `restart: "no"`.
- Phép trộn YAML này hoạt động theo khóa ở cấp đang xét. Trong file thật, `environment` dùng riêng `<<: *kafka-env` để từng broker giữ được biến chung khi bổ sung ID riêng.
- Image thật còn có `@sha256:…`. Phần trước dấu `:` là repository, tag giúp đọc phiên bản, digest ghim nội dung. Khi nâng cấp cần xem thay đổi, thử tương thích dữ liệu rồi cập nhật digest có chủ đích.

**Bài tự kiểm.** Sửa file trên đĩa có làm biến môi trường của tiến trình đang chạy thay đổi ngay không? Không. Hãy phân biệt biến để Compose thay vào YAML với `environment` truyền vào container. File `.env` dùng cho nội suy cũng không tự đưa mọi biến vào tiến trình. Đọc thêm [tham chiếu service](https://docs.docker.com/reference/compose-file/services/).

<a id="5-postgresql"></a>

## 5. PostgreSQL qua từng khóa cấu hình

Đoạn dưới rút gọn digest và ẩn mật khẩu. Đọc từ trên xuống, mỗi dòng trả lời một câu hỏi vận hành.

```yaml
postgres:
  image: postgres:18.7-alpine
  restart: "no"
  ports:
    - "127.0.0.1:5433:5432"
  environment:
    POSTGRES_USER: siem_lab
    POSTGRES_PASSWORD: "<xem file lab>"
    POSTGRES_DB: siem
  healthcheck:
    test: ["CMD-SHELL", "pg_isready -U siem_lab -d siem"]
    interval: 5s
    timeout: 5s
    retries: 24
  volumes:
    - "postgres:/var/lib/postgresql"
```

### Ai khởi động lại dịch vụ?

| `restart`        | Khi tiến trình chính thoát                                                                                                 |
| ------------------ | ------------------------------------------------------------------------------------------------------------------------------ |
| `"no"`           | Không tự khởi động lại.                                                                                                  |
| `on-failure`     | Thử lại khi mã thoát khác 0. Có thể giới hạn số lần.                                                                |
| `always`         | Khởi động lại. Nếu dừng thủ công, chính sách bị tạm ngưng tới khi daemon khởi động lại hoặc bạn bật lại. |
| `unless-stopped` | Tương tự `always` nhưng ghi nhớ việc bạn đã chủ động dừng qua lần khởi động daemon tiếp theo.              |

Cả tám service của mini-siem trên laptop đã chuyển từ `unless-stopped` sang `restart: "no"` sau lần khảo sát đầu tiên. Docker sẽ không tự bật chúng khi khởi động máy. Bạn vẫn có thể chủ động chạy `docker compose start` hoặc `up`. [Chính sách restart của Docker](https://docs.docker.com/engine/containers/start-containers-automatically/) áp dụng cho vòng đời tiến trình. Trạng thái `unhealthy` riêng lẻ không khiến Docker Engine tự khởi động lại một tiến trình vẫn sống.

### Ai kết nối vào đâu?

`127.0.0.1:5433:5432` có ba phần. Host chỉ publish trên IPv4 loopback, nhận ở 5433, chuyển tới 5432 trong container. DBeaver trên Ubuntu dùng host `127.0.0.1`, cổng `5433`, database `siem`, user `siem_lab`. Mật khẩu khởi tạo nằm trong file lab. Dịch vụ cùng mạng dùng `postgres:5432`.

Biến `POSTGRES_*` phục vụ quá trình khởi tạo dữ liệu mới của image này. Nếu đã có database trên volume, sửa biến mật khẩu trong Compose chưa đổi mật khẩu role đã lưu. Không xóa volume để thử đăng nhập lại.

### Đang chạy có nghĩa là truy vấn được không?

```bash
docker compose exec -T postgres pg_isready -U siem_lab -d siem
docker compose exec -T postgres psql -X -U siem_lab -d siem -Atc 'SELECT current_database(), current_user'
```

Lệnh đầu hỏi server có nhận kết nối hay chưa. Lệnh thứ hai chạy truy vấn thật, dự kiến `siem|siem_lab`. Cả hai chạy bên trong container nên chưa thử được đường mạng hoặc xác thực từ DBeaver trên host.

`CMD-SHELL` dùng shell trong container. `interval` là khoảng chờ giữa các lần kiểm tra, `timeout` giới hạn thời gian một lần, `retries` đếm lỗi liên tiếp. `start_period` nếu có cho phép một giai đoạn khởi động trước khi tính lỗi, và một lần thành công sớm có thể kết thúc giai đoạn ưu tiên. Không lấy `5 × 24` làm thời điểm lỗi chính xác vì bản thân phép kiểm tra cũng mất thời gian.

<a id="6-volume"></a>

## 6. Volume và đường đi của một lần ghi

Tưởng tượng PostgreSQL tạo một tệp bên dưới `/var/lib/postgresql/18/docker`. Docker có một mount tại `/var/lib/postgresql`, nên lần ghi đi qua mount vào volume. Nếu tiến trình ghi vào `/tmp/demo` và không có mount bao phủ, tệp thường nằm trong lớp ghi của container. Hãy luôn kiểm tra cả điểm gắn lẫn nơi ứng dụng ghi.

| Cơ chế              | Ai chọn chỗ lưu?                          | Khi thay container                                                            | Ví dụ                                                |
| --------------------- | -------------------------------------------- | ----------------------------------------------------------------------------- | ------------------------------------------------------ |
| Lớp ghi              | Docker quản lý theo ID container           | Mất cùng container cũ                                                      | Tệp nằm ngoài các mount                            |
| Named volume          | Docker quản lý theo tên                   | Còn nếu giữ và gắn lại đúng volume                                    | `postgres:/var/lib/postgresql`                       |
| Anonymous volume      | Docker đặt tên tự sinh                   | Có thể còn trên đĩa nhưng không tự gắn lại sau `down` và `up` | Một số đường dẫn image Kafka khai báo thêm     |
| Bind mount            | Người chạy chọn đường dẫn trên host | Tệp host còn nếu không bị sửa hoặc xóa                                | `./prometheus.yml:/etc/prometheus/prometheus.yml:ro` |
| Bộ nhớ tiến trình | Ứng dụng giữ trên RAM                    | Mất khi tiến trình kết thúc                                              | Trace của Jaeger lab                                  |

`:ro` chỉ cho container đọc qua mount đó. Đường dẫn `./prometheus.yml` được giải theo thư mục file Compose của lab. Nếu gắn đè lên thư mục đã có sẵn trong image, nội dung ở dưới có thể bị che. Khi sửa cấu hình, kiểm tra file mà tiến trình thật sự đọc và cơ chế reload của dịch vụ.

### Tự chứng minh PostgreSQL đang dùng volume

```bash
docker volume ls --filter label=com.docker.compose.project=mini-siem-lab
docker volume inspect mini-siem-lab_postgres --format '{{.Name}} {{.Driver}}'
docker inspect mini-siem-lab-postgres-1 --format '{{range .Mounts}}{{println .Type .Name .Destination .RW}}{{end}}'
docker compose exec -T postgres psql -X -U siem_lab -d siem -Atc 'SHOW data_directory'
```

Kết quả ở mốc khảo sát là `volume mini-siem-lab_postgres /var/lib/postgresql true` và `/var/lib/postgresql/18/docker`. Thư mục thứ hai nằm dưới đường dẫn thứ nhất. Với PostgreSQL 18 trong repo, mount thư mục cha là có chủ đích. Dùng cách này khi kiểm tra các hướng dẫn viết cho phiên bản khác.

| Volume khai báo trong YAML           | Đích trong container                     | Điều cần đối chiếu                             |
| ------------------------------------- | ------------------------------------------ | ---------------------------------------------------- |
| `postgres`                          | `/var/lib/postgresql`                    | `SHOW data_directory`                              |
| `clickhouse`                        | `/var/lib/clickhouse`                    | Truy vấn `system.disks`                           |
| `kafka-1`, `kafka-2`, `kafka-3` | `/var/lib/kafka/data` trên từng broker | Thư mục log và metadata thực tế, xem mục 9     |
| `prometheus`                        | `/prometheus`                            | Đường dẫn TSDB của server                       |
| `grafana`                           | `/var/lib/grafana`                       | Nơi lưu cơ sở dữ liệu và trạng thái Grafana |

### Từ giữ dữ liệu đến khôi phục được

Volume nằm trên cùng SSD vẫn có thể mất cùng SSD. Xác định hai con số trước khi chọn cách sao lưu.

- **RPO** là lượng dữ liệu chấp nhận mất, tính theo thời gian. Nếu bản sao cuối từ 09:00 và máy hỏng 09:45, khoảng trống có thể tới 45 phút.
- **RTO** là thời gian mục tiêu để khôi phục dịch vụ. Tính cả tìm bản sao, nạp dữ liệu, xác minh và mở lại ứng dụng.

**Thay đổi trên host, tùy chọn.** Bài mẫu dưới ghi bản dump logic của database `siem` vào thư mục riêng mới, không ghi đè bản cũ. Chỉ chạy với dữ liệu được phép sao lưu, đủ dung lượng và nơi lưu thích hợp. Bản dump có thể chứa dữ liệu nhạy cảm.

```bash
(
  set -eu
  umask 077
  folder=$(mktemp -d "$HOME/siem-backup.XXXXXXXX")
  echo "$folder"
  docker compose exec -T postgres pg_dump -U siem_lab -d siem -Fc > "$folder/siem.dump.part"
  docker compose exec -T postgres pg_restore --list < "$folder/siem.dump.part" > "$folder/catalog.txt"
  mv "$folder/siem.dump.part" "$folder/siem.dump"
  sha256sum "$folder/siem.dump"
)
```

Shell Ubuntu xử lý `>` nên tệp nằm trên host. `-T` tắt terminal giả để luồng nhị phân không bị biến đổi. Nếu dump hay đọc danh mục lỗi, tên `.part` nhắc bạn bản sao chưa đạt bước kiểm tra. `pg_dump` một database không bao gồm mọi role toàn cụm, chứng chỉ hay cấu hình dịch vụ. Đọc danh mục và tính checksum cũng chưa chứng minh restore thành công.

**Diễn tập đúng cách.** Dùng một PostgreSQL độc lập chỉ dành cho thử nghiệm, xác nhận đúng máy đích và database trống, phục hồi bằng `pg_restore`, so số bản ghi, ràng buộc và một truy vấn nghiệp vụ đã biết đáp án. Ghi lại thời gian thực tế. Giữ bản sao được bảo vệ ở nơi độc lập với máy nguồn. Xem [pg_dump 18](https://www.postgresql.org/docs/18/app-pgdump.html), [volume](https://docs.docker.com/engine/storage/volumes/) và [bind mount](https://docs.docker.com/engine/storage/bind-mounts/).

<a id="7-network"></a>

## 7. Network, DNS và cổng

Câu hỏi đầu tiên khi thấy `connection refused` là **tiến trình gọi đang ở đâu?** `localhost` luôn được hiểu theo không gian mạng của bên gọi. Trong bridge mặc định của lab, mỗi container có không gian mạng riêng.

```text
DBeaver trên Ubuntu ─► 127.0.0.1:5433 ─► postgres:5432
Ứng dụng cùng bridge ──────────────────► postgres:5432
Grafana trong bridge ──────────────────► prometheus:9090
Trình duyệt Ubuntu ──► 127.0.0.1:9091 ─► prometheus:9090
```

| Dịch vụ         | Ubuntu qua loopback                          | Trong `mini-siem-lab_default` |
| ----------------- | -------------------------------------------- | ------------------------------- |
| Kafka 1           | `localhost:19092`                          | `kafka-1:9092`                |
| Kafka 2           | `localhost:29092`                          | `kafka-2:9092`                |
| Kafka 3           | `localhost:39092`                          | `kafka-3:9092`                |
| PostgreSQL        | `127.0.0.1:5433`                           | `postgres:5432`               |
| ClickHouse HTTP   | [Ping cổng 8124](http://127.0.0.1:8124/ping) | `clickhouse:8123`             |
| ClickHouse native | `127.0.0.1:19001`                          | `clickhouse:9000`             |
| Prometheus        | [Cổng 9091](http://127.0.0.1:9091)           | `prometheus:9090`             |
| Grafana           | [Cổng 3001](http://127.0.0.1:3001)           | `grafana:3000`                |
| Jaeger UI         | [Cổng 16687](http://127.0.0.1:16687)         | `jaeger:16686`                |
| OTLP gRPC         | `127.0.0.1:14317`                          | `jaeger:4317`                 |
| OTLP HTTP         | `127.0.0.1:14318`                          | `jaeger:4318`                 |

PostgreSQL của hai dự án có thể cùng nghe 5432 bên trong hai container. Cặp IP và cổng TCP được publish trên cùng host phải tránh xung đột. Cổng lệch của lab cho phép chạy song song với flash-sale. Tên DNS service ổn định hơn IP nội bộ khi container được tạo lại. Client vẫn phải mở kết nối mới nếu kết nối cũ bị đứt.

### Thí nghiệm hai góc nhìn

```bash
docker network inspect mini-siem-lab_default --format '{{range .Containers}}{{println .Name .IPv4Address}}{{end}}'
docker compose port prometheus 9090
curl -fsS --max-time 5 http://127.0.0.1:9091/-/ready
docker compose exec -T grafana wget -T 5 -qO- http://prometheus:9090/-/ready
```

Kỳ vọng cổng host `127.0.0.1:9091` và hai thông báo ready. Nếu host thành công còn Grafana thất bại, kiểm tra tên service, network chung và công cụ `wget` trong image. Nếu chiều ngược lại lỗi, kiểm tra cổng publish và context. Trỏ Grafana tới `localhost:9091` sẽ đưa nó về chính Grafana.

**Ranh giới truy cập.** Gắn cổng vào loopback hạn chế nơi Docker publish cổng. Container cùng mạng vẫn có thể đi thẳng tới cổng nội bộ. Kafka lab dùng PLAINTEXT và các tài khoản lab là giá trị công khai. Giữ cấu hình này trong môi trường học riêng. Xem [network trong Compose](https://docs.docker.com/compose/how-tos/networking/).

<a id="8-kafka"></a>

## 8. Kafka qua hành trình của một sự kiện

### Topic, partition, offset và group

Giả sử producer ghi sự kiện `E42` vào topic `ingest.raw`. Để dễ tính, giả sử khóa nguồn được ánh xạ vào partition 7 và broker trả về offset 105. Đây là số minh họa, không cần gửi sự kiện thật.

```text
ingest.raw / partition 7
offset       103    104    105    106    107
bản ghi       A      B     E42     C      D
                           ▲
                 vị trí đọc tiếp đã commit = 105
```

1. **Producer** gửi bản ghi tới broker giữ **leader** của partition. Một **topic** là luồng có tên, được chia thành nhiều **partition** để xử lý song song.
2. **Offset** là vị trí trong một partition. Offset 105 của partition 8 chỉ bản ghi khác. Muốn tìm lại E42, giữ đủ bộ `topic, partition, offset`.
3. Một **consumer group** chia các partition giữa thành viên. Ở một thời điểm ổn định, mỗi partition được giao cho một thành viên trong cùng group theo cơ chế consumer group thông thường. Group khác có thể đọc độc lập.
4. Consumer đọc E42, xử lý thành công rồi commit vị trí tiếp theo là 106. Nếu tiến trình chết sau khi ghi đích nhưng trước commit, E42 có thể được đọc lại.
5. [Client Go của dự án](../internal/platform/kafkax/kafkax.go) tắt auto-commit. Khi thiết kế nơi ghi, cần chọn cách nhận diện bản ghi trùng. Producer idempotent giúp chống trùng do retry ở tầng producer, chưa bảo đảm mỗi tác dụng phụ ở database chỉ xảy ra một lần.

**Mẹo về thứ tự.** Kafka đảm bảo thứ tự trong từng partition. Hai bản ghi cần cùng thứ tự phải dùng cách phân vùng nhất quán. Tăng số partition có thể đổi ánh xạ khóa. Đó là lý do script phát hiện lệch số lượng rồi báo lỗi thay vì âm thầm tăng.

### Ba broker giải quyết hai bài toán riêng

- **Dữ liệu.** `replication.factor=3` đặt ba replica cho mỗi partition. Leader phục vụ ghi, follower sao chép. ISR là tập replica theo kịp leader theo tiêu chí của Kafka.
- **Metadata.** Ba node cùng giữ vai trò `broker,controller` trong KRaft. Controller quorum cần đa số, tức hai trong ba phiếu. Cổng `9093` dùng cho controller. Compose không có ZooKeeper.
- **Miền sự cố.** Ba nhãn rack khác nhau giúp lab mô phỏng phân bổ. Một lần mất nguồn laptop vẫn làm cả ba ngừng cùng lúc.

Với `acks=all` trong `kafkax` và `min.insync.replicas=2`, xét một partition có leader hoạt động và ISR ổn định.

| ISR | Khi ghi                                                                                        |
| --- | ---------------------------------------------------------------------------------------------- |
| 3   | Phải chờ đủ ba replica trong ISR.                                                          |
| 2   | Có thể ghi và phải chờ cả hai. Đã hết phần dự phòng cho một lỗi replica nữa.    |
| 1   | Không đủ ngưỡng, yêu cầu ghi kiểu này không thành công. Client có thể thử lại. |

`unclean.leader.election.enable=false` tránh tự chọn replica không đồng bộ làm leader khi thiếu replica phù hợp. Đổi lại partition có thể tạm mất khả dụng. Xem [cấu hình broker](https://kafka.apache.org/44/configuration/broker-configs/) và [cấu hình producer](https://kafka.apache.org/44/configuration/producer-configs/).

### Vì sao Kafka kết nối lần đầu được mà ghi vẫn lỗi?

`KAFKA_LISTENERS` cho biết broker lắng nghe ở đâu. `KAFKA_ADVERTISED_LISTENERS` là địa chỉ broker trả trong metadata. Client kết nối broker khởi đầu, nhận danh sách rồi tìm broker đang giữ leader. Vì vậy cần kiểm tra cả đường đi sau bước đầu.

| Client                        | Danh sách bootstrap gợi ý                        |
| ----------------------------- | --------------------------------------------------- |
| Go chạy trên Ubuntu         | `localhost:19092,localhost:29092,localhost:39092` |
| Go cùng network Compose      | `kafka-1:9092,kafka-2:9092,kafka-3:9092`          |
| CLI nằm trong chính kafka-1 | `localhost:9092` cho lần kết nối đầu         |

Ví dụ, nếu CLI trên host nhận địa chỉ `kafka-2:9092` thì DNS nội bộ Docker có thể không phân giải được trên Ubuntu. Trước khi tăng timeout, hãy kiểm tra listener đang dùng.

### Bảy topic nghiệp vụ

[Script khởi tạo](../scripts/lab-topics.sh) tạo topic tường minh vì broker tắt tự tạo. Khi topic đã có, script vẫn áp dụng lại một số cấu hình. Mọi topic sau dùng RF 3, min ISR 2 và `max.message.bytes=1048576`.

| Topic               | Partition | Retention                   | Công dụng                                |
| ------------------- | --------: | --------------------------- | ------------------------------------------ |
| `ingest.raw`      |        48 | 72 giờ                     | Nhận log thô                             |
| `events.norm`     |        48 | 24 giờ                     | Sự kiện chuẩn hóa                      |
| `signals`         |        12 | 7 ngày                     | Tín hiệu                                 |
| `alert`           |        12 | 7 ngày                     | Cảnh báo                                 |
| `ingest.raw.dlq`  |         6 | 14 ngày                    | Nhánh lỗi của log thô                  |
| `events.norm.dlq` |         6 | 14 ngày                    | Nhánh lỗi của sự kiện chuẩn hóa     |
| `sink.watermark`  |         1 | 24 giờ, compact và delete | Lưu tiến độ của từng sink theo khóa |

DLQ là nơi dành cho bản ghi xử lý lỗi theo chính sách ứng dụng. Broker không tự chuyển message lỗi sang đó. Retention áp dụng theo segment nên thời điểm xóa thực tế có thể trễ. Compaction giữ giá trị mới theo khóa khi dọn, không bảo đảm chỉ còn đúng một giá trị ngay sau lúc ghi. Đọc [chính sách topic](https://kafka.apache.org/44/configuration/topic-configs/).

```bash
docker compose exec -T kafka-1 /opt/kafka/bin/kafka-topics.sh --bootstrap-server localhost:9092 --list
docker compose exec -T kafka-1 /opt/kafka/bin/kafka-topics.sh --bootstrap-server localhost:9092 --describe --topic ingest.raw
docker compose exec -T kafka-1 /opt/kafka/bin/kafka-consumer-groups.sh --bootstrap-server localhost:9092 --list
```

Các CLI này khởi động JVM. Chạy từng lệnh, tránh đặt vào vòng lặp mỗi giây. Ngoài bảy topic, có thể thấy topic nội bộ như `__consumer_offsets` hoặc topic test.

```text
PartitionCount: 48    ReplicationFactor: 3
Partition: 0    Leader: 2    Replicas: 2,3,1    Isr: 1,2,3
```

Kết quả rút gọn khi khảo sát cho thấy partition 0 có đủ ISR. Muốn kết luận toàn topic phải xem cả 48 dòng. Số leader có thể đổi sau lần bầu lại.

### Tính dung lượng và thời gian bắt kịp

- Bảy topic có `48 + 48 + 12 + 12 + 6 + 6 + 1 = 133` partition logic, tương ứng 399 replica ở RF 3, chưa tính topic nội bộ. 48 partition cho phép tối đa 48 thành viên cùng group có partition của riêng topic đó để đọc. Phân phối khóa lệch vẫn có thể khiến một thành viên quá tải.
- Ví dụ `ingest.raw` nhận đều **1 MB/s sau nén** trong 72 giờ. Dữ liệu trước nhân bản xấp xỉ `1 × 72 × 3600 = 259.200 MB`. Ba bản sao cần khoảng **777,6 GB** trên cùng laptop, chưa tính chỉ mục, segment và dung lượng dự phòng. Đây là giả định tính tải, không phải mức đo trên máy.
- Nếu backlog có 120.000 bản ghi, đầu vào 800 bản ghi/s và consumer xử lý 1.000 bản ghi/s, tốc độ rút backlog là 200/s. Cần 600 giây để bắt kịp khi hai tốc độ giữ nguyên. Nếu đầu vào bằng hoặc vượt khả năng xử lý, chờ thêm không giúp rút backlog.
- Lag theo offset thường chỉ gần đúng số bản ghi chờ. Theo dõi thêm tuổi sự kiện cũ nhất, tốc độ từng partition và thời gian còn lại trước khi mất khả năng phát lại.

<a id="9-dieu-tra-du-lieu-kafka"></a>

## 9. Điều tra dữ liệu Kafka đang nằm ở đâu

**Rủi ro đã quan sát.** Ngày 15/12/2026, cả ba broker có khoảng 4 KiB ở `/var/lib/kafka/data` và 37 MiB ở `/tmp/kafka-logs`. Kích thước chỉ là manh mối. Phải chứng minh vị trí metadata, partition và mount bao phủ trước khi kết luận.

### Bước 1. Xác nhận mount của từng container đang chạy

```bash
for broker in kafka-1 kafka-2 kafka-3; do
  echo "$broker"
  id=$(docker compose ps -q "$broker")
  if [ -n "$id" ]; then
    docker inspect "$id" --format '{{range .Mounts}}{{println .Type .Name .Destination}}{{end}}'
  else
    echo "Chưa thấy broker chạy trong project này"
  fi
done
```

Ở mốc khảo sát, các đích là `/var/lib/kafka/data`, `/etc/kafka/secrets` và `/mnt/shared/config`. Không có volume bao phủ `/tmp/kafka-logs`.

### Bước 2. So với đường dẫn thật

```bash
for broker in kafka-1 kafka-2 kafka-3; do
  echo "$broker"
  docker compose exec -T "$broker" du -sh /var/lib/kafka/data /tmp/kafka-logs
  docker compose exec -T "$broker" ls -d /tmp/kafka-logs/meta.properties /tmp/kafka-logs/ingest.raw-0
done
docker compose logs --no-color kafka-1 | grep -E '[[:space:]](log[.]dir|log[.]dirs|metadata[.]log[.]dir) =' | tail -6
```

Ở mốc này log in `log.dir = [/tmp/kafka-logs]`, `log.dirs = null`. Có `meta.properties` và thư mục partition dưới `/tmp/kafka-logs`. Log khởi động có thể đã xoay vòng. Nếu không tìm thấy dòng nào, chưa thể kết luận Kafka không có dữ liệu. Nếu đường dẫn đổi, đối chiếu cấu hình hiệu lực mới.

Hỏi trực tiếp các broker về vị trí replica của topic để đối chiếu thêm. Lệnh sau dùng CLI của Kafka và chỉ lọc đường dẫn, không đọc nội dung sự kiện.

```bash
docker compose exec -T kafka-1 /opt/kafka/bin/kafka-log-dirs.sh --bootstrap-server localhost:9092 --describe --topic-list ingest.raw | grep -oE '"logDir"[^,}]+' | sort | uniq -c
```

Kết quả khi khảo sát là `3 "logDir":"/tmp/kafka-logs"`. Nếu CLI báo lỗi hoặc không in đường dẫn, xem lại đầu ra gốc trước khi bộ lọc văn bản xử lý.

### Bước 3. Quyết định trước khi thao tác

| Việc định làm                              | Hệ quả trong lab đã khảo sát                                                                             |
| ---------------------------------------------- | -------------------------------------------------------------------------------------------------------------- |
| Dừng rồi bật lại đúng container          | Giữ lớp ghi. Vẫn cần backup nếu dữ liệu quan trọng.                                                    |
| Đổi healthcheck rồi chạy `up`            | Compose có thể thay broker, làm mất lớp ghi cũ dù thay đổi trông nhỏ.                               |
| `down` rồi dựng lại                       | Container cũ bị xóa. Named volume trống không giúp khôi phục các tệp nằm ngoài mount.              |
| Chỉ đặt `KAFKA_LOG_DIRS` trỏ vào volume | Tiến trình mới nhìn đường dẫn mới. Docker không tự di chuyển metadata và partition cũ sang đó. |

**Hướng sửa để đánh giá trên lab độc lập** là đặt `KAFKA_LOG_DIRS: /var/lib/kafka/data` trong `x-kafka-env` và xác nhận nơi ghi metadata. Không áp dụng trực tiếp lên ba broker có dữ liệu cần giữ.

**Tiêu chí nghiệm thu trước khi thay cụm có dữ liệu.** Kiểm kê cluster ID, node ID, topic, cấu hình, offset group và watermark. Chốt phần dữ liệu cần giữ và phương án sao lưu nhất quán phù hợp KRaft. Thử khôi phục ở môi trường cách ly, tránh trùng cổng, tên volume và kết nối đến cụm gốc. Trên bản thử, ghi một bản ghi đánh dấu, thay container, kiểm tra vẫn đọc lại được bản ghi, metadata, offset và ISR. Nếu chưa có đường phục hồi đã thử, dừng ở khâu khảo sát. Sao chép tùy tiện thư mục của các broker đang ghi không chứng minh được tính nhất quán.

**Bài học vận hành.** Một lần `restart` thành công chỉ thử được đường khởi động lại. Muốn kiểm tra tính bền qua thay container, phải thử việc thay container trên dữ liệu có thể bỏ.

<a id="10-hai-kho"></a>

## 10. Hai kho dữ liệu và hai kiểu truy vấn

Lúc 09:10 người trực muốn đếm số lần đăng nhập lỗi trong một giờ, nhóm theo nguồn. Sau đó họ gán một cảnh báo cho đồng nghiệp. Hai thao tác đọc và ghi có đặc điểm rất khác.

|                                 | ClickHouse                                           | PostgreSQL                                                      |
| ------------------------------- | ---------------------------------------------------- | --------------------------------------------------------------- |
| Kiểu tải chính trong dự án | Phân tích sự kiện, OLAP                          | Giao dịch và quản trị, OLTP                                 |
| Dữ liệu thường đọc        | Vài cột trên nhiều dòng                         | Một nhóm bản ghi có quan hệ                                |
| Câu hỏi thiết kế            | Quét bao nhiêu dữ liệu, gom theo chiều nào?    | Thay đổi nào phải thành công hoặc thất bại cùng nhau? |
| Điều cần đo                 | Số byte đọc, thời gian truy vấn, tốc độ nạp | Độ trễ giao dịch, kết nối, thời gian chờ khóa          |

**PostgreSQL.** Mở phiên tương tác bên trong container.

```bash
docker compose exec postgres psql -X -U siem_lab -d siem
```

Trong `psql`, chạy `SELECT current_database(), current_user, version();` rồi `\dt` để liệt kê bảng trong search path. Thoát bằng `\q`. Nếu không có bảng, xem lại database, schema và migration trước khi cho rằng Docker làm mất dữ liệu.

**ClickHouse.** Dùng lời nhắc mật khẩu để tránh ghi trực tiếp vào lịch sử lệnh. Xem giá trị lab ở `CLICKHOUSE_PASSWORD` trong Compose.

```bash
docker compose exec clickhouse clickhouse-client --user siem_lab --ask-password
```

Trong ClickHouse client, chạy từng câu sau.

```sql
SHOW DATABASES;
SHOW TABLES;
SELECT version(), now();
SELECT name, path FROM system.disks;
SELECT number % 3 AS source_id, count() AS events
FROM numbers(10)
GROUP BY source_id
ORDER BY source_id;
```

`numbers(10)` sinh các số 0 đến 9 ngay trong truy vấn. Chia lấy dư cho 3, nhóm 0 nhận 0, 3, 6, 9 nên có 4 sự kiện. Hai nhóm còn lại mỗi nhóm có 3. Tổng phải bằng 10. Không cần tạo bảng thật. Gõ `exit` để thoát.

Ở mốc khảo sát, disk mặc định là `/var/lib/clickhouse/`. Database hiển thị gồm `default` và các database hệ thống. Dùng kết quả đó cùng trạng thái `event-sink` ở mục 1 để giải thích vì sao chưa nên giả định có bảng `events`. Đọc [ADR về kho sự kiện](adr/0001-clickhouse-kho-su-kien.md).

<a id="11-quan-sat"></a>

## 11. Quan sát bằng log, metric và trace

Giả sử người dùng nói “mất 4 giây mới thấy kết quả”. Cần biết điểm đầu, điểm cuối và bao nhiêu yêu cầu cùng gặp tình trạng đó.

| Tín hiệu | Câu hỏi                                             | Công cụ và giới hạn                                                                        |
| ---------- | ----------------------------------------------------- | ----------------------------------------------------------------------------------------------- |
| Log        | 09:00:04 xảy ra lỗi nào?                           | `docker compose logs` xem stdout và stderr ứng dụng đã ghi qua logging driver phù hợp. |
| Metric     | Bao nhiêu phần trăm yêu cầu chậm trong 5 phút? | Prometheus lấy mẫu theo thời gian. Cần có metric phù hợp.                                |
| Trace      | Trong một yêu cầu chậm, thời gian nằm ở đâu? | Jaeger cần ứng dụng tạo, truyền và xuất span.                                            |
| Dashboard  | Những tín hiệu nào biến đổi cùng lúc?        | Grafana truy vấn nguồn dữ liệu đã cấu hình.                                             |

### Thực hành Prometheus và Grafana

1. Mở [Targets](http://127.0.0.1:9091/targets). [prometheus.yml](../deploy/lab/prometheus.yml) đặt `scrape_interval: 15s` và target `localhost:9090`. Ở đây Prometheus đang gọi chính nó.
2. Mở [Prometheus](http://127.0.0.1:9091), chạy `up`. Giá trị 1 nghĩa là lần scrape đó thành công, 0 nghĩa là thất bại. Không thấy series của Go có thể vì chưa cấu hình target.
3. Thử `up{job="prometheus"}` rồi `min_over_time(up{job="prometheus"}[5m])`. Nếu có mẫu 0 trong cửa sổ, biểu thức thứ hai trả 0 dù hiện tại đã xanh. Không có mẫu khác với mẫu giá trị 0.
4. Mở [Grafana](http://127.0.0.1:3001), dùng thông tin khởi tạo `GF_SECURITY_ADMIN_*` trong Compose nếu chưa đổi. Vào Explore, chọn Prometheus rồi chạy lại `up`. [Cấu hình datasource](../deploy/lab/grafana/datasources.yaml) dùng `http://prometheus:9090` và `http://jaeger:16686`.
5. Mở [Jaeger](http://127.0.0.1:16687). Nếu chưa có service, kiểm tra ứng dụng có xuất trace, giao thức OTLP, khoảng thời gian và Jaeger có vừa khởi động lại không. Grafana biết địa chỉ Jaeger không đồng nghĩa ứng dụng đã phát trace.

Kết quả đo trực tiếp khi viết bài chỉ có một target Prometheus tự đo, trạng thái `up`. Thêm `localhost:9464` vào cấu hình bên trong container sẽ trỏ về Prometheus. Nếu cần scrape ứng dụng trên host, phải thiết kế đường mạng và địa chỉ bind phù hợp trước. Xem [PromQL cơ bản](https://prometheus.io/docs/prometheus/latest/querying/basics/).

### Bốn tín hiệu theo Google SRE

Áp dụng [Monitoring Distributed Systems](https://sre.google/sre-book/monitoring-distributed-systems/) vào mini-siem. Bảng sau là đề xuất đo, chưa phải danh sách dashboard có sẵn.

| Tín hiệu   | Đo ở đâu?                                                            | Khi nào dễ hiểu nhầm?                                          |
| ------------ | ------------------------------------------------------------------------ | ------------------------------------------------------------------ |
| Lưu lượng | Sự kiện/s và byte/s mỗi tầng                                        | Cùng số sự kiện nhưng kích thước thay đổi gấp mười.   |
| Độ trễ    | p50, p95, p99 thời gian nhận tới Ack và nhận tới truy vấn được | Ack nhanh nhưng consumer chậm, sự kiện vẫn xuất hiện muộn. |
| Lỗi         | Tỷ lệ từ chối, timeout, DLQ, thất bại ghi                          | Chỉ đếm HTTP 500 sẽ bỏ sót nhánh xử lý bất đồng bộ.   |
| Bão hòa    | Tuổi backlog, dung lượng còn lại, thời gian chờ I/O và CPU       | CPU trung bình thấp vẫn có thể có một partition quá tải.  |

**Mẹo thiết kế metric.** Nếu một metric có 5 trạng thái, 8 service và 10.000 giá trị nguồn, số tổ hợp nhãn có thể tới 400.000 trước khi tính bucket histogram. Tránh đưa ID sự kiện, trace ID hay nội dung log vào label. Chọn nhãn hữu hạn, dùng trace hoặc log đã che dữ liệu để truy vết một trường hợp.

<a id="12-khoi-dong"></a>

## 12. Thứ tự khởi động, sẵn sàng và phục hồi

```yaml
depends_on:
  prometheus:
    condition: service_healthy
```

Đây là phần của Grafana. Khi Compose dựng các service liên quan, nó chờ Prometheus vượt healthcheck trước khi khởi động Grafana. Grafana có datasource Jaeger nhưng không khai báo cạnh phụ thuộc tương tự với Jaeger.

| Điều kiện                       | Chờ điều gì?                | Ví dụ                                              |
| ---------------------------------- | ------------------------------- | ---------------------------------------------------- |
| `service_started`                | Container đã bắt đầu chạy | Dịch vụ có khả năng chờ và tự kết nối lại |
| `service_healthy`                | Healthcheck thành công        | Grafana chờ Prometheus                              |
| `service_completed_successfully` | Tác vụ kết thúc với mã 0  | Migration chạy một lần, ví dụ thiết kế        |

**Thử suy luận.** Prometheus ngừng sau 30 phút. Điều kiện khởi động ban đầu không đảm bảo Grafana luôn lấy được dữ liệu. Cần xử lý lỗi khi chạy, hiển thị trạng thái và thử kết nối lại. Kiểm tra [thứ tự khởi động trong Compose](https://docs.docker.com/compose/how-tos/startup-order/).

### Đặt giới hạn cho retry

Trong [bài viết của AWS về timeout, retry và jitter](https://aws.amazon.com/builders-library/timeouts-retries-and-backoff-with-jitter/), một vấn đề quan trọng là các client cùng thử lại có thể tăng tải đúng lúc hệ thống đang yếu.

- Giả sử ba tầng đều cho phép tối đa ba lần gọi tính cả lần đầu. Một yêu cầu có thể dẫn tới `3 × 3 × 3 = 27` lần gọi xuống tầng cuối. Xác định rõ tầng nào chịu trách nhiệm retry.
- Phân biệt lỗi tạm thời với sai mật khẩu hoặc sai tên topic. Retry vô hạn không sửa được cấu hình sai.
- Với thao tác có thể thử lại, đặt hạn tổng, tăng khoảng nghỉ dần và thêm dao động ngẫu nhiên có giới hạn. Đừng vượt ngân sách thời gian của bên gọi.
- Sau timeout, bên nhận có thể đã ghi thành công. Hãy thiết kế khóa chống trùng hoặc cách đối soát trước khi gửi lại. Với producer bất đồng bộ của repo, xem thêm giới hạn hàng đợi và cách `Flush` khi tắt.

<a id="13-makefile"></a>

## 13. Makefile điều phối những gì?

Từ `deploy/lab`, `make -C ../.. lab-up` tương ứng `make lab-up` tại gốc. [Makefile](../Makefile) đặt `LAB_COMPOSE = docker compose -f deploy/lab/compose.yaml`. Chạy từ gốc bằng `docker compose` trần có thể không tìm thấy file này.

```text
lab-up
  ├─ up -d --wait --wait-timeout 300
  │    lỗi → bỏ qua cả hai script sau
  ├─ scripts/lab-topics.sh
  │    lỗi → bỏ qua lab-check
  └─ scripts/lab-check.sh
       cuối cùng in thời gian và trả mã thoát
```

`-d` chạy nền. `--wait` chờ container chạy hoặc healthy khi có healthcheck. 300 giây chỉ là giới hạn cho bước chờ của Compose. Hai script sau còn mất thêm thời gian. Nếu bước sau thất bại, các container vừa dựng có thể vẫn đang chạy. `&&` không hoàn tác thay đổi trước đó.

| Lệnh tại gốc repo      | Tác dụng và mức ảnh hưởng                                                                                                                                                                       |
| ------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `make`                  | Xem danh sách lệnh.                                                                                                                                                                                  |
| `make lab-up`           | **Thay đổi.** Dựng hoặc cập nhật container, cấu hình topic rồi kiểm tra. Dùng cho lab mới sau khi xác nhận đúng context, project và cổng.                                      |
| `make lab-topics`       | **Thay đổi.** Tạo topic thiếu, áp lại cấu hình rồi kiểm số partition. Đọc phần retention nếu lab đã có dữ liệu.                                                              |
| `make lab-check`        | **Thay đổi tạm thời.** Đọc trạng thái, cổng, phiên bản, broker, rack, tạo topic thử để kiểm RF, ISR, min ISR và bầu leader, cố xóa topic đó, rồi kiểm topic nghiệp vụ. |
| `make lab-certs`        | **Ghi tệp.** Giữ CA đã có, tạo chứng chỉ còn thiếu và viết registry trong `deploy/lab/certs`. Khóa riêng không được đưa vào Git hoặc build context.                      |
| `make test-integration` | **Có thể ghi dữ liệu thử.** Chỉ chạy trên lab dành cho test, sau khi xem test đụng vào đâu.                                                                                        |
| `make lab-down`         | **Mất dữ liệu.** Gọi `down --volumes --remove-orphans`. Có thể xóa cả volume cơ sở dữ liệu và container cũ cùng project.                                                        |

**Lần đầu trên máy mới, có thay đổi.** Kiểm tra `docker context show`, `docker compose ls -a`, `docker compose ps -a` và các cổng ở mục 7. Chỉ khi đã xác nhận đây là lab mới, chạy `make -C ../.. lab-up`. Khi lệnh thành công, kiểm tra tám service, bảy topic và đường ghi thực tế ở mục 9 trước khi đưa vào dữ liệu muốn giữ. Lab đã tạo và đang dừng thì xem mục 14.

<a id="14-vong-doi"></a>

## 14. Vòng đời và cách nghỉ làm an toàn

<a id="chon-start-hay-up"></a>

### 14.1. Chọn `docker compose start` hay `docker compose up -d`?

Hãy hỏi hai câu. **Container mình muốn chạy đã tồn tại chưa? Mình có muốn áp dụng cấu hình mới không?**

- [`docker compose start`](https://docs.docker.com/reference/cli/docker/compose/start/) bật lại container đã tạo và đang dừng. Nếu container đã bị xóa, không còn gì để bật. Lệnh không thay container để áp dụng cấu hình mới.
- [`docker compose up -d`](https://docs.docker.com/reference/cli/docker/compose/up/) đối chiếu các service cần chạy với container hiện có. Compose có thể tạo network, volume và container còn thiếu, tải image khi cần, hoặc thay container nếu cấu hình hay image đã thay đổi. Nếu mọi thứ vẫn khớp, Compose thường dùng lại container cũ.
- `-d` là viết tắt của `--detach`. Nó cho phép bạn lấy lại terminal trong khi các service chạy nền. Nếu chỉ gõ `docker compose up`, terminal gắn với đầu ra các service và `Ctrl+C` thường dừng chúng. Với `docker compose logs -f`, `Ctrl+C` chỉ dừng xem log. Lệnh `start` tự trả terminal sau khi khởi động, không cần thêm `-d`.

| Tình huống | Chọn lệnh nào? | Vì sao? |
| --- | --- | --- |
| Tối qua chạy `stop`, sáng nay muốn làm tiếp | `docker compose start` | Giữ nguyên ID và lớp ghi cũ. |
| Chỉ cần PostgreSQL đã tạo | `docker compose start postgres` | Chọn đúng service bằng tên trong YAML. |
| Lần đầu dựng một project Compose thông thường | `docker compose up -d` | Cần tạo tài nguyên. Riêng mini-siem có thêm bước tạo topic ở mục 13. |
| Đã sửa cổng hoặc biến môi trường và muốn áp dụng | Xem trước bằng `docker compose --dry-run up -d` | Nếu có `Recreate`, kiểm tra dữ liệu trước khi chạy thật. |
| Cần tạo service còn thiếu và giữ nguyên các container đã có | `docker compose up -d --no-recreate` | Cấu hình mới của container cũ có thể chưa có hiệu lực. Lệnh vẫn có thể bật các service khác trong phạm vi gọi. |
| Đổi Dockerfile của service có `build:` | `docker compose up -d --build` sau khi kiểm tra dữ liệu | Build image trước khi chạy. Tám service mini-siem hiện dùng image có sẵn. |

### 14.2. Đoán kết quả khi đổi cổng Redis

**Ví dụ trên giấy.** Không cần sửa Redis đang dùng. Giả sử container Redis tên `demo-redis`, ID `abc123`, được tạo với cổng `6379:6379`. Bạn chạy `stop` rồi chỉ sửa YAML thành `6380:6379`. Cổng bên trái ở Ubuntu, cổng bên phải trong container. Mỗi hàng dưới đây bắt đầu từ cùng trạng thái vừa dừng.

| Lệnh | ID sau khi chạy | Cổng trên Ubuntu | Lý do |
| --- | --- | --- | --- |
| `docker compose start` | `abc123` | 6379 | Bật lại container có ánh xạ cổng cũ. |
| `docker compose up -d --no-recreate` | `abc123` | 6379 | Giữ container có sẵn dù YAML khác. |
| `docker compose up -d` | Ví dụ `xyz789` | 6380 | Nếu thành công, Compose thay container để áp dụng ánh xạ mới. |

Tên `demo-redis` có thể giữ nguyên dù ID đã đổi. Đó là lý do khi điều tra dữ liệu biến mất, hãy so ID và mount. Nếu chỉ sửa chú thích trong YAML, cấu hình hiệu lực không đổi nên riêng việc đó không đòi hỏi thay container.

### 14.3. Tự xem kế hoạch của mini-siem mà không bật lab

Từ `~/code/mini-siem/deploy/lab`, chạy từng dòng và giữ nguyên `--dry-run` ở hai lệnh cuối.

```bash
docker compose ps -a                         # Kể cả các container đã dừng
docker compose ps -a -q kafka-1              # Chỉ lấy ID của broker thứ nhất
docker compose --dry-run up -d               # Nếu chạy up, service nào sẽ bị thay?
docker compose --dry-run up -d --no-recreate # So với phương án giữ container cũ
```

Đọc các động từ trong [kết quả mô phỏng của Compose](https://docs.docker.com/reference/cli/docker/compose/#use-dry-run-mode-to-test-your-command). `Create` là tạo mới, `Recreate` là thay container cũ, `Starting` là bắt đầu chạy. Trong mô phỏng, `Started` mô tả bước dự kiến. Chạy lại `docker compose ps -a` để đối chiếu trạng thái thật.

**Kết quả trên laptop ngày 15/12/2026.** Sau khi đổi chính sách restart, cả tám container vẫn tồn tại và đều đã dừng. Mô phỏng `up -d` báo `Recreate` cho cả tám, gồm ba broker. Khi thêm `--no-recreate`, kế hoạch giữ lại các container hiện có. Docker có thể đã nhận chính sách mới qua `docker update` trong khi Compose vẫn đối chiếu với cấu hình lúc tạo container.

Nếu chỉ muốn làm tiếp với dữ liệu Kafka cũ, dùng `docker compose start`. Trước khi chấp nhận `Recreate`, đọc [mục 9](#9-dieu-tra-du-lieu-kafka). Mô phỏng giúp nhìn thấy kế hoạch, còn việc dữ liệu có sống qua lần thay container hay không phụ thuộc vào nơi ứng dụng ghi.

<details>
<summary>Tự kiểm tra. Nếu tối qua đã chạy down, sáng nay start có lấy lại được dữ liệu không?</summary>

`down` đã xóa container nên `start` không thể bật lại. Named volume thường còn nếu không dùng `-v`. Container mới chỉ có thể đọc dữ liệu cũ khi gắn đúng volume chứa dữ liệu đó. Với Kafka ở mục 9, bản ghi nằm ngoài volume nên dựng lại cùng tên không khôi phục được lớp ghi cũ.

</details>

### 14.4. Bảng tra vòng đời và quy trình cuối ngày

| Lệnh Compose | Tác động                                                                               | Lớp ghi cũ   | Named volume                           |
| ------------- | ----------------------------------------------------------------------------------------- | -------------- | -------------------------------------- |
| `stop`      | Dừng tiến trình, giữ container                                                        | Giữ           | Giữ                                   |
| `start`     | Bật container đã có                                                                   | Giữ           | Giữ                                   |
| `restart`   | Dừng rồi bật lại cùng container                                                      | Giữ           | Giữ                                   |
| `up -d`     | Tạo nếu thiếu, có thể thay nếu image hoặc cấu hình thay đổi                    | Mất nếu thay | Thường gắn lại khi cùng tên      |
| `down`      | Xóa container và network do project quản lý                                           | Mất           | Giữ mặc định                       |
| `down -v`   | Xóa thêm named volume khai báo thuộc project và anonymous volume gắn với container | Mất           | Mất với volume thuộc phạm vi lệnh |
| `rm`        | Xóa container đã dừng được chọn                                                   | Mất           | Thường giữ                          |

Volume khai báo `external` do bên ngoài quản lý được xử lý riêng. Xem [hành vi up](https://docs.docker.com/reference/cli/docker/compose/up/) và [hành vi down](https://docs.docker.com/reference/cli/docker/compose/down/). Bất kỳ lần tắt nào cũng có thể làm mất trạng thái trong RAM như trace Jaeger. `restart` không áp dụng biến môi trường mới từ YAML.

**Thay đổi, cuối ngày.** Đảm bảo không ai dùng lab, dừng nguồn gửi, chờ công việc cần giữ hoàn tất và dừng ứng dụng Go theo quy trình của nó. Ghi lại ID, dừng đúng project rồi xác nhận.

```bash
docker compose ps -q kafka-1
docker compose stop --timeout 60
docker compose ps -a
```

Docker yêu cầu tiến trình dừng, thường bằng SIGTERM. Sau thời gian chờ, tiến trình chưa thoát có thể bị buộc dừng. 60 giây là ví dụ, không bảo đảm đã ghi hết dữ liệu.

**Thay đổi, ngày hôm sau.** Bật lại các container đã tồn tại. Đợi các healthcheck sẵn sàng trước khi chạy ứng dụng.

```bash
docker compose start
docker compose ps -a
docker compose ps -q kafka-1
```

Đối chiếu ID với tối hôm trước. Nếu không có container, kiểm tra context và tên project. Tránh chuyển ngay sang `up` khi chưa biết vì sao container cũ biến mất.

<a id="15-so-tay-lenh"></a>

## 15. Sổ tay lệnh cho ca trực

### Nhìn tổng thể rồi thu hẹp

```bash
docker compose ps -a --format '{{.Name}} {{.State}} {{.Health}}'
docker compose top kafka-1
docker compose stats --no-stream --format '{{.Name}} {{.CPUPerc}} {{.MemUsage}}'
docker system df -v
docker ps -a --size
```

`top` cho thấy tiến trình bên trong. `stats` trả mẫu tài nguyên tại thời điểm đo. `--size` giúp tìm lớp ghi lớn, không đo hết volume. `system df -v` và `docker ps` có phạm vi toàn daemon, gồm cả dự án khác.

### Đọc log có mốc thời gian

```bash
docker compose logs --timestamps --since 10m --tail 100 postgres
docker compose logs --timestamps --since 5m --tail 50 kafka-1 kafka-2 kafka-3
docker compose logs -f --tail 30 grafana
```

`Ctrl+C` ở lệnh cuối chỉ kết thúc theo dõi log. Dùng cùng múi giờ khi so với nhật ký Ubuntu. Trước khi chia sẻ, bỏ nội dung log tenant, token và thông tin định danh.

### Vào container hay chạy một lệnh?

```bash
docker compose exec postgres sh
```

Trong shell container, thử `pwd`, `whoami`, `cat /etc/os-release` rồi `exit`. Lệnh `exec` tạo tiến trình phụ trong container đang chạy. Thoát shell này không tắt PostgreSQL. Image tối giản có thể thiếu cả `sh`. Với script, dùng `exec -T` và lệnh cụ thể. `docker compose run` tạo container mới cho tác vụ một lần nên không dùng nó để kiểm tra lớp ghi của container hiện tại.

### Lọc trường quan trọng thay vì in toàn bộ cấu hình

```bash
docker inspect mini-siem-lab-kafka-1-1 --format '{{.HostConfig.RestartPolicy.Name}}'
docker inspect mini-siem-lab-kafka-1-1 --format '{{range .State.Health.Log}}{{println .Start .End .ExitCode}}{{end}}'
docker inspect mini-siem-lab-postgres-1 --format '{{.State.Status}} {{.State.ExitCode}} {{.State.OOMKilled}}'
docker inspect mini-siem-lab-postgres-1 --format '{{range .NetworkSettings.Networks}}{{println .IPAddress}}{{end}}'
```

Mẫu Go trong dấu nháy đơn để shell không nội suy. `range` duyệt danh sách. Docker chỉ giữ một số lần kiểm tra gần nhất. Muốn biết cú pháp trường, xem [định dạng đầu ra Docker](https://docs.docker.com/engine/cli/formatting/). Nếu tên container khác, lấy tên từ `docker compose ps -a`.

<a id="16-do-tai"></a>

## 16. Đo tải khi laptop giật theo đợt

### Tách điều đã thấy khỏi điều cần chứng minh

Trong lần đo trước khi viết bài, Ubuntu còn khoảng 23 GiB RAM khả dụng, swap chưa dùng. Có mẫu ba container Kafka cộng lại khoảng 589% CPU. Trên máy có 20 CPU logic, con số này tương đương gần 5,9 CPU logic trong khoảng lấy mẫu, tức khoảng 29% tổng công suất theo cách đếm đó. Đây chưa phải phép đo độ trễ giao diện.

Healthcheck chung chạy `kafka-broker-api-versions.sh`, với `interval: 10s`, `timeout: 10s`, `retries: 12` và `start_period: 20s`. CLI khởi chạy Java. Ba broker từng bắt đầu kiểm tra gần như cùng lúc và cùng có lần vượt thời gian chờ. Cần kiểm tra cả hai hướng nhân quả. Các probe có thể tạo đỉnh tải, cũng có thể cùng chậm vì host đang bận việc khác.

### Đo trong cùng một khoảng thời gian

Dùng hai terminal đã chuẩn bị ở đầu bài. Ghi giờ chính xác khi cảm thấy giật. Lặp lại cùng thao tác, chẳng hạn kéo cửa sổ trên cùng màn hình trong hai phút. Tránh build, chạy Kafka CLI hoặc dọn cache giữa hai lần đo.

**Terminal A** quan sát theo thời gian, bấm `Ctrl+C` để dừng.

```bash
docker compose stats
```

**Terminal B** lấy mẫu host, sau đó xem các mốc probe gần nhất. Nên chạy riêng khối xem probe ngay khi vừa gặp triệu chứng vì lịch sử ngắn.

```bash
date -Ins
free -h
vmstat -t 1 60
```

```bash
date -Ins
for broker in kafka-1 kafka-2 kafka-3; do
  echo "$broker"
  docker inspect "$(docker compose ps -q "$broker")" --format '{{range .State.Health.Log}}{{println .Start .End .ExitCode}}{{end}}'
done
cat /proc/pressure/cpu /proc/pressure/memory /proc/pressure/io
```

| Tín hiệu                       | Cách đọc                                                                                                                                         |
| -------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------- |
| `vmstat` dòng đầu           | Trung bình kể từ lúc khởi động ở nhiều cột. Dùng các dòng sau cho khoảng vừa đo.                                                    |
| `r`, `id`, `wa`            | Số tác vụ có thể chạy, phần CPU nhàn và phần thời gian chờ I/O. Đối chiếu với số CPU logic.                                        |
| `si`, `so` và RAM available | Swap vào, swap ra và dung lượng có thể cấp. Ít RAM free đơn thuần có thể do page cache.                                                |
| `/proc/pressure/*`             | Xem xu hướng thời gian tác vụ bị trì hoãn vì tài nguyên. `avg10` hữu ích cho đợt gần nhất nhưng có thể làm mờ đỉnh ngắn. |
| `Start`, `End`, `ExitCode` | So cửa sổ probe với lúc giật. Mã 0 là lần kiểm thành công. So múi giờ trước khi đối chiếu.                                        |

Trên máy có `sysstat`, dùng thêm `pidstat -u -C 'java|gnome-shell|Xorg' 1 30` để tách tiến trình Java ngắn hạn khỏi broker chính và `iostat -ydx 1 30` để so độ trễ I/O. Với CPU Intel xuất bộ đếm, có thể đọc `cat /sys/devices/system/cpu/cpu0/thermal_throttle/package_throttle_total_time_ms` trước và sau cùng một phút. Lấy hiệu hai lần đọc. Không cộng bộ đếm cùng package của mọi CPU, cũng không lấy tổng từ lúc bật máy để quy lỗi cho một lần giật.

### Thiết kế phép thử A–B–A

**Thay đổi, chỉ khi có thể gián đoạn lab.** Bảo đảm không có nguồn hoặc test nào đang dùng lab. Ghi trạng thái tám service trước khi thử. Nếu có service vốn đã dừng, đừng bật tất cả khi hoàn nguyên.

| Pha | Thao tác                                                            | Ghi lại                                         |
| --- | -------------------------------------------------------------------- | ------------------------------------------------ |
| A1  | Giữ lab chạy, đo 2 phút                                          | Số lần giật, mốc giờ, CPU, I/O, nhiệt độ |
| B   | Theo mục 14 dừng lab, đợi ổn định, đo lại 2 phút           | Dùng cùng ứng dụng và thao tác             |
| A2  | Bật lại đúng các container cũ, chờ qua khởi động, đo lại | Triệu chứng có quay lại không?              |

Nếu chỉ B mượt hơn, có bằng chứng về tác động của **cả lab**. Để quy kết riêng healthcheck, cần so hai cấu hình trên lab thử độc lập, thay đúng một yếu tố. Nếu cả ba pha đều giật, ưu tiên kiểm tra ứng dụng đồ họa, nhiệt và I/O. Ghi cả kết quả không ủng hộ giả thuyết ban đầu.

### Tối ưu có đánh đổi

- Tăng khoảng kiểm tra lên 30–60 giây trong bản thử giúp giảm tần suất khởi chạy JVM. Đo lại thời gian phát hiện lỗi vì khoảng chờ cũng tăng.
- Phép thử mở cổng nhẹ hơn truy vấn Kafka API nhưng có thể báo xanh khi broker chưa phục vụ được metadata. Quyết định dựa trên điều cần chứng minh.
- `-Xms512m -Xmx512m` đặt heap cho từng JVM broker. Ba heap khoảng 1,5 GiB. Native memory, thread, page cache và JVM chạy CLI tạo thêm chi phí.
- Compose hiện chưa đặt giới hạn CPU/RAM từng service. Giới hạn CPU quá thấp có thể kéo dài probe. Ép RAM sát heap có thể dẫn tới OOM. Đo cả độ trễ và mức sử dụng trước khi chọn giới hạn.
- Dùng `stop` khi nghỉ làm là thay đổi dễ hoàn nguyên nhất. Đổi profile nguồn hoặc so cấu hình lab nhẹ nên là phép thử riêng. Một broker đơn lẻ không đáp ứng RF 3 của lab.

Đọc thêm [cách Docker báo stats](https://docs.docker.com/reference/cli/docker/container/stats/) và [giới hạn tài nguyên](https://docs.docker.com/engine/containers/resource_constraints/).

<a id="17-dockerfile"></a>

## 17. Dockerfile và đường đi từ mã Go đến image

Repo ở mốc khảo sát chưa có Dockerfile ứng dụng trong Git. Học bằng cách so sánh ba việc sau.

| Việc           | Đầu vào                                           | Kết quả                                                        |
| --------------- | ---------------------------------------------------- | ---------------------------------------------------------------- |
| Build Go        | Mã nguồn và module                                | Tệp thực thi `mini-siem`                                     |
| Build image     | Dockerfile và build context                         | Image chứa binary, thư viện cần thiết và lệnh mặc định |
| Chạy container | Image, biến môi trường, mạng, mount, giới hạn | Tiến trình chạy một vai trò cụ thể                        |

[go.mod](../go.mod) khai báo Go 1.27.0 và toolchain go1.27.5 ở mốc khảo sát. Khi repo thay đổi, đọc lại file này. Không chọn image build chỉ theo một bài hướng dẫn cũ.

### Ví dụ multi-stage để đọc

Đây là bản minh họa, chưa phải image phát hành. Đặt ngữ cảnh đọc ở **gốc repo**. Tham số `GO_IMAGE` cần được cấp một image Go phù hợp đã xác minh. Giả định module không cần CGO và ứng dụng ở bước thử chỉ liệt kê target.

```dockerfile
ARG GO_IMAGE
FROM ${GO_IMAGE} AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -o /out/mini-siem ./cmd/mini-siem

FROM scratch
COPY --from=builder /out/mini-siem /mini-siem
USER 65532:65532
ENTRYPOINT ["/mini-siem"]
CMD ["-list-targets"]
```

1. `ARG` nhận tham số lúc build. `FROM` đầu chọn môi trường có compiler. `WORKDIR` đặt thư mục cho các lệnh kế tiếp.
2. `COPY go.mod go.sum` và `RUN go mod download` tạo bước riêng cho dependency. Sửa riêng `main.go` có thể dùng lại cache bước tải module nếu đầu vào trước đó không đổi.
3. `COPY . .` lấy file từ build context sau khi lọc `.dockerignore`. `RUN` thực thi trong quá trình build. Kiểm tra khả năng build tĩnh của dependency thật trước khi dùng `CGO_ENABLED=0`.
4. `FROM scratch` bắt đầu từ filesystem trống. `COPY --from=builder` chỉ đưa binary sang. Compiler, source và module cache vẫn nằm ở giai đoạn build.
5. `USER` chọn UID và GID không đặc quyền. Kiểm tra quyền đọc file cấu hình, chứng chỉ và quyền ghi thư mục cần dùng.
6. Dạng mảng của `ENTRYPOINT` chạy binary trực tiếp. `CMD` mặc định truyền `-list-targets`. Theo [app.Run](../internal/app/app.go), nhánh này in tên target rồi thoát trước khi nạp cấu hình. Container kết thúc với mã 0 là đúng ở bài thử này.
7. Khi chạy thật với `-target normalizer`, cần thay đối số mặc định và chuẩn bị config, registry cùng kết nối Kafka. Xem [các vai trò trong ADR](adr/0005-mot-binary-nhieu-target.md). `ENV` đặt biến lưu trong image. `EXPOSE` mô tả cổng dự kiến, không tự publish lên host.

**Hạn chế của scratch.** Không có shell để `exec sh`, không có sẵn CA hệ thống, múi giờ hay công cụ kiểm tra bằng `wget`. Phải xác minh TLS, file cần thiết, DNS, healthcheck và việc nhận SIGTERM. [main.go](../cmd/mini-siem/main.go) đã nối tín hiệu vào context, nhưng vẫn cần thử thời gian dừng và việc xử lý bản ghi chờ.

### Giảm build context và giữ bí mật

Mẫu `.dockerignore` để xem xét nếu xây Dockerfile ở gốc. Kiểm tra các tệp cần cho `go:embed` và quá trình build trước khi dùng.

```text
.git
.claude
.scratch
.vscode
.playwright-mcp
bin
tmp
deploy/lab/certs
.env
.env.*
*.key
*.log
```

`.gitignore` và `.dockerignore` phục vụ hai công cụ khác nhau. Một tệp không được Git theo dõi vẫn có thể đi vào build context. Không đưa khóa vào `ARG`, `ENV` hoặc `COPY` rồi xóa ở một lớp sau. Nếu bước build cần bí mật, dùng cơ chế secret mount của công cụ build và tránh ghi nó ra log.

### Suy nghĩ như người chịu trách nhiệm phát hành

- Build một lần, kiểm thử đúng image rồi quảng bá cùng digest qua các môi trường. Tách cấu hình runtime khỏi nội dung image.
- Ghi lại commit, phiên bản toolchain, digest image nền, kiến trúc CPU, kết quả test và danh mục thành phần phần mềm (SBOM). Ghim digest cần đi kèm lịch cập nhật.
- Thử cả khởi động, sẵn sàng, một luồng nghiệp vụ và tắt êm. Image chạy được `-list-targets` mới chứng minh được phần rất nhỏ.
- So sánh bản mới với bản đối chứng trên một phần tải phù hợp. Đặt trước điều kiện dừng và cách quay lại. Với consumer Kafka, thêm một consumer group mới có thể xử lý trùng tác dụng phụ. Dùng dữ liệu thử và đích ghi cách ly.

Tham khảo [multi-stage build](https://docs.docker.com/build/building/multi-stage/), [cache](https://docs.docker.com/build/cache/optimize/), [Dockerfile](https://docs.docker.com/reference/dockerfile/) và [triển khai canary của Google SRE](https://sre.google/workbook/canarying-releases/).

<a id="18-chuan-doan"></a>

## 18. Chẩn đoán theo triệu chứng

**Giữ bằng chứng trước khi restart.** Ghi giờ, phiên bản, ID container, trạng thái, vài dòng log đã che dữ liệu và thay đổi gần nhất. Nếu có người khác dùng dịch vụ, ghi phạm vi ảnh hưởng. Khởi động lại quá sớm có thể xóa bằng chứng trong RAM và làm sai phép so sánh.

```bash
date -Ins
git rev-parse --short HEAD
docker context show
docker compose ps -a
docker compose logs --timestamps --since 10m --tail 50 postgres
docker compose port postgres 5432
ss -ltnp | grep -E ':(5432|5433)[[:space:]]'
```

`ss` giúp tìm tiến trình nghe trực tiếp trên host. Một số đường chuyển tiếp của Docker không hiện thành socket do user space lắng nghe. Đối chiếu thêm `docker compose port` và thử kết nối từ đúng phía.

| Triệu chứng                                    | Phép kiểm tra có ích nhất                                                 | Quyết định tiếp theo                                                                           |
| ------------------------------------------------ | ------------------------------------------------------------------------------ | -------------------------------------------------------------------------------------------------- |
| `ps` trống                                    | `docker context show`, `docker compose ls -a`, `pwd`                     | Kiểm tra đúng máy, project và file trước khi tạo mới.                                     |
| `address already in use`                       | Xem cổng đã publish trên toàn daemon và `ss`                           | Xác định chủ cổng. Đừng dừng nhầm PostgreSQL của dự án khác.                          |
| `connection refused`                           | So sánh kiểm tra bên trong với truy cập qua host theo mục 7              | Kiểm tra cổng, bind address và mức sẵn sàng.                                                 |
| Không phân giải được tên                  | Xem tên service và hai container có cùng network không                    | Dùng DNS service trong network hoặc host port ngoài network.                                    |
| `password authentication failed`               | Xác định đúng instance, role, database và thời điểm khởi tạo volume | Dòng lỗi cho thấy đã liên lạc được với một server. Kiểm tra có đúng server không. |
| Container `unhealthy`                          | Xem `.State.Health.Log` và thời gian chạy probe                           | Tách lỗi ứng dụng khỏi thiếu công cụ, sai cổng hoặc timeout.                             |
| `Restarting` lặp lại                         | Đọc lỗi đầu tiên và `RestartCount`                                    | Sửa nguyên nhân khởi động, tránh tăng số lần thử để che lỗi.                         |
| Kafka bootstrap thành công nhưng produce lỗi | Xem metadata, advertised listener, leader, ISR và tên topic                  | Xác nhận client tìm tới đúng broker, topic đã được tạo và đủ replica.               |
| Grafana trống                                   | Query `up` trực tiếp trên Prometheus, xem Targets và khung giờ          | Tách lỗi datasource, thiếu target và chưa phát metric.                                       |
| Ổ đĩa đầy dù vừa dọn image               | Đối chiếu các lệnh dung lượng bên dưới                               | Xác định dữ liệu thuộc lớp ghi, volume, log hay tệp host.                                  |

### Đọc exit code đúng ngữ cảnh

| Mã      | Cách hiểu ban đầu                                                                                                                    |
| -------- | ---------------------------------------------------------------------------------------------------------------------------------------- |
| 0        | Hoàn thành thành công, có thể là tác vụ một lần.                                                                              |
| 1        | Lỗi chung, đọc stderr.                                                                                                                |
| 2        | Phụ thuộc chương trình. Với CLI mini-siem, kiểm tra cờ và cấu hình.                                                           |
| 126, 127 | Thường lần lượt là không thực thi được lệnh hoặc không tìm thấy lệnh.                                                   |
| 137      | Thường tương ứng SIGKILL. Xem `OOMKilled`, bộ nhớ và thời gian dừng trước khi kết luận OOM.                              |
| 143      | Thường tương ứng SIGTERM. Đối chiếu thời điểm triển khai hoặc dừng. Một tiến trình xử lý SIGTERM êm có thể trả 0. |

### Khi dung lượng biến mất

```bash
df -h /
df -i /
docker system df
docker ps -a --size
docker inspect mini-siem-lab-kafka-1-1 --format '{{.HostConfig.LogConfig.Type}} {{.LogPath}}'
```

1. `df -h` đo dung lượng theo filesystem. `df -i` phát hiện hết inode do nhiều tệp nhỏ dù còn byte trống.
2. `docker system df` tách image, container, volume và build cache. Dữ liệu dùng chung khiến cộng thẳng từng dòng có thể sai. Đo lại bằng cùng một chỉ số trước và sau.
3. Phân biệt **log Kafka chứa sự kiện** trong `log.dirs` với **log stdout/stderr của tiến trình** do Docker logging driver quản lý. Xoay log Docker không sửa retention của topic.
4. Dòng `reclaimable` phản ánh khả năng Docker thu hồi theo tham chiếu hiện tại. Volume không gắn vào container có thể là bản dữ liệu duy nhất của một project đã `down`. Xác minh chủ sở hữu, backup và khả năng phục hồi trước khi dọn.
5. Nếu cần giảm dung lượng dài hạn, xem tốc độ tăng theo ngày, retention và xoay log. Đừng đặt lịch xóa volume toàn máy khi có nhiều dự án.

### Mẫu ghi chép một sự cố

```text
Thời gian và múi giờ:
Triệu chứng người dùng thấy:
Dịch vụ, phiên bản và thay đổi gần nhất:
Dữ kiện đo được:
Giả thuyết A và bằng chứng có thể bác bỏ A:
Giả thuyết B và bằng chứng có thể bác bỏ B:
Thử nghiệm nhỏ nhất và cách hoàn nguyên:
Kết quả, điểm chưa biết, lần kiểm tra tiếp theo:
```

Ghi đủ để đồng nghiệp khác lặp lại phép đo mà không cần tài khoản, token hoặc log thô của tenant.

<a id="19-thuc-hanh"></a>

## 19. Bảy bài thực hành có đáp án

Chuẩn bị terminal theo đầu bài. Bảy bài này chỉ đọc trạng thái và truy vấn mẫu trên lab đang chạy. Nếu lab đang tắt, có thể làm trên giấy rồi so với đáp án. Chưa cần dựng lại lab để học.

### Bài 1. Tám container dùng bao nhiêu image?

Dự đoán trước rồi kiểm tra.

```bash
docker compose config --services | sort
docker compose config --images | sort | uniq -c
docker compose ps -a --format '{{.Service}} {{.State}} {{.Health}}'
```

<details>
<summary>Đáp án và cách tự chấm</summary>

Tám service dùng sáu tham chiếu image khác nhau ở mốc khảo sát. Ba Kafka dùng cùng image. Đếm dòng của `config --images` mà chưa loại trùng có thể ra 8. Nếu danh sách container ngắn hơn, so tên service bị thiếu trước khi kết luận image lỗi.

</details>

### Bài 2. PostgreSQL đang ở host hay trong container?

```bash
docker compose port postgres 5432
docker compose exec -T postgres psql -X -U siem_lab -d siem -Atc 'SELECT current_database(), current_user'
docker compose exec -T postgres psql -X -U siem_lab -d siem -Atc 'SHOW data_directory'
```

<details>
<summary>Đáp án và câu hỏi phụ</summary>

Host publish `127.0.0.1:5433`. Câu SQL trả `siem|siem_lab`. Thư mục dữ liệu trong container là `/var/lib/postgresql/18/docker`. Lệnh `psql` trên chạy trong container, thường dùng Unix socket. Nó chưa chứng minh DBeaver trên host dùng đúng mật khẩu hoặc truy cập được cổng TCP.

</details>

### Bài 3. ClickHouse trả lời ping có đủ chưa?

```bash
curl -fsS --max-time 5 http://127.0.0.1:8124/ping
```

Sau khi nhận phản hồi, thực hiện truy vấn `numbers(10)` ở mục 10. Tự tính kết quả bằng giấy trước.

<details>
<summary>Đáp án</summary>

Ping trả `Ok.` qua HTTP. Câu SQL chạy bằng CLI kiểm tra thêm khả năng đăng nhập và thực thi truy vấn. Ba nhóm lần lượt có 4, 3 và 3 bản ghi. Cả hai chưa thử việc nạp dữ liệu thật từ Kafka.

</details>

### Bài 4. Vẽ đường mạng bằng trí nhớ

Hãy điền hai địa chỉ Prometheus, một từ trình duyệt Ubuntu, một từ Grafana. Sau đó chạy lại thí nghiệm ở mục 7.

<details>
<summary>Đáp án và cách debug nếu sai</summary>

Trình duyệt dùng `http://127.0.0.1:9091`. Grafana dùng `http://prometheus:9090`. Địa chỉ `localhost:9090` trong cấu hình scrape lại đúng vì Prometheus tự gọi nó. Cùng một chuỗi `localhost` thay đổi ý nghĩa theo tiến trình gọi.

</details>

### Bài 5. Một broker chậm thì sao?

```bash
docker compose exec -T kafka-1 /opt/kafka/bin/kafka-topics.sh --bootstrap-server localhost:9092 --describe --topic ingest.raw --under-replicated-partitions
```

Nếu partition có `Replicas: 2,3,1` và `Isr: 1,2`, producer `acks=all` còn ghi được không? Nếu tiếp đó chỉ còn `Isr: 2` thì sao? Không cần dừng broker để trả lời.

<details>
<summary>Đáp án</summary>

Khi CLI thành công và không liệt kê partition, không có partition thiếu replica đồng bộ theo bộ lọc tại thời điểm hỏi. Trong ví dụ, ISR có 2 replica vẫn đạt ngưỡng nếu leader và cụm hoạt động. ISR chỉ còn 1 thì không đạt `min.insync.replicas=2`. RF 3 cho biết số bản sao được bố trí, không nói cả ba đang đồng bộ.

</details>

### Bài 6. Chứng minh độ bền mà không xóa container

Làm lại hai bước đọc ở mục 9. Ghi vào giấy ba cột cho mỗi broker gồm đích mount, vị trí dữ liệu mà broker trả về và tệp hoặc thư mục chứng minh.

<details>
<summary>Đáp án và giới hạn của phép kiểm</summary>

Trong lab khảo sát, mount là `/var/lib/kafka/data`, broker báo `/tmp/kafka-logs`, có `meta.properties` và `ingest.raw-0`. Đường dẫn không khớp. Nếu lần đọc sau đã khớp, đó là bằng chứng tốt hơn về cấu hình. Vẫn cần thử phục hồi có kiểm soát trên môi trường cách ly để chứng minh độ bền.

</details>

### Bài 7. Dashboard xanh có đủ để báo hệ thống tốt?

Mở Prometheus, truy vấn `up` và kiểm tra tên job. Xem bảng target trong Go. Viết một câu báo cáo cho đồng đội kèm giới hạn của bằng chứng.

<details>
<summary>Mẫu trả lời</summary>

“Lúc kiểm tra, tám container hạ tầng báo healthy. Prometheus thu thập được chính nó. Chưa có bằng chứng về độ trễ từ lúc nhận log tới lúc tìm thấy trong ClickHouse. Cần một sự kiện thử có ID riêng và kiểm tra đích cuối khi các target đã triển khai.”

</details>

### Bài nâng cao trên giấy

Bạn được giao giảm tải laptop nhưng phải giữ được dữ liệu. Một đồng nghiệp đề xuất sửa interval rồi `up -d` ngay. Hãy viết kế hoạch năm dòng gồm rủi ro, số đo ban đầu, thay đổi, tiêu chí thành công và đường lui.

<details>
<summary>Một kế hoạch có thể kiểm chứng</summary>

1. Xác nhận dữ liệu broker ngoài mount, hoãn thay container hiện tại.
2. Đo tần suất giật và tài nguyên trong cửa sổ cố định, ghi mốc probe và thời gian phát hiện lỗi hiện tại.
3. Trên lab thử độc lập với dữ liệu mẫu, thay riêng interval và giữ nguyên tải.
4. Đo lại cùng cửa sổ, chấp nhận khi chi phí giảm và độ trễ phát hiện lỗi vẫn nằm trong mục tiêu đã thống nhất.
5. Giữ bản cấu hình trước để hoàn nguyên phép thử. Trước khi triển khai vào lab chính, xử lý riêng bài toán phục hồi dữ liệu. Hoàn nguyên YAML không khôi phục được lớp ghi đã xóa.

</details>

<a id="20-lo-trinh"></a>

## 20. Lộ trình 14 buổi, mỗi buổi khoảng 25–40 phút

Dành 5 phút đầu dự đoán, phần giữa tự chạy hoặc vẽ, 5 phút cuối đóng tài liệu và giảng lại bằng lời. Chỉ đánh dấu hoàn thành khi làm được cột cuối. Các bài thay container, restore hoặc gây gián đoạn chỉ dành cho lab thử độc lập.

| Buổi | Đọc và làm             | Kết quả tự kiểm                                                                 |
| ----- | -------------------------- | ----------------------------------------------------------------------------------- |
| 1     | Mục 1–2, bài 1          | Phân biệt được tám service, sáu image và các target Go.                    |
| 2     | Mục 3–4                  | Lần từ `make lab-up` tới hai script, giải thích YAML anchor.                 |
| 3     | Mục 5 và 7, bài 2 và 4 | Vẽ đường từ DBeaver đến PostgreSQL và Grafana đến Prometheus.             |
| 4     | Mục 6 và 9, bài 6       | Đối chiếu nơi ghi thật với mount của cả PostgreSQL và Kafka.               |
| 5     | Mục 5, 12 và 14          | Dự đoán chuyện gì xảy ra sau stop, start, restart, up và down.               |
| 6     | Mục 8, bài 5             | Giải thích được RF, ISR, quorum và hiện tượng đọc lại sau crash.        |
| 7     | Mục 10, bài 3            | Chọn đúng kho dữ liệu cho hai câu hỏi nghiệp vụ và chạy SQL mẫu.        |
| 8     | Mục 11, bài 7            | Chỉ ra một điểm mù của dashboard và đề xuất phép đo.                    |
| 9     | Mục 17                    | Vẽ hai stage và mô tả điều gì xảy ra khi chạy `-list-targets`.           |
| 10    | Mục 17                    | Dự đoán bước nào mất cache khi sửa `go.sum` hoặc `main.go`.            |
| 11    | Mục 16                    | Thu số liệu theo thời gian, nêu được một giả thuyết có thể bác bỏ.    |
| 12    | Mục 6 và 9               | Viết mục tiêu RPO, RTO, kế hoạch restore và cách đối soát.                |
| 13    | Mục 7, 13 và 17          | Kiểm tra cổng publish, quyền chạy, chứng chỉ và build context.               |
| 14    | Mục 18–21                | Trình bày kế hoạch thay đổi, bằng chứng, tiêu chí dừng và đường lui. |

**Ôn cách quãng.** Sau một ngày, vẽ lại bảng địa chỉ ở mục 7. Sau một tuần, giải thích vì sao `down` có thể làm mất Kafka dù named volume còn. Sau một tháng, đọc Compose hiện tại và tìm một điểm trong bài đã thay đổi bằng chứng chạy thật.

<a id="21-danh-gia"></a>

## 21. Đánh giá lab và cách ra quyết định khi vận hành

### Bảng ưu tiên ở thời điểm khảo sát

| Hạng mục                             | Bằng chứng                                                                     | Việc nên làm và cách xác nhận                                                                               |
| -------------------------------------- | -------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------ |
| Ưu tiên đầu tiên, dữ liệu Kafka | Cả ba broker trả đường dẫn ngoài named volume                             | Trước mọi lần thay broker, có phương án khôi phục được thử và kiểm tra lại vị trí ghi.          |
| Dọn lab                               | `make lab-down` có `--volumes`                                              | Dùng stop/start hằng ngày. Đọc trước lệnh và xác nhận phạm vi khi chủ đích làm mới dữ liệu.     |
| Hiệu năng laptop                     | Các lần chạy Java gần nhau và mẫu CPU cao                                  | Đo theo mục 16, phân biệt tương quan và nguyên nhân.                                                      |
| Quan sát                              | Prometheus hiện tự scrape                                                      | Thêm phép đo từ phía người dùng khi pipeline sẵn sàng. Đối chiếu sự kiện thử tới đích.          |
| Chức năng                            | Một số target còn `newIdle`                                                 | Nghiệm thu theo luồng xử lý thật, ghi rõ nhánh chưa triển khai.                                           |
| Dung lượng                           | RF 3, bảy topic và nhiều project cùng máy                                   | Dự báo theo tốc độ byte sau nén, theo dõi tốc độ tăng và thời gian còn lại.                         |
| Điểm đáng giữ                     | Ghim digest, cổng loopback, project riêng, healthcheck và script đối chiếu | Duy trì khi nâng phiên bản. Kiểm tra lại sau thay đổi.                                                     |
| Ranh giới lab                         | Một host, plaintext nội bộ, mật khẩu lab, Jaeger lưu RAM                   | Không dùng cấu hình lab làm mẫu triển khai dữ liệu thật nếu chưa thiết kế lại các ranh giới này. |

### Sáu thói quen khi duyệt một thay đổi hạ tầng

1. **Đặt tiêu chí theo điều người dùng nhận được.** “Trong tải thử X, bao nhiêu sự kiện có thể tìm thấy trong Y giây?” hữu ích hơn “tám container xanh”. Ghi rõ mẫu số, cửa sổ thời gian, nhánh lỗi và cách xử lý sự kiện tới muộn.
2. **Phân biệt trạng thái đích và trạng thái hiện có.** Xem diff Git, `compose config`, `inspect`, rồi hỏi chính tiến trình. Mỗi lớp có thể đúng riêng nhưng không khớp với lớp kế tiếp.
3. **Tách thay đổi có thể đảo ngược khỏi chuyển đổi dữ liệu.** Sửa một dòng YAML có thể làm thay container. Rollback image chỉ hữu ích khi schema, dữ liệu và giao thức vẫn tương thích.
4. **Giới hạn phạm vi ảnh hưởng.** Ghi rõ project, service, host và dữ liệu chạm tới. Khi thử canary, giữ nhóm đối chứng cùng điều kiện. Tránh thay tất cả broker trong một phép thử chưa có kế hoạch khôi phục.
5. **Tính trước lúc thiếu tài nguyên.** Ví dụ ổ còn 100 GB, cần giữ dự phòng 20 GB, mức tăng ròng ổn định 8 GB/ngày. Thời gian tới ngưỡng chỉ khoảng `(100 − 20) / 8 = 10` ngày. Đo lại khi retention bắt đầu dọn hoặc tải thay đổi.
6. **Đưa bài học sự cố thành phép kiểm lặp lại.** Một kiểm tra hữu ích cho repo này là đối chiếu log directory Kafka với mount trên từng broker. Chỉ kiểm RF/ISR sẽ bỏ sót lỗi lưu trữ vừa thấy. Đây là đề xuất cải tiến, chưa được thêm vào script.

### Phiếu tự duyệt trước khi bấm Enter

- [ ] Đúng Docker context, project và service chưa?
- [ ] Lệnh sẽ đọc, ghi, dừng, thay hay xóa đối tượng nào?
- [ ] Dữ liệu thật nằm ở đâu? Bản khôi phục gần nhất đã thử lúc nào?
- [ ] Dịch vụ hoặc người dùng nào sẽ bị gián đoạn?
- [ ] Mình sẽ đo gì trước và sau? Kết quả nào buộc phải dừng?
- [ ] Nếu thao tác bị ngắt giữa chừng, chạy lại có tạo trùng hoặc ghi đè không?
- [ ] Đường lui khôi phục được cả phần mềm lẫn dữ liệu chưa?

**Trở lại câu hỏi đầu bài.** Để nghỉ tối nay, xem [vòng đời](#14-vong-doi). Để đổi healthcheck ngày mai, kiểm tra [dữ liệu Kafka](#9-dieu-tra-du-lieu-kafka) trước rồi làm [phép đo](#16-do-tai). Khi đã giải thích được vì sao hai thao tác ấy có mức rủi ro khác nhau, bạn đã nắm được phần quan trọng nhất của bài học.
