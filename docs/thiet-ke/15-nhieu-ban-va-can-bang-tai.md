# LLD 15. Nhiều bản và cân bằng tải (đợt 1 của giai đoạn 3C)

**Trạng thái:** Đã duyệt theo uỷ quyền 27/12/2026. Các chỗ ở mục 12 phải đọc riêng.

**Thuộc giai đoạn:** [giai đoạn 3C](../ke-hoach/giai-doan-3c.md), đợt 1, phần hạ tầng. **Ticket:** [01](../../.scratch/giai-doan-3c/spec.md) (tài liệu này), 02, 05, 06, 14.

**Thay đổi 02/01/2027:** bản đầu.

**Thay đổi 02/01/2027 (ticket 02, khi làm mã):** lab dựng image từ cây mã đang đứng và ghim nó bằng tên `siem-go:multi` (3.8); thư mục chứng chỉ đi bằng biến `MULTI_CERTS`; container giữ mạng chỉ có `NET_ADMIN` cho tới ticket 05 (3.3). Sửa ba điều bản đầu nói sai: `leastconn` không chia đều chín yêu cầu thành ba, ba, ba; HAProxy không thử máy khác khi tên trong chứng chỉ sai (3.5, 6); kho được phép có dòng lặp của cùng một `event_id` (9.3).

LLD 15 có ba tệp, viết cùng lúc:

| Tệp | Phần |
|---|---|
| Tệp này | Lab nhiều bản, hai HAProxy, hai địa chỉ ảo, các bài `drill-*` |
| [15b](15b-nhip-song-va-han-muc.md) | Nhịp sống `siem.instances`, hạn mức, trần byte, mọi migration và trường REST |
| [15c](15c-dia-chi-nguoi-gui-va-cach-tat.md) | `trusted_proxies`, PROXY protocol phía Go, trần kết nối theo nguồn, cách tắt, đóng êm, khoá cấu hình |

Chữ **"đã chạy"** trong tài liệu này nghĩa là đã chạy với image siem-go thật ngày 02/01/2027, trên nguyên mẫu có đúng cấu hình in ở đây; số và cách đo ở [báo cáo đo](../nghien-cuu/2027-01-02-do-lab-nhieu-ban.md). Ba chỗ khác bản đã chạy: tên dự án, database và đường dẫn tệp đã đổi sang tên thật; địa chỉ .11, .12 trong chứng chỉ `lb` mới chỉ kiểm bằng `openssl verify`; dòng comment. Chỗ nào chưa chạy thì ghi "chưa chạy".

## Tiêu chí đủ thiết kế

- [x] 1. Mục tiêu, không phải mục tiêu, `INV-xx` và `NFR-xx` (mục 1)
- [x] 2. Phương án đã loại (mục 10)
- [x] 3. Hợp đồng đã chạy thử (mục 3.3 tới 3.6, mục 4)
- [x] 4. Trình tự có nhánh lỗi (mục 3.7, 6)
- [x] 5. Danh tính và mối đe doạ (mục 4.2). Mô tả ở đây; số `T-xx` cấp khi ticket 02 sửa [mô hình đe doạ](../mo-hinh-de-doa.md)
- [x] 6. Mọi trần có số và hành vi khi chạm (mục 5)
- [x] 7. Metric và log (mục 7)
- [x] 8. Kế hoạch test, gồm ca hỏng (mục 9)
- [x] 9. Chuyển đổi từ mã hiện có (mục 8)
- [x] 10. Việc còn mở không chặn mã (mục 11)
- [x] 11. Chỗ phải hỏi riêng ddevtk: mục 12

## 1. Phạm vi

**Mục tiêu:** trên một máy, 13 tiến trình Go chạy từ image thật sau hai HAProxy. Giết một `ingest`, một HAProxy, hay thay lần lượt ba `ingest` thì người gửi HTTP có gửi lại không mất gì. UDP có một địa chỉ không đổi.

**Giữ:** INV-01 (200 là đã bền), INV-09 (thu token có hiệu lực trong 10 giây), INV-10 (chạm trần thì báo), INV-15 (nhận log không cần PostgreSQL), NFR-26 (thay bản không lỗi yêu cầu), T-21, T-30, T-35, T-49.

**Không làm ở đây:** lệnh cài nhiều bản cho người dùng (5.2), nhân bản ba kho (giai đoạn 4), cắt máy thật (giai đoạn 7), chia tải UDP, HTTP có mTLS (TD-142). Lab này không phải bản cài mẫu: mật khẩu kho là giá trị công khai của lab.

## 2. Chạy thử khi xong

```sh
make lab-up                               # lab thường phải đang chạy
make lab-multi-up                         # dựng image từ cây này; 13 tiến trình, 2 HAProxy, 5 keepalived
make lab-multi-test                       # ticket 02: chia yêu cầu, thu token, Kafka nghẽn, giết một ingest
# → 13 tiến trình Go và 2 HAProxy sẵn sàng
# → địa chỉ ảo 172.31.86.100: lb-1; địa chỉ UDP 172.31.86.101: node-1

make build
bin/loggen -url https://172.31.86.100:8444/ingest -ca-file deploy/lab/certs-multi/ca.crt \
  -token-file deploy/lab/certs-multi/bastion.token -rate 1000 -duration 5m &
docker kill siem-go-multi-ingest-2-1      # loggen chạy tiếp; lô bỏ 0
scripts/lab-multi.sh start ingest-2

make drill-lb-kill                        # ticket 05
make drill-udp-move                       # ticket 06
make drill-rolling-ingest                 # ticket 14
make lab-multi-down                       # lab thường còn nguyên
```

Web ở `https://172.31.86.100:8086`, chỉ từ chính máy này.

## 3. Thiết kế

### 3.1 Bố cục (ticket 02)

```mermaid
flowchart LR
  S["Người gửi, trình duyệt"] --> V["172.31.86.100"]
  V --> H1["lb-1: haproxy-1 + keepalived"]
  V -. "lb-1 chết" .-> H2["lb-2: haproxy-2 + keepalived"]
  H1 --> I["node-1..3: ingest-1..3 + keepalived"]
  H2 --> I
  H1 --> A["api-1, api-2"]
  H2 --> A
  U["Thiết bị gửi UDP"] --> W["172.31.86.101, ở một node"]
  W --> I
  I --> K["Kafka của lab"]
  K --> N["normalizer, event-sink, matcher, jobs: mỗi loại 2"]
  N --> D["ClickHouse, PostgreSQL của lab"]
```

Một **node** là một "máy" giả: một container chạy keepalived, và **nó giữ không gian mạng**. HAProxy hay `ingest` chạy nhờ không gian đó (`network_mode: service:node-1`). Ba lý do:

- Giết hay thay `ingest-1` không đụng địa chỉ của máy, như trên máy thật: máy vẫn đó, chỉ tiến trình chết. Cổng đóng thì HAProxy biết ngay, không phải chờ hết hạn kết nối.
- keepalived sống qua mọi lần thay `ingest`. Nếu để ngược lại (keepalived chạy nhờ `ingest`) thì mỗi lần thay `ingest` là keepalived ở lại một không gian mạng đã mất card, và phải bật lại nó theo.
- Một image cho cả năm keepalived; HAProxy dùng image chính thức, ghim digest.

Kế hoạch nói "mỗi container có HAProxy và keepalived". Ở đây là hai container chung một không gian mạng; hành vi như nhau, thêm hai container nhỏ. "Giết một máy" trong các bài thử vì vậy là giết **cả hai** container của nó.

**Bẫy:** giết rồi bật lại chính container node thì nó có không gian mạng mới, còn tiến trình chạy nhờ vẫn ở cái cũ. `scripts/lab-multi.sh start <node>` vì vậy luôn dựng lại cả cặp. Đã thử trường hợp ngược lại: giết `node-1` rồi chỉ `docker start` nó, `ingest-1` vẫn báo "running" mà không ai gọi tới được.

**Dự án Compose riêng, tên `siem-go-multi`**, không chung tên `siem-go-lab` như ví dụ trong kế hoạch: chung tên thì `make lab-down` (có `--remove-orphans`) xoá luôn lab nhiều bản, và ngược lại. Container tên `siem-go-multi-<service>-1`.

Hai mạng:

| Mạng | Ai nối | Ghi chú |
|---|---|---|
| `multi`, 172.31.86.0/24, `internal: true` | Mọi container của lab nhiều bản | Không có đường ra ngoài, không mở cổng nào của máy. Chính máy này vẫn gọi vào được, qua cầu nối |
| `siem-go-lab_default`, `external: true` | 13 tiến trình Go | Mạng có sẵn của lab; chỉ nối vào, không tạo, không xoá |

HAProxy chỉ nối mạng `multi`, nên chiếm được nó không có nghĩa là tới được Kafka hay hai kho. Trong container, card tên `multi0` và `lab0` (`interface_name`, cần Docker 28.1 trở lên): keepalived phải chỉ đúng card, mà thứ tự `eth0`, `eth1` không đảm bảo.

| Địa chỉ | Là gì | Cổng nghe |
|---|---|---|
| 172.31.86.1 (`gateway`, phải ghi rõ) | Chính máy này, phía cầu nối. Người gửi chạy trên máy hiện ra bằng địa chỉ này | |
| .11, .12 | `lb-1`, `lb-2` | 8444, 8086, 6514, 5514; 8404 chỉ ở địa chỉ thật |
| .21, .22, .23 | `ingest-1` tới `ingest-3` (trên `node-1` tới `node-3`) | 8444, 6514, 5514/tcp, 5514/udp, 9464 |
| .31, .32 | `normalizer-1`, `-2` | 9464 |
| .41, .42 | `event-sink-1`, `-2` | 9464 |
| .51, .52 | `matcher-1`, `-2` | 9464 |
| .61, .62 | `api-1`, `-2` | 8086, 9464 |
| .71, .72 | `jobs-1`, `-2` | 9464 |
| **.100** | Địa chỉ ảo chính | Như HAProxy |
| **.101** | Địa chỉ ảo của UDP | 5514/udp |
| .128 tới .254 | Địa chỉ Docker tự cấp, cho container của bài thử | |

`trusted_proxies` của 15c khai đúng hai dòng `172.31.86.11/32` và `172.31.86.12/32`. Người gửi chạy trên máy này luôn là 172.31.86.1, nên bài cần hai người gửi khác địa chỉ thì chạy người thứ hai trong một container của mạng `multi`.

### 3.2 Dữ liệu riêng trên kho chung

Lab nhiều bản là một bản cài khác, dùng chung ba kho của lab:

| Thứ | Giá trị |
|---|---|
| `install.id` | Cố định, khác lab thường |
| Database PostgreSQL và ClickHouse | `siem_multi` ở cả hai |
| Tiền tố topic và nhóm đọc Kafka | `multi.` |
| `design_eps`, `design_log_bytes` | 1000, 310 |
| `state_dir` | `/var/lib/siem-go`, mỗi tiến trình **một volume riêng** |
| `instance` | **Không đặt**, ở cả 13 |

Có `instance` thì lúc tắt êm tiến trình không báo rời nhóm Kafka, và bản kia phải chờ 45 giây. **Cái mất khi không đặt:** bản bị giết rồi bật lại ngay cũng phải chờ tới 45 giây mới có lại phần việc; và vì tên là ngẫu nhiên, số bản sống của 15b đếm dư bản vừa chết thêm tới 15 giây.

Tài khoản ClickHouse và role PostgreSQL thuộc cả máy chủ, nên `siemctl migrate up` của hai bản cài đặt cùng một mật khẩu công khai. Bài tích hợp hôm nay cũng làm vậy; chạy cùng lúc với `make test-integration` thì lượt nào gặp khoá role thì chạy lại.

Tệp cấu hình chung, `deploy/lab/multi/siem.yaml`, **đã chạy** (với tên `t3c_multi` và `t3c-multi.`):

```yaml
install:
  id: 3c0d5f1e-8a27-4b66-9e41-7d1f2b9c6a30
  profile: lab
  design_eps: 1000
  design_log_bytes: 310
state_dir: /var/lib/siem-go
kafka:
  brokers: [kafka-1:9092, kafka-2:9092, kafka-3:9092]
  topic_prefix: multi.
clickhouse:
  addr: [clickhouse:9000]
  http_url: http://clickhouse:8123
  database: siem_multi
ingest:
  trusted_proxies: [172.31.86.11/32, 172.31.86.12/32] # mã đọc nó ở ticket 03, 04 (15c)
api:
  trusted_proxies: [172.31.86.11/32, 172.31.86.12/32]
# Khoảng chờ lúc tắt mặc định đã là 8 giây ở kiểu lab (shutdown_drain_delay, 15c).
```

### 3.3 Compose (ticket 02)

`deploy/lab/compose.multi.yaml`. Dưới đây là phần khuôn và một service của mỗi dạng, **đã chạy**; các service còn lại chỉ khác ở bảng theo sau. Tệp thật khác khuôn này ở ba chỗ:

- `./certs-multi/` viết là `${MULTI_CERTS}/`, do `scripts/lab-multi.sh` đặt. Nhờ vậy phép kiểm trong `make check` dùng chứng chỉ sinh tạm, và bài thử đưa được chứng chỉ sai cho một máy. Gọi `docker compose` thẳng thì thiếu biến và dừng ngay.
- Tới ticket 05, container giữ mạng có `ROLE: none` và chỉ quyền `NET_ADMIN` (cho `cut-kafka`); ba quyền kia đi cùng keepalived.
- `lb-2` và `haproxy-2` vào ở ticket 05.

```yaml
# Lab nhiều bản (LLD 15): 13 tiến trình siem-go, hai HAProxy, năm keepalived, cạnh Kafka, ClickHouse, PostgreSQL của lab.
name: siem-go-multi

x-logging: &logging
  driver: local
  options: {max-size: 20m, max-file: "3"}

# Một "máy": giữ không gian mạng, địa chỉ thật và keepalived. HAProxy hay ingest chạy nhờ không gian mạng này, nên giết
# hay thay chúng không làm mất địa chỉ của máy, như trên máy thật.
x-node: &node
  image: siem-go-lab-keepalived:local
  pull_policy: never
  restart: "no"
  logging: *logging
  cap_drop: [ALL]
  # Đặt địa chỉ ảo; gói VRRP và ARP; và đổi nhóm khi chạy kịch bản kiểm (thiếu hai quyền sau thì kịch bản không chạy,
  # mà keepalived chỉ ghi một dòng log mỗi giây).
  cap_add: [NET_ADMIN, NET_RAW, SETGID, SETUID]
  security_opt: ["no-new-privileges:true"]
  mem_limit: 64m
  cpus: 0.5
  stop_grace_period: 5s

x-haproxy: &haproxy
  image: haproxy:3.4-alpine@sha256:3b41d541392187c5cacf411a92e79e91201c250c1b89a501459a13ea0c042f25
  restart: "no"
  logging: *logging
  cap_drop: [ALL]
  security_opt: ["no-new-privileges:true"]
  mem_limit: 256m
  cpus: 2
  stop_grace_period: 15s
  secrets: [{source: lb_pem, target: lb.pem, uid: "99", gid: "99", mode: 0400}]
  volumes:
    - {type: bind, source: ./lb/haproxy.cfg, target: /usr/local/etc/haproxy/haproxy.cfg, read_only: true, bind: {create_host_path: false}}
    - {type: bind, source: ./certs-multi/ca.crt, target: /etc/haproxy/certs/ca.crt, read_only: true, bind: {create_host_path: false}}

x-go: &go
  image: ${MULTI_IMAGE:?tên image siem-go}
  pull_policy: never
  restart: "no"
  logging: *logging
  cap_drop: [ALL]
  security_opt: ["no-new-privileges:true"]
  cpus: 2
  stop_grace_period: 35s # dài hơn shutdown_timeout 30 giây

# Mật khẩu công khai của lab (config/known-public-secrets.txt).
x-pg: &pg
  SIEM_POSTGRES_DSN: postgres://siem_app:lab-only-postgres@postgres:5432/siem_multi?sslmode=disable
x-key: &key
  SIEM_INSTALL_KEY: 1ab01ab01ab01ab01ab01ab01ab01ab01ab01ab01ab01ab01ab01ab01ab01ab0

services:
  lb-1:
    <<: *node
    hostname: lb-1
    networks: {multi: {ipv4_address: 172.31.86.11, interface_name: multi0}}
    environment: {ROLE: lb, SELF: 172.31.86.11, PEERS: 172.31.86.12, VIP: 172.31.86.100, PRIORITY: 150}

  haproxy-1:
    <<: *haproxy
    network_mode: service:lb-1
    environment: {LB_ADDR: 172.31.86.11, LB_RETRIES: "${MULTI_LB_RETRIES:-2}"}

  node-1:
    <<: *node
    hostname: ingest-1
    networks: {multi: {ipv4_address: 172.31.86.21, interface_name: multi0}, lab: {interface_name: lab0}}
    environment: {ROLE: udp, SELF: 172.31.86.21, PEERS: 172.31.86.22 172.31.86.23, VIP: 172.31.86.101, PRIORITY: 150}

  ingest-1:
    <<: *go
    command: ["-target=ingest", "-config", "/etc/siem-go/siem.yaml"]
    network_mode: service:node-1
    mem_limit: 384m
    environment:
      <<: *pg
      GOMEMLIMIT: 256MiB
      SIEM_ADMIN_ADDR: 172.31.86.21:9464
      SIEM_INGEST_HTTP_ADDR: 172.31.86.21:8444
      SIEM_INGEST_SYSLOG_TLS_ADDR: 172.31.86.21:6514
      SIEM_INGEST_SYSLOG_TCP_ADDR: 172.31.86.21:5514
      SIEM_INGEST_SYSLOG_UDP_ADDR: ":5514" # gói tới địa chỉ ảo, nên phải nghe mọi địa chỉ
      SIEM_INGEST_TLS_CERT: /etc/siem-go/certs/tls.crt
      SIEM_INGEST_TLS_KEY: /run/secrets/tls.key
      SIEM_INGEST_CLIENT_CA: /etc/siem-go/certs/ca.crt
    secrets: [{source: ingest_1_key, target: tls.key, uid: "65532", gid: "65532", mode: 0400}]
    volumes:
      - ingest-1:/var/lib/siem-go
      - {type: bind, source: ./multi/siem.yaml, target: /etc/siem-go/siem.yaml, read_only: true, bind: {create_host_path: false}}
      - {type: bind, source: ./certs-multi/ingest-1.crt, target: /etc/siem-go/certs/tls.crt, read_only: true, bind: {create_host_path: false}}
      - {type: bind, source: ./certs-multi/ca.crt, target: /etc/siem-go/certs/ca.crt, read_only: true, bind: {create_host_path: false}}

  normalizer-1:
    <<: *go
    command: ["-target=normalizer", "-config", "/etc/siem-go/siem.yaml"]
    hostname: normalizer-1
    networks: {multi: {ipv4_address: 172.31.86.31, interface_name: multi0}, lab: {interface_name: lab0}}
    mem_limit: 384m
    environment:
      <<: *pg
      GOMEMLIMIT: 256MiB
      SIEM_ADMIN_ADDR: 172.31.86.31:9464
    volumes:
      - normalizer-1:/var/lib/siem-go
      - {type: bind, source: ./multi/siem.yaml, target: /etc/siem-go/siem.yaml, read_only: true, bind: {create_host_path: false}}

  event-sink-1:
    <<: *go
    command: ["-target=event-sink", "-config", "/etc/siem-go/siem.yaml"]
    hostname: event-sink-1
    networks: {multi: {ipv4_address: 172.31.86.41, interface_name: multi0}, lab: {interface_name: lab0}}
    mem_limit: 1g
    environment:
      GOMEMLIMIT: 768MiB
      SIEM_ADMIN_ADDR: 172.31.86.41:9464
      SIEM_SINK_CLICKHOUSE_PASSWORD: lab-only-clickhouse
    volumes:
      - event-sink-1:/var/lib/siem-go
      - {type: bind, source: ./multi/siem.yaml, target: /etc/siem-go/siem.yaml, read_only: true, bind: {create_host_path: false}}

  jobs-1:
    <<: *go
    command: ["-target=jobs", "-config", "/etc/siem-go/siem.yaml"]
    hostname: jobs-1
    networks: {multi: {ipv4_address: 172.31.86.71, interface_name: multi0}, lab: {interface_name: lab0}}
    mem_limit: 768m
    environment:
      <<: [*pg, *key]
      GOMEMLIMIT: 512MiB
      SIEM_ADMIN_ADDR: 172.31.86.71:9464
      SIEM_JOBS_CLICKHOUSE_PASSWORD: lab-only-clickhouse
      SIEM_JOBS_LOOKUP_CLICKHOUSE_PASSWORD: lab-only-clickhouse
      SIEM_JOBS_LOOKUP_SOURCE_PASSWORD: lab-only-clickhouse
    volumes:
      - jobs-1:/var/lib/siem-go
      - {type: bind, source: ./multi/siem.yaml, target: /etc/siem-go/siem.yaml, read_only: true, bind: {create_host_path: false}}

  api-1:
    <<: *go
    command: ["-target=api", "-config", "/etc/siem-go/siem.yaml"]
    hostname: api-1
    networks: {multi: {ipv4_address: 172.31.86.61, interface_name: multi0}, lab: {interface_name: lab0}}
    mem_limit: 768m
    environment:
      <<: *key
      GOMEMLIMIT: 512MiB
      SIEM_ADMIN_ADDR: 172.31.86.61:9464
      SIEM_API_LISTEN_ADDR: 172.31.86.61:8086
      SIEM_API_TLS_CERT: /etc/siem-go/certs/tls.crt
      SIEM_API_TLS_KEY: /run/secrets/tls.key
      SIEM_API_CLICKHOUSE_PASSWORD: lab-only-clickhouse
      SIEM_API_POSTGRES_DSN: postgres://siem_api:lab-only-postgres@postgres:5432/siem_multi?sslmode=disable
    secrets: [{source: api_1_key, target: tls.key, uid: "65532", gid: "65532", mode: 0400}]
    volumes:
      - api-1:/var/lib/siem-go
      - {type: bind, source: ./multi/siem.yaml, target: /etc/siem-go/siem.yaml, read_only: true, bind: {create_host_path: false}}
      - {type: bind, source: ./certs-multi/api-1.crt, target: /etc/siem-go/certs/tls.crt, read_only: true, bind: {create_host_path: false}}
      - {type: bind, source: ./certs-multi/ca.crt, target: /etc/siem-go/certs/ca.crt, read_only: true, bind: {create_host_path: false}}

  # … các service còn lại theo bảng ở dưới …

networks:
  # internal: không có đường ra ngoài và không cổng nào mở ra máy. Máy chủ vẫn gọi được vào các địa chỉ này.
  multi:
    internal: true
    ipam: {config: [{subnet: 172.31.86.0/24, ip_range: 172.31.86.128/25, gateway: 172.31.86.1}]} # địa chỉ tự cấp không đụng bảng ở LLD 15
  # Mạng có sẵn của lab: chỉ nối vào, không tạo, không xoá.
  lab: {name: siem-go-lab_default, external: true}

volumes:
  ingest-1:
  ingest-2:
  # … mỗi tiến trình Go một volume, đủ 13

# Khoá TLS đi bằng biến môi trường của người gõ lệnh, không gắn tệp: siem-go từ chối khoá mà tài khoản khác đọc được,
# còn tệp 0600 của bạn thì uid 65532 trong container lại không đọc nổi. Vì vậy luôn gọi qua scripts/lab-multi.sh.
secrets:
  lb_pem: {environment: MULTI_LB_PEM}
  ingest_1_key: {environment: MULTI_INGEST_1_KEY}
  ingest_2_key: {environment: MULTI_INGEST_2_KEY}
  ingest_3_key: {environment: MULTI_INGEST_3_KEY}
  api_1_key: {environment: MULTI_API_1_KEY}
  api_2_key: {environment: MULTI_API_2_KEY}
```

| Service | `-target` | `mem_limit` | `GOMEMLIMIT` | Biến riêng, ngoài `SIEM_ADMIN_ADDR` |
|---|---|---|---|---|
| `ingest-1..3` | `ingest` | 384m | 256MiB | Năm địa chỉ nghe, chứng chỉ, `SIEM_POSTGRES_DSN` |
| `normalizer-1..2` | `normalizer` | 384m | 256MiB | `SIEM_POSTGRES_DSN` |
| `event-sink-1..2` | `event-sink` | 1g | 768MiB | `SIEM_SINK_CLICKHOUSE_PASSWORD` |
| `matcher-1..2` | `matcher` | 768m | 512MiB | `SIEM_POSTGRES_DSN` |
| `jobs-1..2` | `jobs` | 768m | 512MiB | `SIEM_POSTGRES_DSN`, `SIEM_INSTALL_KEY`, ba mật khẩu ClickHouse của `jobs` |
| `api-1..2` | `api` | 768m | 512MiB | `SIEM_API_LISTEN_ADDR`, chứng chỉ, `SIEM_API_POSTGRES_DSN`, `SIEM_API_CLICKHOUSE_PASSWORD`, `SIEM_INSTALL_KEY` (hai bản **cùng** khoá: nó ký con trỏ trang) |
| `haproxy-1..2` | | 256m | | `LB_ADDR`, `LB_RETRIES` |
| `lb-1..2`, `node-1..3` | | 64m | | `ROLE`, `SELF`, `PEERS`, `VIP`, `PRIORITY` |

Năm điều nguyên mẫu tìm ra, mã phải theo:

| Gặp | Vì sao | Làm |
|---|---|---|
| `ingest` và `api` thoát: "private key … has mode 0644, so other accounts can read it" | siem-go từ chối khoá ai cũng đọc được. Tệp 0600 của người gõ lệnh thì uid 65532 trong container lại không đọc nổi | Khoá đi bằng `secrets: {environment: …}` của Compose, như kiểu một máy; `scripts/lab-multi.sh` nạp biến. Vì vậy không gọi `docker compose` thẳng |
| `ingest`, `normalizer` không bao giờ sẵn sàng | Bảng nguồn rỗng thì bản chụp bị từ chối | `lab-multi-up` khai nguồn `bastion` và `udp-1` **trước** khi chờ `/readyz` |
| Mọi gói UDP của `udp-1` bị bỏ, `result="undeclared"` | Có `ip_range` mà không có `gateway` thì Docker lấy địa chỉ **đầu dải đó**, 172.31.86.128, cho phía máy này | Ghi rõ `gateway: 172.31.86.1` |
| `api` trả 421 qua địa chỉ ảo | `api` chỉ nhận `Host` có trong chứng chỉ của nó (T-49) | Chứng chỉ của `api` mang cả tên và địa chỉ ảo (mục 3.4). Không sửa mã |
| Kịch bản kiểm của keepalived không chạy: "Couldn't setgroups", một dòng mỗi giây | Bỏ hết quyền rồi chỉ trả `NET_ADMIN`, `NET_RAW` là thiếu | Thêm `SETGID`, `SETUID` |

**Cửa UDP nghe `:5514`**, không phải một địa chỉ: gói tới địa chỉ ảo, mà địa chỉ đó chỉ có ở một máy. Các cửa khác nghe đúng địa chỉ của mình trong mạng `multi`, nên không mở ở mạng của lab.

**Cổng quản trị** nghe ở địa chỉ `multi` của tiến trình, vì HAProxy và bài thử phải hỏi được. Nó không có TLS hay mật khẩu; ai tới được thì xem mục 4.2.

`internal: true` nghĩa là mạng `multi` không có đường ra. 13 tiến trình Go vẫn ra ngoài được qua mạng của lab, như `make run` hôm nay.

### 3.4 CA riêng (ticket 02)

CA của lab bị giới hạn tên (`localhost`, `ingest.lab`, `seaweedfs`, `127.0.0.1`) và được giữ nguyên khi sinh lại, nên không ký được tên mới. `scripts/lab-multi-certs.sh` sinh một CA khác vào `deploy/lab/certs-multi/` (gitignore), dùng lại `scripts/certs.sh` không sửa. **Đã chạy**:

```bash
#!/usr/bin/env bash
# CA và chứng chỉ riêng của lab nhiều bản. CA chỉ ký được cho multi.lab và các địa chỉ dưới đây.
set -euo pipefail
cd "$(dirname "$0")/.."
. scripts/certs.sh
dir=${1:-deploy/lab/certs-multi}; umask 077; mkdir -p "$dir"
net=172.31.86
certs_ca "$dir" "siem-go lab nhieu ban" multi.lab $net.100 $net.11 $net.12 $net.21 $net.22 $net.23 $net.61 $net.62
certs_issue "$dir" "$dir/lb" "/O=siem-go lab/CN=siem.multi.lab" serverAuth "DNS:siem.multi.lab,IP:$net.100,IP:$net.11,IP:$net.12"
# ingest mang cả tên và địa chỉ ảo: syslog TLS đi thẳng tới nó, nên người gửi kiểm chứng chỉ này.
for i in 1 2 3; do
  certs_issue "$dir" "$dir/ingest-$i" "/O=siem-go lab/CN=ingest-$i.multi.lab" serverAuth \
    "DNS:ingest-$i.multi.lab,DNS:siem.multi.lab,IP:$net.2$i,IP:$net.100"
done
# api cũng mang tên và địa chỉ ảo: nó trả 421 cho mọi Host không có trong chứng chỉ của nó (T-49).
for i in 1 2; do
  certs_issue "$dir" "$dir/api-$i" "/O=siem-go lab/CN=api-$i.multi.lab" serverAuth "DNS:api-$i.multi.lab,DNS:siem.multi.lab,IP:$net.6$i,IP:$net.100"
done
cat "$dir/lb.crt" "$dir/lb.key" >"$dir/lb.pem"
# Chứng chỉ gắn thẳng vào container nên ai cũng đọc được; khoá và lb.pem giữ 0600 và đi bằng secrets của Compose.
chmod 0644 "$dir"/*.crt
chmod 0600 "$dir"/*.key "$dir/lb.pem"
```

| Chứng chỉ | Tên và địa chỉ | Ai kiểm nó |
|---|---|---|
| `lb` | `siem.multi.lab`, .100, .11, .12 | Người gửi HTTP, trình duyệt; bài thử gọi riêng từng HAProxy |
| `ingest-N` | `ingest-N.multi.lab`, .2N, **và** `siem.multi.lab`, .100 | HAProxy (theo tên `ingest-N`); người gửi syslog TLS, vì kết nối đó đi thẳng tới `ingest` |
| `api-N` | `api-N.multi.lab`, .6N, **và** `siem.multi.lab`, .100 | HAProxy; phép kiểm `Host` của chính `api` |

Mỗi tiến trình một khoá. Chiếm được một `ingest` thì giả được cửa syslog TLS, không giả được `api-1` trước HAProxy. Client TLS dùng CA này cho mTLS của syslog; chứng chỉ nguồn mẫu cấp bằng cùng script khi ticket 04 cần.

### 3.5 HAProxy (ticket 02, 04, 05)

`deploy/lab/lb/haproxy.cfg`, một tệp cho cả hai máy. Image chính thức `haproxy:3.4-alpine` (3.4.11), ghim digest. Bản **đã chạy**, và qua `haproxy -c`:

```haproxy
# HAProxy của lab nhiều bản; lb-1 và lb-2 dùng chung tệp này. LB_ADDR là địa chỉ thật của từng máy.
# Kiểm trước khi dựng: haproxy -c -f haproxy.cfg
global
  log stdout format raw local0 notice
  maxconn 4096
  ssl-default-bind-options ssl-min-ver TLSv1.2
  ssl-default-server-options ssl-min-ver TLSv1.2
  ssl-server-verify required

defaults http_base
  log global
  mode http
  option dontlognull
  option redispatch 1
  retries "${LB_RETRIES}" # 2; bài của ticket 14 đặt 0 để HAProxy không che lỗi lúc thay bản
  retry-on conn-failure
  timeout connect 2s
  timeout client 60s
  timeout server 60s
  timeout http-request 30s
  timeout http-keep-alive 60s
  timeout queue 5s
  timeout check 1s
  # Chia theo số yêu cầu đang dở: ingest treo giữ yêu cầu lâu thì tự nhận ít việc đi.
  balance leastconn
  http-error status 502 content-type "application/problem+json" string '{"type":"about:blank","title":"Bad gateway","status":502}' hdr Retry-After "%[rand(4),add(2)]"
  http-error status 503 content-type "application/problem+json" string '{"type":"about:blank","title":"No server available","status":503}' hdr Retry-After "%[rand(4),add(2)]"
  http-error status 504 content-type "application/problem+json" string '{"type":"about:blank","title":"Gateway timeout","status":504}' hdr Retry-After "%[rand(4),add(2)]"

# --- Cửa của chính HAProxy: keepalived hỏi /ok, bài thử đọc /metrics. Chỉ ở địa chỉ thật, không ở địa chỉ ảo.
frontend admin from http_base
  bind "${LB_ADDR}:8404"
  monitor-uri /ok
  http-request use-service prometheus-exporter if { path /metrics }
  http-request return status 404

# --- HTTP nhận log: tầng 7, chia từng yêu cầu, mã hoá lại (G3C-1).
frontend ingest_http from http_base
  bind :8444 ssl crt /run/secrets/lb.pem alpn h2,http/1.1
  http-request del-header Forwarded
  http-request del-header X-Real-IP
  http-request set-header X-Forwarded-For %[src]
  use_backend ingest_any if { nbsrv(ingest_good) lt 2 }
  default_backend ingest_good

# Nhóm một: loại máy trả 10 lỗi liên tiếp, và máy mà thân /readyz nói Kafka "down".
backend ingest_good from http_base
  timeout server 15s
  option httpchk
  http-check send meth GET uri /readyz
  http-check expect status 200
  http-check expect ! string "\"kafka\":\"down\""
  default-server ssl verify required ca-file /etc/haproxy/certs/ca.crt check port 9464 no-check-ssl inter 2s fall 3 rise 2 observe layer7 error-limit 10 on-error mark-down
  server ingest-1 172.31.86.21:8444 sni str(ingest-1.multi.lab)
  server ingest-2 172.31.86.22:8444 sni str(ingest-2.multi.lab)
  server ingest-3 172.31.86.23:8444 sni str(ingest-3.multi.lab)

# Nhóm hai: dùng khi nhóm một còn dưới hai máy. Chỉ nhìn mã của /readyz, nên Kafka nghẽn không loại máy nào.
backend ingest_any from http_base
  timeout server 15s
  option httpchk GET /readyz
  http-check expect status 200
  default-server ssl verify required ca-file /etc/haproxy/certs/ca.crt check port 9464 no-check-ssl inter 2s fall 3 rise 2
  server ingest-1 172.31.86.21:8444 sni str(ingest-1.multi.lab)
  server ingest-2 172.31.86.22:8444 sni str(ingest-2.multi.lab)
  server ingest-3 172.31.86.23:8444 sni str(ingest-3.multi.lab)

# --- Syslog TLS và TCP: tầng 4, chuyển thẳng, kèm PROXY protocol v2. Trạng thái máy lấy từ hai nhóm ở trên.
defaults syslog
  log global
  mode tcp
  option dontlognull
  option redispatch 1
  option clitcpka
  option srvtcpka
  retries 2
  balance leastconn
  timeout connect 2s
  timeout client 2h
  timeout server 2h
  timeout tunnel 2h
  timeout client-fin 35s
  timeout server-fin 35s

frontend syslog_tls from syslog
  bind :6514
  use_backend syslog_tls_any if { nbsrv(ingest_good) lt 2 }
  default_backend syslog_tls_good

backend syslog_tls_good from syslog
  server ingest-1 172.31.86.21:6514 send-proxy-v2 track ingest_good/ingest-1
  server ingest-2 172.31.86.22:6514 send-proxy-v2 track ingest_good/ingest-2
  server ingest-3 172.31.86.23:6514 send-proxy-v2 track ingest_good/ingest-3

backend syslog_tls_any from syslog
  server ingest-1 172.31.86.21:6514 send-proxy-v2 track ingest_any/ingest-1
  server ingest-2 172.31.86.22:6514 send-proxy-v2 track ingest_any/ingest-2
  server ingest-3 172.31.86.23:6514 send-proxy-v2 track ingest_any/ingest-3

frontend syslog_tcp from syslog
  bind :5514
  use_backend syslog_tcp_any if { nbsrv(ingest_good) lt 2 }
  default_backend syslog_tcp_good

backend syslog_tcp_good from syslog
  server ingest-1 172.31.86.21:5514 send-proxy-v2 track ingest_good/ingest-1
  server ingest-2 172.31.86.22:5514 send-proxy-v2 track ingest_good/ingest-2
  server ingest-3 172.31.86.23:5514 send-proxy-v2 track ingest_good/ingest-3

backend syslog_tcp_any from syslog
  server ingest-1 172.31.86.21:5514 send-proxy-v2 track ingest_any/ingest-1
  server ingest-2 172.31.86.22:5514 send-proxy-v2 track ingest_any/ingest-2
  server ingest-3 172.31.86.23:5514 send-proxy-v2 track ingest_any/ingest-3

# --- Web và REST: tầng 7, không dính phiên.
frontend web from http_base
  bind :8086 ssl crt /run/secrets/lb.pem alpn h2,http/1.1
  http-request del-header Forwarded
  http-request del-header X-Real-IP
  http-request set-header X-Forwarded-For %[src]
  default_backend api

backend api from http_base
  option httpchk GET /readyz
  http-check expect status 200
  default-server ssl verify required ca-file /etc/haproxy/certs/ca.crt check port 9464 no-check-ssl inter 2s fall 3 rise 2
  server api-1 172.31.86.61:8086 sni str(api-1.multi.lab)
  server api-2 172.31.86.62:8086 sni str(api-2.multi.lab)
```

Ticket 02 chỉ cần `admin`, `ingest_http`, `ingest_any`, `web`, `api`. Ticket 04 bật hai cửa syslog cùng lúc với mã PROXY protocol: trước đó `ingest` coi header PROXY là rác. Ticket 05 thêm `ingest_good`. Tệp cuối là tệp trên.

Vì sao từng chỗ:

- **`sni str(…)` là bắt buộc.** Từ HAProxy 3.3, máy chủ `ssl` mặc định gửi SNI lấy từ header `Host`, và chứng chỉ được so với SNI đó chứ không với `verifyhost`. Viết `verifyhost ingest-1.multi.lab` như tài liệu cũ thì mọi yêu cầu nhận 503, trong khi mọi máy vẫn "UP" (đã gặp).
- **Chứng chỉ của máy sai tên thì HAProxy trả 503 ngay**, không thử máy khác dù có `retries` (đã thử ở ticket 02): nó coi đó là lỗi của SNI, không phải của máy. Token không tới máy đó, nhưng máy đó vẫn "UP" vì phép kiểm hỏi cổng khác, nên khoảng một phần ba số yêu cầu nhận 503 cho tới khi sửa chứng chỉ. Người gửi gửi lại là qua.
- **Ghi đè, không nối thêm, `X-Forwarded-For`**, và xoá `Forwarded`, `X-Real-IP`: giá trị người gửi tự đặt không bao giờ tới `ingest`.
- **`leastconn`** thay vì chia vòng. `ingest` mất Kafka giữ mỗi yêu cầu 10 giây rồi mới trả 503; chia theo số yêu cầu đang dở thì nó tự nhận ít đi ngay từ giây đầu, trước cả khi đếm đủ 10 lỗi. Nó không xoay vòng: các máy cùng số yêu cầu dở thì chọn gần như ngẫu nhiên. 30 lượt chín yêu cầu gửi lần lượt: máy ít nhất nhận 1 tới 3.
- **Hai nhóm máy** dựng luật "không bao giờ loại quá nửa" của ADR-0029. `ingest_good` loại máy trả 10 lỗi liên tiếp (G3C-8) **và** máy mà thân `/readyz` nói Kafka `down`. Phần sau là thêm so với G3C-8: chỉ đếm lỗi thì máy hỏng quay lại sau 4 giây, vì `/readyz` của nó vẫn 200, rồi lại làm hỏng 10 yêu cầu nữa. Nhóm một còn dưới hai máy thì dùng `ingest_any`, chỉ nhìn mã của `/readyz`.
- HAProxy coi 500, 502, 503, 504 là lỗi; 4xx thì không. Một người gửi cầm token sai, hay bị 429, không làm máy nào bị loại.
- **Syslog đi theo trạng thái của `ingest_good`** bằng `track`, nên kết nối syslog **mới** cũng tránh máy mất Kafka. Kết nối đang có vẫn ở lại máy đó. Cố ý **không** dùng `on-marked-down shutdown-sessions`: máy đang tắt cũng thành "down" ở giây thứ 6, và cắt ngang lúc đó là phá đóng êm của 15c.
- **`retries 2` với `retry-on conn-failure`**: chỉ thử lại khi chưa nối được, mỗi lần một máy khác. Đo được: nhờ nó, giết hay thay một `ingest` không sinh lỗi nào ở 1.000 EPS. `LB_RETRIES` chỉ có để bài của ticket 14 tắt nó đi. Yêu cầu đã gửi thì không gửi lại hộ, kể cả khi có mã lô: người gửi quyết.
- **`timeout server 15s`** ở cửa nhận log, dài hơn 10 giây `ingest` chờ Kafka. Ngắn hơn thì người gửi nhận 504 của HAProxy thay vì 503 của `ingest`. Ở web là 60 giây: câu dài nhất của `api` là 30 giây, và luồng tiến độ gửi mỗi giây.
- **`timeout tunnel 2h`** cho syslog. Đã thử riêng: có `timeout tunnel` thì nó thắng `timeout client` và `timeout server` (đặt 3 giây và 12 giây, kết nối im đứt ở giây 12,0). 2 giờ dài hơn tuổi kết nối 72 phút, nên `ingest` luôn là bên đóng. `client-fin` 35 giây dài hơn 30 giây đọc nốt.
- **502, 503, 504 của chính HAProxy** đều kèm `Retry-After` từ 2 tới 5 giây, ngẫu nhiên.
- Log mức `notice`: máy lên, máy xuống. Không ghi từng yêu cầu.

### 3.6 keepalived (ticket 05, 06)

Một image, `deploy/lab/lb/Dockerfile`, hai vai. Kịch bản khởi động sinh cấu hình từ biến môi trường. **Đã chạy**:

```dockerfile
# keepalived cho cả hai địa chỉ ảo. Nền ghim digest (T-10); gói của Alpine 3.25 ghim theo nhánh 2.4.
FROM alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
RUN apk add --no-cache "keepalived~=2.4"
COPY entry.sh check-haproxy.sh check-ingest.sh /usr/local/bin/
ENTRYPOINT ["/usr/local/bin/entry.sh"]
```

```sh
#!/bin/sh
# Sinh keepalived.conf từ biến môi trường rồi chạy keepalived làm PID 1.
#   ROLE      lb (địa chỉ ảo chính) hoặc udp (địa chỉ ảo của syslog UDP)
#   SELF      địa chỉ thật của máy này; PEERS: các máy kia, cách nhau dấu cách
#   VIP       địa chỉ ảo; PRIORITY: 1 tới 254, máy lớn hơn được trước
set -eu
case $ROLE in
  lb) vrid=86 check=check-haproxy.sh weight= preempt=nopreempt ;;  # hỏng là nhả ngay; khoẻ lại thì không giành về
  udp) vrid=87 check=check-ingest.sh weight="weight -100" preempt= ;;   # hỏng chỉ hạ ưu tiên (ADR-0068)
  *) echo "ROLE=$ROLE: want lb or udp" >&2; exit 2 ;;
esac
mkdir -p /run/keepalived
cat >/run/keepalived/keepalived.conf <<CONF
global_defs {
  router_id $(hostname)
  script_user root
  enable_script_security
  vrrp_check_unicast_src
  vrrp_garp_master_refresh 10
}
vrrp_script usable {
  script "/usr/local/bin/$check"
  interval 1
  timeout 2
  fall 1
  rise 2
  $weight
}
vrrp_instance $ROLE {
  state BACKUP
  $preempt
  interface multi0
  virtual_router_id $vrid
  priority $PRIORITY
  advert_int 1
  unicast_src_ip $SELF
  unicast_peer {
$(for p in $PEERS; do echo "    $p"; done)
  }
  virtual_ipaddress {
    $VIP/24 dev multi0
  }
  track_script {
    usable
  }
}
CONF
keepalived --config-test --use-file /run/keepalived/keepalived.conf
# --vrrp: chỉ chạy phần VRRP. Phần kia là IPVS, và nó đòi nhân nạp ip_vs.
exec keepalived --vrrp --dont-fork --log-console --use-file /run/keepalived/keepalived.conf
```

```sh
#!/bin/sh
# HAProxy ở cùng không gian mạng còn trả lời không. Hỏi HTTP chứ không tìm tiến trình: HAProxy treo cũng là chết.
exec wget -q -T 1 -O /dev/null "http://$SELF:8404/ok"
```

```sh
#!/bin/sh
# ingest ở cùng không gian mạng còn dùng được cho UDP không (ADR-0068): /readyz phải 200, và thân không nói kafka "down".
body=$(wget -q -T 1 -O - "http://$SELF:9464/readyz") || exit 1
case $body in *'"kafka":"down"'*) exit 1 ;; esac
```

Hai địa chỉ cần hai cách ngược nhau:

| | Địa chỉ chính (`lb`) | Địa chỉ UDP (`udp`) |
|---|---|---|
| Kịch bản hỏi | HAProxy trả lời `/ok` | `/readyz` 200 **và** thân không nói Kafka `down` |
| Hỏng thì | Vào trạng thái hỏng, **nhả ngay** | **Hạ ưu tiên 100**, giữ địa chỉ tới khi máy khác nhận |
| Cả nhóm cùng hỏng | Không ai giữ; đúng, vì không HAProxy nào chạy | Cùng hạ như nhau, máy ưu tiên cao nhất vẫn giữ |
| Khoẻ lại | Không giành về (`nopreempt`) | Giành về |

- `nopreempt` ở địa chỉ chính: mỗi lần địa chỉ đổi máy là đứt mọi kết nối TCP. Máy chết rồi sống lại chỉ nên đứt một lần. Hệ quả: địa chỉ không nhất thiết ở `lb-1`, nên bài thử phải hỏi ai đang giữ rồi mới giết.
- UDP thì phải cho giành về: cấm giành là cấm luôn cả việc chuyển khi ưu tiên bị hạ.
- Ưu tiên UDP 150, 140, 130, trừ 100 thì còn 50, 40, 30. Máy hỏng nào cũng dưới mọi máy khoẻ.
- **`--vrrp`** là bắt buộc: thiếu nó keepalived chạy cả phần IPVS, và phần đó đòi nhân nạp `ip_vs`. ddevtk chọn không nạp module nào. Sau mọi lượt thử `ip_vs` không có trong `lsmod`.
- Không dùng `track_process`: đã thử ngày 02/01/2027, trong container nó không nhả địa chỉ.
- Hỏi `/ok` qua HTTP thay cho `pgrep`: HAProxy treo mà còn tiến trình cũng là chết.
- VRRP gửi thẳng tới từng máy (`unicast_peer`) và bỏ gói không tới từ máy đã khai (`vrrp_check_unicast_src`). VRRP không có xác thực thật; xem mục 4.2.

### 3.7 Trình tự khi có chuyện

```mermaid
sequenceDiagram
  participant L as Người gửi
  participant H as HAProxy
  participant I1 as ingest-1
  participant I2 as ingest-2
  participant K as Kafka
  L->>H: lô b-7
  H->>I1: chuyển lô (leastconn)
  I1->>K: ghi
  Note over I1,K: đường Kafka của riêng ingest-1 đứt
  I1-->>H: 503 kèm Retry-After, sau 10 giây
  H-->>L: 503
  L->>H: gửi lại b-7, cùng mã lô, cùng byte
  H->>I2: máy ít yêu cầu dở nhất
  I2->>K: ghi, acks=all
  I2-->>L: 200
  Note over H,I1: 10 lỗi liền, hoặc /readyz nói Kafka down: loại ingest-1
  Note over H: còn dưới 2 máy tốt thì dùng lại cả ba (ingest_any)
```

Cùng lúc đó ở địa chỉ UDP:

```text
giây  0    Kafka của ingest-1 đứt. Gói UDP vẫn vào hàng đợi trong RAM của nó
giây ~10   hàng đợi 8 MiB của nguồn đầy; từ đây gói bị bỏ, đếm ở siem_ingest_udp_packets_total{result="queue_full"}
giây 30    30 giây không có câu trả lời nào từ Kafka → thân /readyz nói "kafka":"down", mã vẫn 200
giây 31    kịch bản kiểm của node-1 hỏng → ưu tiên 150 còn 50
giây 34–36 node-2 (140) giành 172.31.86.101 và báo ARP; gói vào ingest-2
```

Hai lượt đo thật: địa chỉ chuyển 33,8 và 35,7 giây sau lúc cắt; bỏ 22.448 và 24.185 gói ở 1.000 gói/giây. Khoảng 11 giây gói đầu nằm trong RAM của `ingest-1` và vào Kafka khi đường thông lại. Nếu `ingest-1` chết trước lúc đó thì mất cả chúng.

### 3.8 Lệnh và script

| `make` | Gọi | Làm |
|---|---|---|
| `lab-multi-up` | `scripts/lab-multi.sh up` | Mục dưới |
| `lab-multi-down` | `scripts/lab-multi.sh down` | `compose down --volumes`; xoá nhóm đọc và topic `multi.*`; gỡ quyền rồi xoá database `siem_multi` ở ClickHouse và PostgreSQL. Không đụng thứ gì tên khác |
| `multi-config-check` | `scripts/multi-config-check.sh` | Nằm trong `make check` (mục 9) |
| `lab-multi-test` | `go test -tags multi ./test/multi/` | Mọi bài `TestMulti_`, `TestE2E_` ở 9.3; `RUN=` chọn bài |
| `drill-lb-kill`, `drill-udp-move`, `drill-rolling-ingest` | `go test -tags multi -run '^TestDrill_…$' ./test/multi/` | Mục 9. Cần lab nhiều bản đang chạy; chưa dựng thì in "KHÔNG CHẠY" và thoát lỗi, như `make e2e` |

`lab-multi.sh up`, theo thứ tự; bước nào hỏng thì dừng ở đó:

1. Lab thường phải đang chạy, và image phải có (`MULTI_IMAGE`, mặc định `siem-go:local`; `make lab-multi-up` tự dựng nó từ cây mã đang đứng, trừ khi đặt `MULTI_IMAGE`). Image được gắn thêm tên `siem-go:multi`, và mọi lệnh con sau đó dùng tên này: ai đó dựng lại `siem-go:local` giữa chừng thì lab không đổi bản một nửa. `replace` sang bản khác thì nói ra: `MULTI_IMAGE=… scripts/lab-multi.sh replace ingest-1`. Còn dưới 6 GB RAM `available` thì từ chối.
2. Sinh CA và chứng chỉ còn thiếu.
3. **Kiểm:** `haproxy -c` bằng đúng image sẽ chạy, rồi `docker compose config`. Sai thì chưa container nào được tạo.
4. Dựng image keepalived; tạo database PostgreSQL nếu chưa có; `siemctl migrate up` chạy từ image đang thử, trong mạng của lab.
5. Khai nguồn `bastion` (token ghi vào `certs-multi/bastion.token`, 0600) và `udp-1` (địa chỉ 172.31.86.1/32, kênh `udp`), nếu chưa có.
6. `compose up -d`.
7. Chờ tối đa 90 giây: 13 `/readyz` là 200, hai HAProxy trả lời `/ok`, `ingest_good` có đủ ba máy ở **cả hai** HAProxy, và cả hai địa chỉ ảo có đúng một máy giữ. Ở ticket 02: một HAProxy, `ingest_any` đủ ba máy, `api` đủ hai. Quá hạn thì in tên cái còn thiếu và thoát lỗi.

`down` tự kiểm ở cuối: còn container, mạng, volume, topic, nhóm đọc, database hay quyền nào của lab này thì thoát lỗi.

Lệnh con khác, cho bài thử và người dùng: `check` (bước 3), `ready` (bước 7), `compose <lệnh>`, `start <service>` (node thì dựng lại cả cặp), `replace <service>`, `holder`, `cut-kafka <1|2|3>`, `restore-kafka <1|2|3>`, `ctl <lệnh siemctl>`.

- **`replace`** là `docker compose up -d --no-deps --force-recreate <service>`: Compose gửi SIGTERM, chờ tối đa 35 giây, xoá, dựng bản mới. Vì có `--no-deps`, đổi `MULTI_IMAGE` cho một lần gọi chỉ đổi image của đúng service đó; F-17 (ticket 24) dùng lại nguyên cách này.
- **`cut-kafka`** đặt một dòng ARP chết cho ba broker, trong không gian mạng của node: `arp -i lab0 -s <địa chỉ broker> 02:00:00:00:00:99`. Gói đi vào chỗ không người: kết nối đứng chứ không bị từ chối, như đứt cáp. Chỉ ảnh hưởng đúng node đó, PostgreSQL vẫn thông, không đụng container nào của lab, không dùng `iptables` (có thể kéo module nhân). `restore-kafka` xoá dòng đó.

Cả hai đã chạy trên nguyên mẫu. Một lần `replace` mất 2,3 giây với bản hôm nay; có khoảng chờ 8 giây thì khoảng 10 giây.

## 4. Dữ liệu và biên tin cậy

### 4.1 Hợp đồng

Ticket 02, 05, 06, 14 không đổi API, lược đồ, topic hay khoá cấu hình nào. Hai thứ chúng dựa vào và người khác không được lặng lẽ đổi:

| Hợp đồng | Ai dựa vào | Đổi thì |
|---|---|---|
| `/readyz` có chuỗi `"kafka":"down"` liền nhau, không dấu cách, và mã vẫn 200 | HAProxy (`ingest_good`), keepalived UDP | Cả hai lặng lẽ thôi nhận ra máy hỏng. Ticket 02 thêm `TestReadyz_KafkaDownBody` chốt đúng chuỗi này |
| Lúc tắt, `/readyz` trả 503 **trước** khi cửa nhận đóng, ít nhất 8 giây (15c) | HAProxy, keepalived UDP, `drill-rolling-ingest` | HAProxy che được phần lớn ở HTTP, UDP thì mất gói; `TestDrill_RollingIngest_DrainAlone` và `TestDrill_UDPMove/replace` đỏ |

### 4.2 Đe doạ mới

Mô tả; ticket 02, 05, 06 đưa vào [mô hình đe doạ](../mo-hinh-de-doa.md) và cấp số.

| Đe doạ | Biện pháp | Còn lại |
|---|---|---|
| **T-102.** Chiếm được máy cân bằng tải thì đọc được token của nguồn, khoá API, phiên web và log, vì TLS kết thúc ở đó (G3C-1) | HAProxy chạy bằng tài khoản thường, `cap_drop: ALL`, `no-new-privileges`; chỉ nối mạng `multi`; không ghi header hay thân vào log; khoá của nó không dùng được cho `ingest` | Chấp nhận từ lúc grill. Nguồn cần chặt hơn dùng syslog TLS: HAProxy không giải mã được |
| **T-103.** Kẻ ở trong mạng `multi` gọi cổng quản trị 9464 và trang số đo 8404: không có mật khẩu | Mạng cầu nối riêng, `internal`, không cổng nào mở ra ngoài máy. `/metrics` không mang nội dung log hay token | Mọi tài khoản trên chính máy này gọi được, qua cầu nối. Bản cài thật (5.2) phải đặt cổng này ở mạng riêng hay thêm xác thực |
| Kẻ trong cùng mạng gửi gói VRRP giả để giành địa chỉ ảo, rồi nhận log UDP hay chặn đường TCP | `vrrp_check_unicast_src`: chỉ nhận gói từ máy đã khai; mạng riêng. Giành được địa chỉ HTTP cũng không có khoá TLS, nên người gửi từ chối | Giả được địa chỉ nguồn trong cùng đoạn mạng thì vẫn qua. VRRP bản 3 không có xác thực, và mật khẩu của bản 2 đi dạng chữ thường |
| Chiếm keepalived ở một node: nó có `NET_ADMIN`, `NET_RAW` trong **cùng** không gian mạng với `ingest`, nên nghe lén và đổi đường được | Image riêng, không cổng nào nghe, `ingest` không có hai quyền đó; kịch bản kiểm chỉ đọc một URL cố định | UDP và TCP trần lộ nội dung; HTTP và syslog TLS vẫn mã hoá |
| Người gửi tự khai `X-Forwarded-For` | HAProxy ghi đè; `ingest` chỉ tin từ `trusted_proxies` (15c, T-30) | |
| Khoá của CA lab nằm trên đĩa | 0600, gitignore, CA giới hạn tên `multi.lab` và tám địa chỉ | Như TD-07 |

Danh tính của nguồn không đổi: token ở HTTP, chứng chỉ ở syslog TLS, địa chỉ gói ở UDP. Gói UDP không qua HAProxy nên `ingest` thấy địa chỉ thật.

## 5. Trần

| Thứ | Trần | Quá thì |
|---|---|---|
| RAM mỗi container | Bảng ở mục 3.3; `GOMEMLIMIT` bằng khoảng hai phần ba | Go dọn rác gắt hơn khi gần `GOMEMLIMIT`; quá `mem_limit` thì nhân giết, và các bản khác làm thay |
| Cộng mọi `mem_limit` của lab nhiều bản | 9,2 GiB. Là trần, không phải mức dùng | |
| RAM đo được, 1.000 EPS, 30 phút, kể cả ba kho | 4,0 GiB, trong đó 13 tiến trình Go 0,8 GiB | Vượt 17 GiB thì hạ `GOMEMLIMIT`, rồi bỏ bản thứ hai của `normalizer` và `event-sink` |
| CPU mỗi container Go; mỗi keepalived | 2 nhân; 0,5 nhân | Bị hãm |
| Kết nối một HAProxy | 4.096 | Kết nối sau chờ ở hàng đợi của nhân |
| Chờ nối tới `ingest`, `api` | 2 giây, 2 lần thử lại, mỗi lần một máy khác | 503 kèm `Retry-After` |
| Chờ `ingest` trả lời; chờ `api` | 15 giây; 60 giây | 504 kèm `Retry-After` |
| Đọc hết header của yêu cầu | 30 giây | 408 |
| Kết nối HTTP rảnh | 60 giây | HAProxy đóng |
| Kết nối syslog im | 2 giờ | HAProxy đóng; `ingest` đã đóng trước, ở phút 48 tới 72 |
| Kết nối syslog đã đóng một phía | 35 giây | HAProxy đóng nốt |
| Kiểm một máy | Mỗi 2 giây, hạn 1 giây; 3 lần hỏng thì loại, 2 lần tốt thì dùng lại | |
| Lỗi 5xx liền nhau | 10 | Loại khỏi `ingest_good`, tới khi 2 lần kiểm đều tốt |
| Máy tốt tối thiểu | 2 | Dùng `ingest_any` |
| VRRP | Một gói mỗi giây; im khoảng 3 giây là chết | Máy kia nhận địa chỉ |
| Log mỗi container | 3 tệp 20 MB | Docker xoá tệp cũ |

Giới hạn của số RAM: nguyên mẫu **chưa có** tệp GeoIP, kho luật đầy đủ hay lịch sử nhiều ngày. Con số là của đúng tải đã đo.

## 6. Khi hỏng

| Hỏng | Người gửi, người dùng thấy | Hệ thống |
|---|---|---|
| Một `ingest` chết | Yêu cầu dở lúc đó nhận 502, gửi lại là xong; các yêu cầu khác không thấy gì | Cổng đóng nên HAProxy nối sang máy khác ngay; loại hẳn sau tối đa 6 giây |
| `ingest` treo (không đóng cổng) | Yêu cầu tới nó nhận 504 sau 15 giây | Loại sau 3 lần kiểm hỏng |
| Chứng chỉ của một `ingest` sai tên | Khoảng một phần ba yêu cầu nhận 503 của HAProxy, kèm `Retry-After`; gửi lại là qua | Máy đó không nhận token hay log nào, nhưng vẫn "UP" |
| Một `ingest` mất Kafka | Một ít 503 kèm `Retry-After` | Loại sau 10 lỗi hay khi thân `/readyz` nói `down` |
| Cả ba mất Kafka | 503 của chính `ingest`, kèm `Retry-After` | Không máy nào bị loại; UDP vẫn có đúng một chủ. Không có log HTTP thì địa chỉ UDP đi lần lượt qua ba máy, mỗi máy khoảng 35 giây |
| Máy giữ địa chỉ UDP mất Kafka | | Chuyển sau khoảng 35 giây; mất khoảng 22.000–24.000 gói ở 1.000 gói/giây |
| Cả ba `ingest` chết | 503 của HAProxy, kèm `Retry-After` 2–5 giây | |
| `ingest` mất Kafka lúc **không có log nào** | Không thấy gì | Nó không tự biết: chỉ "down" khi có bản ghi chờ 30 giây. Lô đầu tiên tới nó nhận 503 sau 10 giây |
| HAProxy chết, keepalived sống | Gián đoạn 1 tới 2 giây | Kịch bản kiểm hỏng, nhả địa chỉ |
| Cả máy `lb` chết | Gián đoạn khoảng 3 giây | Máy kia không nghe VRRP nữa thì nhận địa chỉ |
| Hai `lb` không nghe thấy nhau | Hai máy cùng giữ địa chỉ; kết nối chập chờn | Không có trong lab (một cầu nối). Bài của giai đoạn 7 |
| PostgreSQL chết | Nhận log như thường (INV-15), web đứng | Như hôm nay |
| Một `api` chết | Yêu cầu sau sang bản kia. Yêu cầu đang dở mất; HAProxy không gửi lại hộ | Luồng tiến độ: trình duyệt nối lại |
| Cấu hình HAProxy sai | `make lab-multi-up` dừng ở bước 3 | Không dựng gì |
| Lab thường bị `make lab-down` | 13 tiến trình mất kho; nhận log trả 503 | `make lab-up` sinh kho mới, nên phải `lab-multi-down` rồi `lab-multi-up` |

## 7. Quan sát

- Không số đo Go mới ở tệp này. Bài thử dùng số có sẵn: `siem_ingest_http_requests_total`, `siem_ingest_udp_packets_total`.
- HAProxy: `http://172.31.86.11:8404/metrics` và `.12`. Hai số đáng xem: `haproxy_server_status` và `haproxy_server_http_responses_total`.
- keepalived ghi mỗi lần đổi vai ra log của container. Prometheus của lab **không** hỏi các địa chỉ này; thêm vào là việc của ticket sau nếu cần.
- Không thứ nào ghi header, thân yêu cầu hay token.

## 8. Chuyển đổi từ mã hiện có

| Ticket | Tệp | Việc |
|---|---|---|
| 02 | `deploy/lab/compose.multi.yaml`, `deploy/lab/multi/siem.yaml`, `deploy/lab/lb/haproxy.cfg` | Mới, từ mục 3; cấu hình HAProxy chưa có syslog, chưa có `ingest_good` |
| 02 | `deploy/lab/lb/Dockerfile`, `entry.sh` | Mới, chỉ để giữ không gian mạng; chưa có địa chỉ ảo thì `ROLE=none` và `exec sleep infinity` |
| 02 | `scripts/lab-multi.sh`, `scripts/lab-multi-certs.sh`, `scripts/multi-config-check.sh` | Mới |
| 02 | `Makefile`, `.gitignore` | Đích ở mục 3.8; `deploy/lab/certs-multi/` |
| 02 | `docs/plan.md` mục 7, `docs/mo-hinh-de-doa.md` | Dải 172.31.86.0/24; đe doạ ở 4.2 |
| 05 | `haproxy.cfg` thêm `ingest_good`; compose thêm `lb-2`, `haproxy-2`; `check-haproxy.sh` | |
| 06 | `check-ingest.sh`, vai `udp` của `entry.sh` | |
| 03, 04, 12 | `multi/siem.yaml`, compose | `trusted_proxies`, hai cửa syslog, `SIEM_SHUTDOWN_DRAIN_DELAY: ${MULTI_DRAIN_DELAY:-8s}` ở `ingest` và `api` |
| 14 | `loggen` | 15c mục 3.8 |

`compose.yaml` của lab, `deploy/single/`, `deploy/postgres/` không đổi dòng nào. Lab thường vẫn chạy `make run` như cũ. Trước ticket 05 người gửi dùng thẳng `172.31.86.11`; chứng chỉ `lb` vì vậy mang cả .11 và .12. Web thì mở bằng tên `siem.multi.lab`, vì `api` trả 421 cho địa chỉ .11.

**Thứ tự làm:** 02 → 04 (bật hai cửa syslog trong cấu hình) và 05 song song → 06 → 12 (của 15c) → 14.

## 9. Test

### 9.1 Trong `make check`, không cần lab

`multi-config-check` (ticket 02): `haproxy -c` trên tệp thật với chứng chỉ sinh tạm; `keepalived --config-test` cho hai vai; `docker compose config`; không dịch vụ nào có `ports:`, `privileged`, hay thiếu `mem_limit`; không biến hay khoá `instance`; mạng `multi` là `internal`; mỗi tiến trình Go có volume riêng; `entry.sh` có `--vrrp`. Không có Docker thì in "KHÔNG CHẠY" và thoát lỗi, như các bước khác.

### 9.2 `loggen -no-retry` (ticket 14)

Thiết kế ở [15c mục 3.8](15c-dia-chi-nguoi-gui-va-cach-tat.md). Bài drill dựa vào ba điều của nó: mỗi lô đúng **một** yêu cầu, kể cả khi `http.Transport` muốn tự gửi lại; số `failed` ở dòng `loggen stopped`; mã thoát 3 khi có yêu cầu lỗi.

### 9.3 Trên lab nhiều bản

Mã ở `test/multi/`, tag `multi`, như `test/powercut/`. Gọi `scripts/lab-multi.sh` và `docker`; chỉ đụng container có tiền tố `siem-go-multi-`, kiểm tên trước mỗi lần giết. Mỗi bài tự trả lab về đủ 13 tiến trình, kể cả khi đỏ. Mọi bài đo bằng `loggen` có `-ledger`, rồi **đối soát**: tổng dòng trong sổ bằng số `event_id` khác nhau trong `siem_multi.events` của lượt đó, không thiếu, không lạ. Kho **được phép** có vài dòng thô cùng một `event_id`: lô đã vào Kafka mà người gửi chưa nhận 200 thì được gửi lại, và INV-11 đếm theo `event_id` khác nhau. Bài ghi số dòng lặp ra, không đỏ vì nó.

| Ticket | Bài | Chạy gì | Đo | Đỏ khi |
|---|---|---|---|---|
| 02 | `TestMulti_WrongIngestCert_T21` | `ingest-2` đưa chứng chỉ của `ingest-3` | Số yêu cầu từng bản nhận | `ingest-2` nhận một yêu cầu nào đó |
| 02 | `TestMulti_NineRequestsOneConn` | Chín lô trên một kết nối, HTTP/1.1 rồi HTTP/2; máy nào chưa nhận gì thì chín lô nữa, tối đa 27 | `siem_ingest_http_requests_total` của từng bản | Một bản không tăng, hay `httptrace` thấy hơn một kết nối |
| 02 | `TestE2E_RevokeAcrossThreeIngest_INV09` | Gửi liên tục, thu token bằng `siemctl` | Gọi **thẳng** từng `ingest`, rồi qua HAProxy | Sau 10 giây còn bản nào trả 200; trước khi thu có bản nào không 200 |
| 02 | `TestE2E_KafkaStalled60s` | `cut-kafka` cả ba, 60 giây | `/readyz`, mã và giờ của mọi yêu cầu, `Retry-After`, `"kafka":"down"` | `/readyz` khác 200; yêu cầu lâu quá 15 giây; 503 thiếu `Retry-After`; nối lại 30 giây mà chưa 200 |
| 02 | `TestMulti_KillIngest` | `docker kill` một `ingest` ở 1.000 EPS, 200 yêu cầu/giây | Lô phải gửi lại, lô bỏ | Lô bỏ > 0; đối soát lệch |
| 05 | `TestDrill_LBKill` (`drill-lb-kill`) | Ba lượt: chỉ giết HAProxy; giết cả máy đang giữ địa chỉ; bật lại | Quãng không trả lời, hỏi mỗi 50 ms; ai giữ địa chỉ | Đối soát lệch; quãng quá 10 giây; bật lại mà địa chỉ nhảy thêm lần nữa; hai máy cùng giữ |
| 05 | `TestMulti_OneIngestNoKafka` | `cut-kafka 2` 60 giây | Tỉ lệ yêu cầu 503 | Tỉ lệ quá 5%; đối soát lệch. Chạy thêm với `ingest_good` không loại máy thì **phải** vượt 5% |
| 05 | `TestMulti_AllIngestNoKafka` | `cut-kafka` cả ba | Ai trả 503: thân của `ingest` hay của HAProxy | Nhận 503 của HAProxy; có máy bị loại khỏi `ingest_any` |
| 05 | `TestMulti_BadHAProxyConfig` | `lab-multi.sh check` với cấu hình sai một từ | Mã thoát | Thoát 0, hay có container được tạo |
| 06 | `TestDrill_UDPMove/replace` | Gửi 1.000 gói/giây có số thứ tự; `replace` bản giữ địa chỉ | Số thiếu trong kho | Mất > 0 (cần ticket 12; trước đó ghi số, không so) |
| 06 | `…/kill` | `docker kill` | Số thiếu, ghi ra | Quá 10.000, hay địa chỉ không chuyển trong 15 giây |
| 06 | `…/kafka` | `cut-kafka` bản giữ địa chỉ | Giờ chuyển, số thiếu | Không chuyển trong 45 giây; chuyển tới máy cũng mất Kafka |
| 06 | `…/all-kafka` | `cut-kafka` cả ba 60 giây | Số máy giữ, hỏi mỗi 0,2 giây | Quá 2 giây liền mà khác đúng một máy. Hỏi năm máy lần lượt nên một lần "không ai" lẻ loi lúc đang chuyển là bình thường |
| 06 | `…/source` | Nguồn khai 172.31.86.1/32 | `source_id` trong kho | Khác `udp-1`; thiết bị ở địa chỉ khác được nhận |
| 14 | `TestDrill_RollingIngest` (`drill-rolling-ingest`) | `loggen -no-retry -batch 5 -clients 8` 1.000 EPS, tức 200 yêu cầu/giây; `replace` ba bản, mỗi bản chờ `/readyz` 200 rồi 6 giây; ba lượt | `failed` | `failed` > 0 ở bất kỳ lượt nào; đối soát lệch |
| 14 | `TestDrill_RollingIngest_DrainAlone` | Một lượt với `LB_RETRIES=0`: HAProxy không thử lại hộ | `failed` | `failed` > 0: khoảng chờ chưa đủ |
| 14 | `TestDrill_RollingIngest_NoDrain` | Như dòng trên, khoảng chờ 0 giây | `failed` | `failed` **bằng 0**: bài không bắt được gì. Đã đo với bản chưa có khoảng chờ: 24 và 24 |

Vì sao phải tắt phần thử lại của HAProxy ở hai dòng cuối: mục 12, chỗ 1. Vì sao 200 yêu cầu/giây: ở 10 yêu cầu/giây, cùng lỗi đó chỉ làm hỏng đúng 1 yêu cầu, nên có lượt sẽ xanh nhờ may.

"Chờ 6 giây" sau khi sẵn sàng: HAProxy cần hai lần kiểm tốt, cách nhau 2 giây, mới dùng lại máy đó. Thay bản kế sớm hơn thì có lúc chỉ còn một máy.

Khoảng chờ 0 giây: bài đặt `MULTI_DRAIN_DELAY=0s`, và compose truyền thành `SIEM_SHUTDOWN_DRAIN_DELAY` (ticket 12 thêm dòng này vào ba `ingest`).

### 9.4 Đã chạy trên nguyên mẫu, 02/01/2027

Image siem-go thật, 1.000 EPS hay 1.000 gói/giây. Chi tiết ở [báo cáo đo](../nghien-cuu/2027-01-02-do-lab-nhieu-ban.md).

| Thứ | Kết quả |
|---|---|
| 30 phút, 1.800.196 dòng | 0 lô gửi lại; kho đủ từng dòng; RAM như mục 5 |
| Chín yêu cầu trên một kết nối, HTTP/1.1 và HTTP/2 | Mỗi `ingest` ba yêu cầu |
| `docker kill` một `ingest` | 0 yêu cầu lỗi; đối soát đủ |
| Một `ingest` mất Kafka 45 giây | 4 trên 754 yêu cầu nhận 503 (0,5%); đối soát đủ |
| Cả ba mất Kafka | 40 lần 503, **đều** do `ingest` trả sau 10,0 giây, có `Retry-After`; `/readyz` 200 |
| Chỉ giết HAProxy; giết cả máy | 1,97 giây; 3,02 và 3,12 giây; đối soát đủ |
| Máy cũ trở lại | Địa chỉ không nhảy thêm lần nào |
| UDP: thay êm, **chưa** có khoảng chờ; giết `ingest`; giết cả máy | Mất 646; 3.127 và 3.518; 2.879 gói |
| UDP: cả ba mất Kafka | Luôn một máy giữ |
| Thay lần lượt ba `ingest`, **chưa** có khoảng chờ, cấu hình HAProxy ở 3.5 | **0 lỗi**, ở 10, 200 và khoảng 600 yêu cầu/giây |
| Như trên, HAProxy không thử lại (`LB_RETRIES=0`) | 1 lỗi ở 10 yêu cầu/giây; 24 và 24 lỗi ở 200 yêu cầu/giây |
| Cấu hình HAProxy sai một từ | Bước kiểm thoát 1, nói đúng dòng |
| `ip_vs` sau mọi lượt | Không được nạp |

Ticket 02, mã thật của repo, một HAProxy, 02/01/2027:

| Bài | Kết quả |
|---|---|
| Chín yêu cầu trên một kết nối | Cả ba máy đều nhận, ví dụ 3, 3, 3 và 2, 5, 2 |
| Thu token, hỏi thẳng từng `ingest` | 401 sau 4,1 tới 5,0 giây |
| Cả ba mất Kafka 60 giây | 27 lần 503, đều của `ingest`, chậm nhất 10,01 giây; `/readyz` 200 suốt, nói `down` ở giây 31; nối lại 4,9 giây thì mọi lô được 200 |
| `docker kill ingest-2`, 200 yêu cầu/giây | 8.000 lô, 39.997 dòng, 0 lô gửi lại, 0 lô bỏ, kho đủ |
| `lab-multi-up` từ đầu; `lab-multi-down` | 21 tới 24 giây (image đã có trong bộ đệm); 19 giây |

**Chưa chạy:** syslog qua HAProxy với `ingest` thật (nó chưa hiểu PROXY protocol); khoảng chờ 8 giây; `loggen -no-retry`; giết `api`.

## 10. Phương án đã loại

- **Mỗi máy một container chứa cả HAProxy và keepalived:** phải có trình quản tiến trình trong image, và không giết riêng được HAProxy bằng `docker kill`.
- **keepalived chạy nhờ không gian mạng của `ingest`:** thay `ingest` là keepalived mất card mạng.
- **Chung tên dự án `siem-go-lab`:** `--remove-orphans` của lab này xoá lab kia.
- **Đặt khoá TLS bằng tệp gắn vào:** hoặc ai cũng đọc được và siem-go từ chối, hoặc uid 65532 không đọc được. `chown` thì cần sudo.
- **Thêm tên và địa chỉ vào CA của lab:** CA được giữ nguyên khi sinh lại, nên ai đã có lab phải xoá `certs/` và mọi chứng chỉ mẫu.
- **Chỉ đếm lỗi 5xx (đúng chữ của G3C-8), không đọc thân `/readyz`:** đã mô tả ở 3.5. Thêm một dòng cấu hình, nhưng bớt được vòng "loại 4 giây, dùng lại, hỏng 10 yêu cầu".
- **`/readyz` trả 503 khi mất Kafka:** trái ADR-0029: cả ba cùng nghẽn là mất cả cửa.
- **`on-marked-down shutdown-sessions` cho syslog:** đẩy được kết nối khỏi máy mất Kafka, nhưng cắt ngang cả lúc đóng êm. Yếu đi chỗ nào thì G3C-8 đã nói.
- **`track_process`, `pgrep`:** đã thử, không nhả địa chỉ; và không bắt được HAProxy treo.
- **Cắt Kafka bằng `docker network disconnect`:** mất cả PostgreSQL, và card mới có thể đổi tên. **Bằng `iptables`:** có thể kéo nhân nạp module. **Bằng `docker pause` Kafka:** đụng lab dùng chung.
- **Một container `tc netem` để mô phỏng mạng xấu:** cần module `sch_netem`; mạng thật là việc của giai đoạn 7.
- **Drill bằng script shell:** đối soát và đếm theo giờ bằng shell dài và khó đúng; `test/powercut` đã có khuôn Go.

## 11. Nợ, còn mở

- **TD-143:** `ingest` rảnh không biết Kafka chết. Máy vừa nhận địa chỉ UDP mà cũng mất Kafka phải mất thêm khoảng 30 giây mới bị phát hiện, nên địa chỉ có thể đi qua từng máy. Cách sửa là hỏi thử Kafka định kỳ; đó là đổi hành vi của `ingest`, không thuộc đợt này.
- Kết nối syslog **đang có** ở máy mất Kafka đứng chờ (đã chấp nhận ở G3C-8).
- Lab không mô phỏng được hai `lb` mất liên lạc nhau, ARP chậm của thiết bị mạng thật, và máy chết cả điện.
- RAM đo không có GeoIP, kho luật đầy đủ, dữ liệu nhiều ngày.
- Cổng quản trị không có xác thực; bản cài nhiều máy (5.2) phải quyết.
- `image-vuln` chưa quét image keepalived và HAProxy.

## 12. Cần ddevtk xem

1. **Bài "phải đỏ" của ticket 14 không đỏ nếu làm đúng chữ.** Ticket viết: đặt khoảng chờ về 0 giây thì bài phải đỏ. Đã thử với bản hôm nay, vốn chưa có khoảng chờ: 0 lỗi ở cả ba mức tải, vì HAProxy thử lại hộ mọi lần **nối** hỏng. Ở đây bài đỏ tắt phần thử lại của HAProxy (`LB_RETRIES=0`), và chạy **cả** ca có khoảng chờ với cùng cấu hình đó: ca này phải 0 lỗi. Nhờ vậy bài chứng được đúng khoảng chờ. Chặt hơn ticket, không mất gì.
2. **UDP mất khoảng 34–36 giây gói khi riêng đường Kafka hỏng**, không phải 3 giây như khi bị giết. ADR-0068 đã nhận rằng địa chỉ chỉ chuyển khi `ingest` nói Kafka "down"; con số này thì chưa ai thấy. Rút ngắn được bằng cách hạ ngưỡng 30 giây của `ingest`, nhưng ngưỡng đó dùng chung với trang sức khoẻ. Không tự đổi.
3. **`ingest` rảnh không biết Kafka chết**, nên khi cả ba mất Kafka mà không có HTTP, địa chỉ UDP đi lần lượt qua ba máy, mỗi máy khoảng 35 giây. Vẫn luôn một máy giữ, đúng ADR-0068. Muốn hết thì `ingest` phải tự hỏi Kafka định kỳ.
4. **Khác lời kế hoạch, không yếu hơn:** HAProxy và keepalived là hai container chung một không gian mạng; dự án Compose tên riêng `siem-go-multi`; địa chỉ chính không tự về `lb-1`; HAProxy đọc thêm thân `/readyz`, nên kết nối syslog **mới** cũng tránh máy mất Kafka.
