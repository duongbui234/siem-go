# Phần 1: cài đặt, vận hành, HA, giám sát, CLI, MCP

Nguồn viết tắt: [compose] install-compose · [HA] high-availability · [k8s] kubernetes · [self-run] · [spool] spool-and-etch · [monitor] monitor-self-run · [connect] nano-connect · [nanodac] · [mcp] nano-investigator · [agent] coding-agent · [deploy-ai] deploy-with-ai-agent · [feed] first-feed · [airgap] · [ludus] · [multi] self-hosting-multi-node · [support] · [index]. Dấu `*` là trang ngoài phần được giao, chỉ mở để lấp lỗ: [*models] concepts__deployment-models, [*cutover] releases__spool-cutover, [*upgrading], [*scale] concepts__scale-architecture.

**Đọc trước khi dùng số liệu:** trang [compose], [HA], [k8s] gần như chỉ mô tả bộ **ClickHouse + Vector**. Bộ **spool + etch** (v2.6+) mới là hướng chính, nhưng phần được giao **không có** hướng dẫn cài spool từ đầu trên Compose, không có bảng RAM riêng cho nó, không có HA spool trên Compose. Số nào thuộc bộ nào được ghi rõ (CH / spool).

## 1. Bảng tính năng

### 1.1 Bản Open và Self-run

| Tính năng | Chi tiết | Bản | Nguồn |
|---|---|---|---|
| Open | AGPL-3.0, miễn phí, không cần tài khoản. Nhận log, parse, tìm kiếm, luật, cảnh báo, dashboard, etch. **Chỉ một máy, chỉ Compose** | Open | [index] [compose] [*models] |
| Self-run | Thêm: vụ việc, sổ tay, pivt AI, điểm rủi ro, SSO OIDC, playbook, làm giàu tuỳ biến, HA, Kubernetes, air-gap, đẩy log cũ sang object storage (tiering) | Trả phí | [self-run] [compose] |
| Cùng bộ cài | Một `install.sh` cho cả hai; bản nào do tệp đánh dấu trong gói. Từ chối đổi bản trên bản cài sẵn | Cả hai | [compose] |
| Giấy phép trực tuyến | Ba giá trị (URL, token, mã deployment). Báo về mỗi ngày: số GB nhận theo ngày UTC và ID cài đặt ngẫu nhiên. Một giấy phép = 2 bản cài; bản thứ ba không bị chặn; bản nghỉ rơi khỏi sổ sau 7 ngày | Self-run | [self-run] |
| Khoá giấy phép | Khoá sau 14 ngày không báo về được. Khi khoá **vẫn chạy**: nhận log đẩy tới, tìm kiếm, luật theo lịch, đăng nhập quản trị cục bộ. **Dừng**: SSO, connector kéo, vụ việc, sổ tay, SOAR, AI, rủi ro, IOC. API trả 403 `LICENSE_REQUIRED` | Self-run | [self-run] |

### 1.2 Cài một máy bằng Docker Compose

| Tính năng | Chi tiết | Bản | Nguồn |
|---|---|---|---|
| Lệnh cài | Một lệnh curl. Trình cài: kiểm điều kiện → tải mã vào `~/nano` → hỏi → sinh bí mật, chia RAM, ghi `.env` 0600 → kéo ảnh, so digest → migrate CH và PG → bật → chờ API khoẻ → tạo quản trị đầu tiên → in URL, token nhận log và lệnh gửi mẫu | Cả hai | [compose] |
| Câu hỏi khi cài | Hỏi **một lần**, câu nào cũng có biến môi trường tương ứng: quản trị, URL, lược đồ, proxy, AI nội bộ, sao lưu, GB/ngày, số ngày giữ, tiering. Không có terminal thì lấy mặc định; thiếu quản trị hoặc URL thì dừng | Cả hai | [compose] |
| Thành phần (CH) | `nginx`; `nano-api`, `nano-search`, `nano-jobs`, `nano-web`; `clickhouse`; `clickhouse-migrate` (chạy một lần); `postgres`; `vector`; `dragonfly` (thật ra là Valkey, giữ tên cũ để nâng cấp tại chỗ); `connector-runner` (bật bằng profile `pull-feeds`) | Cả hai | [compose] |
| Thành phần (spool) | `nano-spool` thay CH + Keeper + Vector; `nanostore-edge` giữ nguyên cổng nhận cũ; vẫn cần PG và Valkey | Một máy: Open. Nhiều máy: Self-run | [spool] [*cutover] |
| Chia tài nguyên | Mỗi lần chạy trình cài, tính lại giới hạn CPU/RAM cho từng container từ máy thật, ghi vào **khối quản lý** ở đầu `.env`. Người dùng ghim giá trị bằng cách thêm cùng khoá **bên dưới** khối | Cả hai | [compose] |
| Khối lượng dự kiến | `NANO_PLANNED_GB_PER_DAY`, `NANO_AVG_EVENT_BYTES`, `NANO_INGEST_PATH` (`raw`/`preshaped`). Không đặt thì không đổi gì. Máy không gánh nổi: chỉ cảnh báo, nói cần mấy máy nhận | Cả hai | [compose] |
| Lược đồ | Chọn lúc cài, **không đổi được sau**: `ocsf` (mặc định), `ocsf+tenzir`, `udm` (cũ) | Cả hai | [compose] |
| HTTPS | Cài bằng HTTP trước, rồi: đặt `fullchain.pem` và `privkey.pem` (không mật khẩu) vào thư mục nginx, đổi `BASE_URL`, thêm overlay TLS vào `NANO_COMPOSE_OVERLAYS`, chạy lại trình cài. `:80` chuyển hướng sang `:443`. Gia hạn: thay hai tệp, khởi động lại nginx. **Không có ACME tự động.** Có proxy/tunnel phía trước thì bỏ qua | Cả hai | [compose] |
| Chế độ dev | URL `http://` tự bật dev mode (cookie không có `Secure`). Tài liệu cấm dùng cho production | Cả hai | [compose] |
| Chuỗi cung ứng | Mọi ảnh ghim sha256 trong một tệp khoá; lệch là **không khởi động**. Gói Self-run có chữ ký Ed25519 trên tệp checksum | Cả hai | [compose] |
| Áp thay đổi `.env` | `scripts/nano restart [dịch vụ]` (v2.0.37): chỉ khởi động lại dịch vụ ứng dụng, không đụng CH/Vector/PG; từ chối khi đang nâng cấp, sao lưu hay khôi phục; có `--dry-run` | Cả hai | [compose] |
| Tạo nguồn đầu tiên | Trình 6 bước: nguồn → thông tin → cách gửi → kết nối và token → mẫu và parser → xem lại, xuất bản. Có lưu nháp, lịch sử phiên bản parser, và câu truy vấn kiểm "đã tới chưa", "đã vào lớp OCSF nào" | Cả hai (nháp bằng pivt: Self-run) | [feed] |
| Token | Một token = một nguồn; token chưa gắn nguồn bị từ chối; `sourcetype` tự khai không đè được. Hiện một lần | Cả hai | [feed] [connect] |

### 1.3 Sao lưu, nâng cấp, lùi

| Tính năng | Chi tiết | Bản | Nguồn |
|---|---|---|---|
| Sao lưu gồm gì | PG, `.env`, bảng lookup, CA của kênh Vector native. **Không gồm sự kiện** (quá lớn); thêm bằng `--include-clickhouse-data`. IOC và làm giàu tự tải lại | Cả hai | [compose] |
| Sao lưu tự động | Hỏi lúc cài: đích (thư mục/NFS/SMB hoặc S3-compatible), giờ, số bản giữ; kiểm đích bằng ghi rồi xoá một tệp thử. Đổi sau: `backup-schedule --configure` | Cả hai | [compose] |
| Mã hoá bất đối xứng | Sao lưu tự động: máy chủ chỉ giữ khoá mã hoá và khoá ký; sao lưu tay: một khoá làm cả hai việc. **Khoá khôi phục** in ra một lần; trả lời `y` cho câu "đã chép đi nơi khác chưa" thì nó bị xoá khỏi máy, mặc định là `n`. Mất khoá = mất mọi bản sao lưu | Cả hai | [compose] |
| Khôi phục | `scripts/nano restore --key-file --from`. Khuyên thỉnh thoảng khôi phục thử sang máy khác | Cả hai | [compose] |
| Sao lưu spool | Ảnh chụp volume dữ liệu, có `--include-events`, lệnh `verify` riêng, kiểm xong mới xoá bản cũ, mặc định giữ 7 bản | Cả hai | [*cutover] |
| Nâng cấp Open | Chạy lại `./install.sh`: tự lấy bản mới nhất, migrate, khởi động lại. Không tự sao lưu (không nói) | Open | [compose] |
| Nâng cấp Self-run | `scripts/nano upgrade`: kiểm chữ ký → kiểm đăng nhập registry và **kéo trước ảnh** → sao lưu mã hoá → migrate → dựng lại dịch vụ có ảnh hoặc cấu hình đổi → gửi sự kiện thử, chờ tìm thấy → so SIEM Health trước và sau. `--dry-run`, `--resume` | Self-run | [compose] [HA] |
| Thời gian ngắt (một máy) | Cửa nhận đóng nhiều hơn một lần, tổng 5–7 phút trên máy nhỏ. Người gửi phải biết gửi lại | Self-run | [compose] |
| Migrate | Chỉ tiến. Chạy trước khi đổi dịch vụ; lỗi thì bản cũ vẫn chạy. API từ chối khởi động khi lược đồ cũ hơn mã | Cả hai | [compose] [k8s] |
| Lùi phiên bản | **Không lùi được qua một lần đổi lược đồ**, chỉ tiến tiếp. `scripts/nano rollback` chỉ trả lại cấu hình trước đó. Riêng đổi kho CH → spool có lệnh quay lui | Cả hai | [*upgrading] [HA] [*cutover] |

### 1.4 Chuyển kho CH → spool (Open và Self-run)

Quy trình đáng học: kiểm trước chỉ đọc 9 mục (mã thoát 0/1/2, có JSON) → xả bộ đệm Vector về 0 → bật spool giữ nguyên cổng → sự kiện "chim báo" → chép lịch sử **từ mới về cũ**, 24 giờ gần nhất tìm được trước → chỉ cho tắt kho cũ khi số dòng **từng ngày UTC** khớp (`decommission_verified`) → một lệnh quay lui, giữ nguyên dữ liệu spool. [spool] [*cutover]

Lý do nano nêu khi bỏ CH + Vector: ba hệ phải trông, từ điển làm giàu đã ăn 6 GiB RAM, một truy vấn rộng làm đói luật theo lịch, đổi parser phải nạp lại Vector, Parquet lạnh to gấp đôi và mất chỉ mục. [spool]

### 1.5 Cửa nhận log

| Giao thức | Cổng (Compose một máy) | Xác thực | Ghi chú |
|---|---|---|---|
| HTTP JSON/NDJSON | `/ingest` qua nginx; `:8080` thẳng | Bearer | Chữ thô phải đi HEC raw, gửi vào đây bị 400 |
| Splunk HEC | `:8088`, đủ đường `/services/collector/event` hoặc `/raw` | `Splunk <token>` | Bắt buộc có kênh (UUID), thiếu thì 400 |
| OTLP/HTTP | `/otlp/v1/{logs,traces,metrics}` | Token gắn nguồn | Trên k8s: chỉ protobuf, JSON bị 415. Spool: nhận cả JSON [*cutover] |
| OTLP thô | `:4317`, `:4318` | **Không có** | Vì vậy chỉ nghe loopback |
| Vector native | `:6000` | mTLS, mỗi người gửi một CA neo riêng | Spool không nhận cổng này và `:4317` |

Syslog tắt mặc định trên bộ CH [*models]; đường khuyên dùng là bộ gom ở biên (nano-connect). Nguồn: [compose] [feed] [k8s] [spool].

### 1.6 CLI, MCP, giám sát, hỗ trợ

| Tính năng | Chi tiết | Bản | Nguồn |
|---|---|---|---|
| **nano-connect** | Một tệp Bash (Bash 3.2+, curl), **không phải agent**: nó *sinh cấu hình* Vector. `add-source` (thiết bị syslog) sinh `vector.toml`, compose và thư mục `secrets/`; `add-agent` cho Linux (journald, tệp, unit systemd, Vector 0.59) và Windows (Event Log, Sysmon, PowerShell, Defender, script cài MSI); `add-aggregator` gom nhiều máy | Cả hai | [connect] |
| – parser và token | `--deploy-parsers` nhập và xuất bản parser từ kho; cấp mỗi nguồn một token; `rotate-token` (cấp mới rồi mới thu cũ), `revoke-token` | Cả hai | [connect] |
| – chứng minh đã tới | `connect` gửi sự kiện đánh dấu rồi chờ tìm thấy; `verify` đếm sự kiện 15 phút gần nhất và số đã vào lớp OCSF, mã thoát khác 0 nếu không có | Cả hai | [connect] |
| – giới hạn | Khoá API **không** dùng để gửi log. Cổng nghe syslog và chặng agent → bộ gom không xác thực, phải ở mạng tin cậy. HEC mặc định là HTTP trơn | Cả hai | [connect] |
| **nanodac** | CLI Node: luật là YAML phần đầu + truy vấn, để trong Git. `init`, `validate` (chạy cục bộ, không cần khoá), `test` (khớp thử trên dữ liệu thật), `diff`, `sync [--dry-run]`. Luật mới vào `staging`, người duyệt mới thăng | Không nói rõ | [nanodac] |
| – trường của luật | title, description, severity, mode, detection_mode, schedule (cron), lookback, mitre_tactics/techniques, gợi ý phân loại cho AI | | [nanodac] |
| **MCP điều tra** | `@nano-rs/investigator-mcp-server` 0.1.16, stdio, 91 công cụ: tìm, phân loại cảnh báo, điều tra, săn tìm, viết parser. Đọc luật nhưng không sửa. Chỉ ba biến môi trường. Prompt vẫn dùng tên trường cũ, chưa theo OCSF | Không nói rõ (nhiều công cụ cần tính năng Self-run) | [mcp] |
| **MCP luật** | `@nano-rs/dac-mcp-server`, tách riêng để khoá API hẹp hơn | Không nói rõ | [nanodac] [agent] |
| Khoá API | Danh sách quyền tường minh, không kế thừa vai trò, không vượt quyền chủ | Cả hai | [agent] |
| **Giám sát** | Tuỳ chọn, mặc định tắt. Prometheus + Grafana + Alertmanager bằng một profile; 5 dashboard; bộ luật cảnh báo. Grafana nghe `127.0.0.1:3030`, Prometheus `127.0.0.1:9090`. `/metrics` của api/search/jobs cần token | Cả hai | [monitor] |
| – Prometheus riêng | `metrics-edge`: proxy nhỏ mở cổng số đo trên **một** địa chỉ riêng, chỉ cho GET/HEAD `/metrics`; từ chối `0.0.0.0` | Cả hai | [monitor] |
| – tự nạp | Alertmanager gửi cảnh báo của chính nano vào cửa nhận thành sự kiện; nhịp tim 5 phút một lần để có luật "im 15 phút" | Cả hai | [monitor] |
| – thông báo ra ngoài | Alertmanager kèm theo **không gửi cho ai**; phải tự nối. Hạn chứng chỉ không được theo dõi | | [monitor] |
| SIEM Health | Trang sức khoẻ trong sản phẩm, chạy độc lập với Prometheus. Báo cáo đầu khoảng 5 phút sau khi API lên. Không thấy container | Cả hai (xuất OTLP: Self-run) | [monitor] [HA] |
| Gói hỗ trợ | `scripts/nano support-bundle [--since 3d]`: phiên bản, máy, dịch vụ, chẩn đoán CH, log có trần, **tên** khoá cấu hình. Xoá bí mật theo mẫu; không bao giờ lấy sự kiện hay kết quả tìm. Khuyên đọc lại trước khi gửi | Self-run (Open không nói) | [support] |
| Air-gap | `AIRGAP_MODE=true` tắt mọi việc nền đi ra ngoài. Parser, luật, playbook, IP, IOC vào bằng gói ký; nhập xong chỉ **hiện ra để chọn**, không tự bật | Self-run | [airgap] |

## 2. Con số và giới hạn

### 2.1 Cỡ máy, một máy (CH, Compose) [compose]

| Mỗi ngày | vCPU | RAM | Đĩa 365 ngày | Đĩa 90 ngày |
|---|---|---|---|---|
| Lab, tắt làm giàu | 2–4 | 8 GB | 40 GB+ | 40 GB+ |
| ≤ 5 GB | 4 | 16 GB | 750 GB | 200 GB |
| **10–15 GB (~150 sự kiện/giây)** | **8** | **32 GB** | **1,5 TB** | **500 GB** |
| 25–50 GB | 16 | 64 GB | 3–6 TB | 1–2 TB |
| 50–100 GB | 16–32 | 64–128 GB | 6–12 TB | 2–3 TB |
| ≥ ~1 TB | Kubernetes | | | |

- **Dưới mức này trình cài từ chối:** 2 vCPU, 8 GB RAM, 40 GB trống; 16 GB RAM nếu bật làm giàu (mặc định bật). Riêng Vector giữ ~17 GB đĩa trống. Thêm ~100 GB cho OS và Docker.
- Cần AVX2 (x86-64 từ ~2015) hoặc ARM64; Docker 24+, Compose v2, OpenSSL 3, Python 3, git.
- **Spool, một máy:** "≤ 100 GB/ngày: 4–8 vCPU, 16–32 GiB" [*scale]; chạy được từ máy 8 GiB; RSS ~750 MiB (nhận) và ~1 GiB (tìm) khi có tải trên GKE [spool]. Trang [spool] không nói điều kiện đo.
- Tính tải: `sự kiện/giây = GB/ngày × 10⁹ ÷ 86.400 ÷ byte mỗi sự kiện`; dành 2× cho giờ cao điểm, chịu đợt 3× trung bình.
- Đĩa: `GB/ngày × số ngày ÷ 5 (nén) ÷ 0,75 (chỗ cho gộp)`. Nén thường 5–10 lần.
- Máy 8 vCPU/32 GB chia: OS ~10%, CH ~16 GB và 4,4 vCPU, PG ~3,5 GB, Vector ~3,3 GB (tối thiểu 1 GiB).
- CH 2 GB chỉ chịu ~200 sự kiện/giây. Làm giàu IP cần CH ≥ 6 GB.
- Parse VRL trong Vector: đo 1.950–6.500 sự kiện/giây/nhân trên 16 parser, tính kế hoạch 1.900. OCSF làm sẵn: tính 45.000. Chi phí theo **số sự kiện**, không theo byte: 1 TB/ngày cần ~41 vCPU ở 300 byte, ~13 ở 1.000, ~7 ở 2.000.
- Bảng hiếm/mới (prevalence) làm mới 10 phút; 30 phút từ ~1 TB/ngày; 60 phút từ ~10 TB/ngày.

### 2.2 Mặc định khác

| Thứ | Giá trị | Nguồn |
|---|---|---|
| Giữ sự kiện | CH 365 ngày; spool chuyển tại chỗ **90 ngày** | [compose] [spool] |
| Đăng nhập | 100 lần/IP/5 phút; 10 lần/tài khoản/10 phút (kể cả lần đúng) → 429 kèm `Retry-After` ≤ 300 giây; 5 lần sai một tài khoản → trễ tới 30 giây | [HA] [k8s] |
| Token mới có hiệu lực | ~10 giây; API trả `active_within_secs`, 401 kèm gợi ý thử lại | [HA] |
| Giám sát | Prometheus 512M/0,5 CPU, giữ 15 ngày hoặc 4 GB; Grafana 256M; Alertmanager 64M; dành trước 1.024 MiB; máy riêng 2 vCPU/4 GB/50 GB | [monitor] |
| Cảnh báo hạ tầng | Nhận mà không ghi 10 phút; đệm đĩa > 80%; đĩa > 85% / 92% | [monitor] |
| Hết giờ | LB tới app 310 giây (cho tìm kiếm dài) | [HA] |

### 2.3 Cỡ máy HA (CH, Compose, Self-run) [HA]

- **Ba máy, ~12,5 GB/ngày:** mỗi máy 8 vCPU/32 GB; `nano-1` đĩa 250 GB, hai máy kho 1,5 TB (năm) hoặc 500 GB (90 ngày); cộng LB 2 vCPU/2 GB. Trên máy kho, CH được ~22 GB và ~6 vCPU.
- 100–500 GB/ngày: 2 kho 16 vCPU/64 GB + ≥ 2 máy nhận 8 vCPU/32 GB. ~1 TB: thêm 3 Keeper riêng, NVMe. Vài TB: ≥ 2 shard.
- Không điểm chết đơn: tối thiểu **4 VM** [deploy-ai]; cụm thử của họ là 7 máy.
- Trên ~5.300 sự kiện/giây là **ngoại suy**, chưa thử tải [deploy-ai].
- k8s HA ~12,5 GB/ngày: 6 node 8 vCPU/32 GB, 2 node mỗi vùng, PG quản lý. Preset: small ≤ 10 GB, standard 50–100 GB, large ~1 TB, xlarge ~10 TB [k8s].

## 3. HA hoạt động thế nào, và khi hỏng

### 3.1 Kiến trúc

Năm vai trò: `app` (UI, API, tìm, jobs), `postgres`, `clickhouse`, `keeper`, `ingest`. Ba máy: `nano-1` = app + postgres + keeper; `nano-2`, `nano-3` = clickhouse + keeper + ingest, mỗi máy một bản sao **đầy đủ**. Bản sao tăng độ sẵn sàng, không tăng sức chứa. Hai tên miền: một cho người dùng, một cho người gửi; tên app trả 404 cho đường nhận log. LB bỏ `X-Forwarded-For` của khách rồi tự đặt.

### 3.2 Cái gì chết thì sao

| Hỏng | Ảnh hưởng | Số đo |
|---|---|---|
| Một máy kho (`nano-2/3`) | Không thấy gì. Nhận và tìm trên máy kia; máy cũ về tự chép bù | LB bỏ sau ~9–10 s; vào lại 15–18 s. Đo ở 141 sự kiện/giây: không mất, không trùng |
| **`nano-1`** | UI, tìm, cảnh báo dừng; **cửa nhận cũng dừng sau ~15 s** (503), vì nút nhận lấy cấu hình và kiểm sức khoẻ qua app | Về: UI ~6 s, nhận 15–22 s |
| Hai máy bất kỳ | Mất đa số Keeper: CH chỉ đọc; log nằm ở đệm đĩa, đầy thì 429 | Tới khi có một máy về |
| Một trong ≥ 2 máy app | Không dừng; LB dò `/readyz` | ~5 s |
| PG chính (3 máy PG) | Ghi, đăng nhập **và tìm kiếm** lỗi 500/503, nhận HEC/HTTP vẫn chạy | 20–24 s đo được; chuyển có kế hoạch vài giây |
| Cache (Valkey + Sentinel) | Chuyển theo PG | ~10 s |
| Một HAProxy | IP nổi ~3 s; DNS 1–2 phút (chưa đo); một LB: ngừng ở biên | |
| k8s: PG quản lý chuyển | HEC không lỗi; API/đăng nhập đứng hoặc lỗi 10–30 s (EKS: đăng nhập không lỗi); OTLP lỗi 16–48 s | Mỗi đám mây một lần thử |

**200 nghĩa là gì (Vector):** đã ghi đệm đĩa của nút nhận; từ v2.0.15 mới fsync trước khi trả. Trước đó fsync mỗi 500 ms, nên mất điện có thể mất sự kiện đã báo 200. Bản nằm trên **một** máy: máy đó cháy đĩa trước khi đẩy sang kho thì mất (suy luận; tài liệu chỉ hứa "sống qua mất điện, reset").

**Giao ít nhất một lần:** kho chết giữa lần ghi thì lô được ghi lại. Một lần thử: 10/150 sự kiện bị lưu hai lần. Hai bản cùng `metadata.uid`; **không có gì báo hay dọn**, số đếm và luật phút đó có thể cao hơn. [k8s]

**PostgreSQL HA:** Patroni + etcd, ghi đồng bộ sang một bản phụ (mất một vòng mạng mỗi lần ghi); `ttl` 20 giây là thấp nhất. PG đầu tiên trở về với đĩa trống thì **từ chối tự tạo CSDL mới**, phải nhận lại từ máy còn dữ liệu.

### 3.3 Giới hạn của HA Compose

- Chọn số shard và bản sao **trước khi cài**; chưa thêm được khi đang chạy. Đúng 3 Keeper. Một máy sang nhiều máy không làm tại chỗ được: sao lưu, cài mới, khôi phục.
- `.env` chép tay giữa các máy sau mỗi lần đổi, tự so sha256.
- Thu hồi chứng chỉ người gửi **không có hiệu lực** trên nút nhận tới khi chép `.env` và khởi động lại Vector.
- Đổi parser làm nạp lại Vector: v2.0.13 mọi nút cùng nạp, nhận đứng 10–15 giây; từ v2.0.15 lần lượt từng nút, 6 giây mỗi chặng chờ.
- Sao lưu dừng việc nền (~86 giây, cụm 7 máy); luật chạy bù sau. Nhận và tìm không dừng.
- Bản cài một máy: tài liệu nói thẳng là không HA.

### 3.4 Lỗi đã gặp, đáng học

| Chuyện xảy ra | Bài học cho siem-go |
|---|---|
| Đĩa dữ liệu không mount sau reset cứng; Docker chạy "khoẻ" trên thư mục trống ở đĩa gốc [HA] | Kho phải có tệp nhận dạng; thư mục trống mà lẽ ra có dữ liệu thì từ chối khởi động |
| Cổng Docker mở **vượt qua UFW**: PG, Valkey lộ ra mạng dù bật tường lửa [compose] [HA] | Compose chỉ publish cổng cần, mặc định `127.0.0.1` |
| Hook rút máy khỏi LB "thành công" mà không làm gì (`socat` nhận stdin rỗng, thoát 0) [HA] | Mọi thao tác đổi trạng thái phải đọc lại và xác nhận |
| nginx giữ IP container cũ sau reboot; máy app bị coi là chết, SIEM Health không thấy [HA] | Phân giải tên lúc gọi; kiểm sức khoẻ theo đường thật giữa các thành phần |
| Nâng cấp đổi ảnh nhưng quên dựng lại cấu hình, bản sửa không tới nơi [HA] | Phiên bản cấu hình đi cùng phiên bản mã |
| Kiểm trước báo đỏ sai, khoá mọi lần nâng cấp [HA] | Test chính bộ kiểm trước trên bản cũ thật |
| Xoá `~/nano` rồi cài lại: mật khẩu mới, volume cũ, CSDL từ chối [compose] | Trình cài phát hiện volume còn mà `.env` mất, và nói rõ |
| Chạy `docker compose up` trần làm rơi overlay HTTPS [compose] | Một tệp compose, tuỳ chọn bằng profile |
| Mất `ENCRYPTION_KEY` là mất mọi bí mật đã lưu [compose] | Sao lưu phải kèm khoá, và nhắc rõ |

## 4. Tài liệu khác báo cáo cũ, hoặc tự mâu thuẫn

**Khác hoặc thêm so với báo cáo 22/12:**

1. Báo cáo nói spool là hướng chính, có tệp compose riêng cho spool. Tài liệu xác nhận hướng đó, nhưng `curl | bash` theo [compose] vẫn dựng **ClickHouse + Vector**; spool chỉ được mô tả qua đường **chuyển tại chỗ**. [*models] còn viết "mọi bản cài" chạy Vector + CH.
2. Báo cáo: nút nhận spool giữ bản sao token trên đĩa nên sống qua lúc API chết. Tài liệu HA của bộ Vector cho thấy điều ngược lại: app chết thì cửa nhận dừng sau 15 giây. Spool nhiều máy: phần này không nói.
3. Báo cáo: parser mới thì parse lại 20 phút gần nhất. [feed] nói parser mới **chỉ áp cho sự kiện mới**. Có lẽ khác nhau giữa CH và spool; tài liệu không giải thích.
4. Báo cáo: khoá theo cặp (tài khoản, IP) để kẻ lạ không khoá được người thật. [k8s] có thêm trần 10 lần mỗi tài khoản trong 10 phút, tính cả lần đúng; không nói trần này có xét IP không.
5. Báo cáo chưa có: quy trình nâng cấp và lùi, cách sao lưu, giám sát, `nano-connect`, `nanodac`, MCP.

**Tài liệu tự mâu thuẫn:**

| Chỗ | Mâu thuẫn |
|---|---|
| Cài mới bằng spool | [spool] bảo cài mới chạy spool "từ ngày đầu" theo [compose]; [compose] không có bước nào cho spool |
| Đĩa mỗi máy kho | [HA] có hai công thức: ÷5 × 1,15 ÷ 0,7 và ÷10. 12,5 GB × 365 ngày ra ~1,5 TB so với ~456 GB |
| Cửa nhận riêng trên Compose | [connect] [feed]: "sắp có"; [HA] đã có |
| HEC | Compose không phục vụ `/services/collector` trần; [feed] ghi đường đó cho k8s. [k8s]: ack bật; [connect]: bộ nhận từ chối kiểm ack của Vector |
| Nạp lại parser | [HA] mục hạn chế: mọi nút không sẵn sàng ~30 giây; mục nút nhận: đã sửa ở v2.0.15 |
| Thêm shard/bản sao | [k8s]: thêm sau được; [HA] Compose: không |
| Phiên bản OCSF | [index] [spool] 1.10.0; [nanodac] [mcp] [airgap] 1.9 |
| Giới hạn đăng nhập | [k8s] có trần 10 lần/tài khoản/10 phút; [HA] không nhắc |

**Tài liệu không nói:** RAM/CPU từng thành phần của bộ spool trên Compose; thời gian ngắt khi nâng cấp spool; nâng cấp Open có tự sao lưu không; tiering của spool có ở bản Open không; thời gian khôi phục; mức mất dữ liệu khi mất hẳn đĩa máy duy nhất.

## 5. Cho siem-go

**Nên lấy (rẻ, hợp một máy):**

1. **Cài một lệnh, chạy lại được:** kiểm điều kiện → sinh bí mật → migrate → bật → tạo quản trị → **gửi sự kiện thử và chờ tìm thấy** → in URL, token, lệnh mẫu. Bản Go làm được bằng một lệnh con, không cần script lớn.
2. **`check`/`--dry-run` in bảng PASS/WARN/FAIL**, dùng chung cho cài, nâng cấp và chẩn đoán.
3. **Tự chia RAM/CPU từ máy**, in ra đã chọn gì, cho ghim đè. Từ chối máy quá nhỏ thay vì chạy rồi chết.
4. **Nâng cấp có thứ tự:** kéo ảnh trước → sao lưu → migrate chỉ tiến → đổi dịch vụ → kiểm bằng sự kiện thử. Mã từ chối chạy trên lược đồ cũ hơn. Ghi rõ "không lùi qua migrate, muốn lùi thì khôi phục".
5. **Sao lưu:** mặc định PG + cấu hình + khoá + lookup; sự kiện là tuỳ chọn; mã hoá bằng khoá công khai; có lệnh kiểm; kiểm xong mới xoá bản cũ.
6. **Lệnh kiểm nguồn** kiểu `connect`/`verify`: đã tới chưa, bao nhiêu phần trăm vào đúng lớp OCSF. `siemctl` là chỗ hợp.
7. **Luật dạng tệp:** `validate` cục bộ, `test` trên dữ liệu thật, `diff`, `sync`, luật mới vào `staging`.
8. **Sinh cấu hình bộ gom** cho Vector/Fluent Bit thay vì tự viết agent.
9. **Số đo có token**, vài luật cảnh báo cốt lõi: nhận mà không ghi, đệm đầy, đĩa 85/92%, mất nhịp tim.
10. Token gắn nguồn, 401 kèm gợi ý khi token vừa tạo.
11. **Tính cỡ theo sự kiện/giây**, không theo GB.

**Nên làm tốt hơn nano:** cửa nhận không phụ thuộc app/PG (giữ token và parser trên đĩa); HTTPS ngay lúc cài (tự ký hoặc ACME); xoá trùng theo ID sự kiện thay vì để số đếm lệch; đổi parser không ngừng nhận.

**Không đáng làm khi chạy một máy cho một người:** giấy phép, báo về, registry riêng, gói air-gap; Helm và ba đám mây; hook LB, keepalived, Patroni/etcd/Sentinel; CA neo cho từng người gửi; cổng hỗ trợ khách hàng; MCP 91 công cụ (nếu cần thì vài công cụ chỉ đọc).

**Lưu ý phạm vi:** `CLAUDE.md` của siem-go vẫn ghi đích có HA và Kafka là điểm bền. Nếu giữ đích đó, mục 3 cho chuẩn so sánh: máy kho chết không ai thấy, PG chuyển ~20–25 giây, và lỗ hổng lớn nhất của bố cục ba máy là `nano-1` chết kéo cả cửa nhận dừng. Kafka chỉ lo phần kho chết; muốn cửa nhận sống khi app chết thì nó vẫn phải tự giữ token và parser.

## 6. Đã đọc gì

**Đọc đủ:** index, support, và các trang getting-started: install-compose, high-availability, kubernetes, self-run, spool-and-etch, monitor-self-run, nano-connect, nanodac, nano-investigator, coding-agent, deploy-with-ai-agent, first-feed, air-gapped, ludus-lab, self-hosting-multi-node. Lệnh đám mây, script tường lửa và HAProxy không ghi lại.

**Ngoài phần cài đặt:** đọc đủ concepts__deployment-models, releases__spool-cutover; chỉ tra vài dòng ở releases__upgrading, concepts__scale-architecture.

[ludus]: lab CH không làm giàu chạy trong 8 GB RAM, có làm giàu cần ~10 GB (thấp hơn mức 16 GB ở [compose]).
