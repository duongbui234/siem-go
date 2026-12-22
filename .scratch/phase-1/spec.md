# Phase 1: Lát cắt mỏng

Status: ready-for-agent
Loại: feature
Khu vực: ingest, normalize, storage, detection, alertcase, ops

**22/12/2026, Claude (đề xuất, chờ ddevtk):** đổi `Status` thành `wontfix`, thay bởi [lát cắt 1](../lat-cat-1/spec.md). Ticket 01–07 và 09 đã xong, mã của chúng được giữ, sửa hoặc gỡ theo LLD 01 mục 15.

**Tiêu chí thoát** (`docs/plan.md` mục 4, kế hoạch triển khai mục 3 và 6):

1. Kịch bản `ssh-bruteforce` của `loggen` (seed 42), gửi qua syslog TLS có chứng chỉ client, sinh **đúng 1 cảnh báo** đọc được qua `GET /v1/alerts`.
2. Số Ack của Ingest Gateway bằng số `event_id` khác nhau trong kho (F-04), theo tenant và giờ.
3. E2E chạy trong CI dưới 10 phút, xanh 10 lần liên tiếp.
4. Ba ca diễn tập Phase 1 có kết quả trong `docs/dien-tap/phase-1.md`, cả ba đạt 1 và 2.
5. Không còn nợ Đỏ của Phase 1; nợ mới (TD-03, TD-04, TD-05, TD-09) đã vào sổ.

Nguồn quyết định: kế hoạch triển khai mục 6 (bản 0.2), HLD 0.2 (Đã duyệt), phần Phase 1 đã duyệt của 06-1, 06-4, 06-5, 06-6, 06-7, 06-10, vòng duyệt ticket 05 Phase 0 (Q1–Q12), và phần chốt seam ngày 12/12/2026 (ghi ở Testing Decisions).

## Problem Statement

Sau Phase 0, mini-siem có thiết kế đã duyệt, CI và lab, nhưng chưa có dòng mã sản phẩm nào: chỉ có `loggen` từ thời dự án học. Mọi quyết định khó trong thiết kế vẫn mới nằm trên giấy:

- Ack chỉ sau khi Kafka xác nhận, commit offset chỉ sau khi INSERT đủ quorum.
- Tenant lấy từ chứng chỉ chứ không từ nội dung log.
- Định danh tất định để bản phát lại không thành bản trùng.
- Watermark thay `safety_lag`.
- Row policy theo phiên.

Chưa có gì chứng minh các mảnh này khớp nhau khi chạy thật. Một lỗi ở chỗ nối giữa hai dịch vụ có thể chỉ lộ ra ở Phase 5 hay 6, khi sửa đã đắt: sai tenant, mất dữ liệu sau Ack, một cuộc tấn công thành ba cảnh báo.

ddevtk cần thấy một sự kiện thật đi hết đường từ nguồn tới cảnh báo, qua đúng các biên tin cậy và đúng các tài khoản của thiết kế, trên một node. Khung chung (cấu hình, log có che, metric, tắt êm, định danh, `tenant.ID`) cũng phải có ngay từ đầu, để mọi target về sau dựng trên nó thay vì mỗi target tự làm một kiểu.

## Solution

Sau Phase 1, ddevtk có bản v0.1.0. Một binary `mini-siem` có năm target: Ingest Gateway, Normalizer, Event Sink, Detection Scheduler, Alert & Case. Chạy được từng target một hoặc `-target=all`. Một lệnh trên lab cho thấy đường đi đầy đủ:

- `loggen` gửi syslog RFC 5424 qua TLS có chứng chỉ client tới Ingest Gateway.
- Gateway gắn tenant theo vân tay chứng chỉ (Registry YAML), produce vào `ingest.raw` với `acks=all`.
- Normalizer parse dòng `sshd` thành OCSF Authentication, hỏng thì thành Base Event, produce `events.norm`.
- Event Sink ghi ClickHouse bằng tài khoản `siem_sink`, commit offset sau khi ghi, công bố watermark.
- Detection Scheduler chạy luật SSH brute force theo cửa sổ watermark, qua `Emitter` produce `signals` và `alert`.
- Alert & Case upsert cảnh báo vào PostgreSQL. Analyst (ở Phase 1 là ddevtk với token tĩnh) đọc qua `GET /v1/alerts`.

E2E trong CI chứng minh mỗi lần push:

- Đúng 1 cảnh báo cho một đợt brute force.
- Không mất dữ liệu sau Ack.
- Bản phát lại không làm tăng `hit_count`.
- Nội dung log không lọt ra log, metric, span.

Dashboard Grafana v0 cho thấy đường ống đang chạy. Tuần cuối là diễn tập ba ca hỏng.

## User Stories

**Nguồn log và người vận hành nguồn**

1. Là người vận hành nguồn log, tôi muốn `loggen` gửi syslog qua TLS có chứng chỉ client với octet-counting, để thử đường nhận log thật thay vì chỉ in ra màn hình.
2. Là người vận hành nguồn, tôi muốn chỉ định chứng chỉ, khoá, CA và địa chỉ bằng cờ, để cùng một `loggen` gửi tới `openssl s_server`, tới gateway ở lab hay trong CI.
3. Là người viết test, tôi muốn `loggen` với cùng seed sinh cùng chuỗi bản ghi và cùng ground truth dù gửi qua mạng hay ra tệp, để E2E tái lập được.
4. Là người vận hành nguồn, tôi muốn kết nối bằng chứng chỉ lạ, hết hạn hoặc không do CA ingest ký bị từ chối ở bước bắt tay, để không ai giả danh nguồn của tenant khác.

**Ingest Gateway**

5. Là tenant, tôi muốn sự kiện của mình luôn mang tenant lấy từ chứng chỉ đã xác minh, kể cả khi nội dung log ghi tenant khác, để không ai đẩy log vào tenant của tôi (ADR-0003, T-01).
6. Là người vận hành nguồn, tôi muốn gateway nhận cả octet-counting lẫn LF, để nguồn nào cũng gửi được.
7. Là người vận hành nguồn, tôi muốn bản ghi quá giới hạn kích thước bị cắt và gắn cờ chứ không bị bỏ, để không mất dấu vết của một bản ghi bất thường.
8. Là người vận hành nền tảng, tôi muốn gateway chỉ Ack (hoặc đếm là đã nhận) sau khi Kafka xác nhận với `acks=all`, để "đã nhận" nghĩa là đã bền.
9. Là người vận hành nền tảng, tôi muốn khi Kafka không ghi được thì gateway ngừng đọc socket (backpressure TCP) thay vì đệm vô hạn hay bỏ bản ghi, để nguồn tự chậm lại.
10. Là người vận hành nền tảng, tôi muốn gateway đếm bản ghi đã nhận theo (tenant, giờ), để đối chiếu với số dòng trong kho (F-04).
11. Là người vận hành nền tảng, tôi muốn danh sách tenant, nguồn và vân tay chứng chỉ đọc từ tệp YAML ở Phase 1, sau interface `Resolver` mà Phase 2 thay bằng PostgreSQL, để lát cắt chạy được mà không cần Registry đầy đủ (TD-01).
12. Là người vận hành nền tảng, tôi muốn mỗi bản ghi có `received_at`, `ingest_attempt_id` và `event_id` theo đúng công thức của kênh ngay ở gateway, để mọi khâu sau nói về cùng một sự kiện.

**Normalizer**

13. Là analyst, tôi muốn dòng `sshd` thành OCSF Authentication có `user_name`, `src_ip`, `status_id`, để luật và tra cứu dùng trường chuẩn.
14. Là analyst, tôi muốn bản ghi không parse được vẫn vào kho dưới dạng Base Event có `siem.parse_error` và `raw_data`, để không có bản ghi nào biến mất vì parser kém.
15. Là người vận hành nền tảng, tôi muốn parser panic thì bản ghi vào DLQ với `stage = "normalize-panic"` chứ không làm sập tiến trình, để một dòng độc không chặn cả partition.
16. Là người vận hành nền tảng, tôi muốn Normalizer chỉ commit offset tới bản ghi cuối đã được Kafka xác nhận ở `events.norm`, để sập giữa lô không mất sự kiện.
17. Là người vận hành nền tảng, tôi muốn Normalizer giữ thứ tự theo partition và dùng cùng khoá `tenant_id|source_id`, để parser đa dòng về sau vẫn đúng.
18. Là tenant, tôi muốn thời gian lưu và lớp lưu trữ của sự kiện tính từ cấu hình tenant, để dữ liệu hết hạn đúng gói tôi mua.
19. Là analyst, tôi muốn sự kiện có thời gian nằm ngoài khoảng hợp lý được gắn cờ `time_suspect`, để không tin nhầm đồng hồ sai của nguồn.

**Event Sink và kho**

20. Là người vận hành nền tảng, tôi muốn Event Sink ghi thẳng `events_raw_local` bằng tài khoản `siem_sink` với settings profile ghi tường minh, để nâng ClickHouse không âm thầm đổi ngữ nghĩa ghi.
21. Là người vận hành nền tảng, tôi muốn Event Sink commit offset chỉ sau khi INSERT thành công, và INSERT lại cùng lô sau khi sập thì không sinh bản trùng (token theo dải offset), để có ít nhất một lần mà không trùng trong kho.
22. Là người vận hành nền tảng, tôi muốn lô có bản ghi hỏng được chia đôi để tìm đúng bản hỏng, bản hỏng vào DLQ kèm toạ độ, phần còn lại vẫn ghi, để một bản ghi hỏng không chặn cả lô (KT-03).
23. Là Detection Scheduler, tôi muốn Event Sink công bố watermark, tức mốc bắt đầu của INSERT cũ nhất còn chạy, để tôi biết đến đâu thì dữ liệu đã đủ.
24. Là người vận hành nền tảng, tôi muốn migration ClickHouse tạo bảng, tài khoản, settings profile và row policy đúng 06-1 mục 6.2 và 6.4 (bản một node), kèm cấu hình máy chủ mục 6.1, để quyền và cách ly được kiểm ngay từ lát cắt đầu.
25. Là người viết mã, tôi muốn mọi truy vấn ClickHouse đi qua `chquery`, gói bắt buộc `tenant.ID`, và CI đỏ khi gói khác import driver ClickHouse, để không ai quên điều kiện tenant (F-01, F-02).
26. Là tenant, tôi muốn tài khoản đọc chỉ thấy tenant đặt trong phiên, quên đặt thì thấy 0 dòng, để lỗi lập trình không thành lộ dữ liệu.

**Detection Scheduler**

27. Là analyst, tôi muốn luật SSH brute force (từ 5 lần thất bại cùng `src_ip` trong 5 phút, nhìn lùi 1 giờ) chạy theo lịch trên dữ liệu đã đủ, để không cảnh báo sót hay báo trên dữ liệu thiếu.
28. Là người vận hành nền tảng, tôi muốn việc phát hiện được nhận bằng thuê có hạn với `SKIP LOCKED` trên `detection.schedule`, để chạy nhiều bản mà không chạy trùng.
29. Là người vận hành nền tảng, tôi muốn cửa sổ chạy là `[checkpoint, min(W − 5 s, from + max_window))`, và W đứng yên quá ngưỡng thì ghi khoảng trống `watermark_stalled`, để biết khi nào phát hiện đang chờ kho.
30. Là analyst, tôi muốn một đợt brute force cắt qua ranh giới cửa sổ vẫn chỉ ra 1 cảnh báo (nén theo `detection.throttle_state`), để không bị ngập cảnh báo trùng.
31. Là người vận hành nền tảng, tôi muốn checkpoint, trạng thái nén và nhả thuê lưu trong một giao dịch sau khi produce đã được xác nhận, để sập giữa chừng thì chạy lại cùng cửa sổ và sinh lại cùng `signal_id`.
32. Là người viết mã, tôi muốn mọi đường ra từ "luật đã khớp" tới Kafka đi qua `Emitter` duy nhất, produce `signals` và (chế độ `alert`) `alert`, để Phase 5 thêm Matcher, luật rủi ro mà không sửa đường ra.
33. Là tenant, tôi muốn tín hiệu và cảnh báo lấy tenant từ việc đã nhận (`tenant.FromJob`), không từ dòng kết quả truy vấn, và dòng lệch tenant bị bỏ, để kết quả luật không bao giờ là nguồn của tenant (T-20).

**Alert & Case**

34. Là analyst, tôi muốn cùng `alert_id` với ba `signal_id` khác nhau cho 1 dòng `hit_count = 3`, còn cùng `signal_id` gửi lại ba lần cho `hit_count = 1`, để số lần khớp phản ánh sự thật chứ không phản ánh số lần phát lại (KT-09).
35. Là analyst, tôi muốn đọc cảnh báo của tenant qua `GET /v1/alerts` theo trang, mới nhất trước, có `risk_score`, `mitre_tactics`, số lần khớp, để thấy kết quả của lát cắt mà chưa cần console.
36. Là người vận hành nền tảng, tôi muốn API cảnh báo ở Phase 1 dùng token tĩnh gắn với một tenant, ghi rõ là nợ (TD-04), để lát cắt có API mà không chờ IAM.
37. Là tenant, tôi muốn mọi truy vấn PostgreSQL trên bảng có `tenant_id` luôn có điều kiện tenant, và role dịch vụ chỉ có quyền trên schema của mình (ADR-0010), để không đọc chéo.

**Khung chung**

38. Là người viết mã, tôi muốn một binary với registry target, `-target=all` và từng target riêng (ADR-0005), để triển khai một máy hay nhiều máy cùng một bản build.
39. Là người vận hành nền tảng, tôi muốn cấu hình đọc một lần từ `SIEM_*` rồi tệp, kiểm hợp lệ trước khi mở cổng, để cấu hình sai thì dừng sớm với thông báo rõ.
40. Là người vận hành nền tảng, tôi muốn mỗi target có `/healthz`, `/readyz`, `/metrics`, và khi SIGTERM thì `/readyz` trả 503, làm xong việc dở theo đúng ngữ nghĩa Ack và commit, rồi thoát trong hạn, để cập nhật không mất dữ liệu.
41. Là người vận hành nền tảng, tôi muốn log là slog JSON, các kiểu `RawLine`, `Secret` tự che khi ghi log, để nội dung log của tenant và bí mật không lọt ra log ở mức INFO (T-17).
42. Là người viết mã, tôi muốn `event_id`, `signal_id`, `alert_id` có fixture trong test và người duyệt tính lại được bằng `sha256sum`, để công thức không âm thầm đổi.
43. Là người viết mã, tôi muốn `tenant.ID` chỉ tạo được từ danh tính đã xác minh, để chuyển kiểu từ chuỗi tuỳ ý bị linter chặn.
44. Là người viết mã, tôi muốn protobuf cho `ingest`, `event`, `alert`, `signal`, `dlq` sinh mã vào `gen/`, CI kiểm sinh lại không có diff và `buf breaking` đỏ khi đổi số trường, để hợp đồng trên bus không vỡ (F-08).

**Vận hành, kiểm chứng, diễn tập**

45. Là người vận hành nền tảng, tôi muốn dashboard Grafana v0 (EPS, lag theo consumer group, parse lỗi, cảnh báo, độ trễ Ack) nạp tự động vào lab, để thấy đường ống sống hay chết.
46. Là ddevtk, tôi muốn E2E Compose một node chạy trong CI mỗi push: `loggen` seed 42 → đúng 1 cảnh báo, F-04 khớp, dưới 10 phút, để mỗi commit chứng minh lát cắt còn nguyên (KT-01).
47. Là ddevtk, tôi muốn test T-17 chạy cả đường ống `-target=all`, gửi chuỗi đánh dấu và token giả, rồi quét log, metric, span không thấy chúng, để chống lộ nội dung log được kiểm bằng máy (F-11, KT-15).
48. Là ddevtk, tôi muốn diễn tập ba ca: kill Normalizer giữa lô, kill Event Sink sau INSERT trước commit, ClickHouse dừng 5 phút khi `loggen` đang gửi. Cả ba vẫn đúng 1 cảnh báo và F-04 khớp, để niềm tin "không mất sau Ack" dựa trên phép thử chứ không dựa trên thiết kế.
49. Là ddevtk, tôi muốn số đo thật của E2E trên runner sạch (thời gian dựng lab, thời gian chạy), để thay số "máy sạch" mà Phase 0 không đo được.
50. Là ddevtk, tôi muốn F-10 kiểm thêm: container trong DSL khớp danh sách target đăng ký, để sơ đồ không lệch mã.

## Implementation Decisions

**Khung và module**

- Một binary `mini-siem`, registry target trong `internal/app` (ADR-0005). Target Phase 1: `ingest-gateway`, `normalizer`, `event-sink`, `detection-scheduler`, `alert-case` (tên lấy theo thuộc tính `target` trong `workspace.dsl`; gói Go vẫn là `internal/alertcase`). Không có `cmd/` riêng cho từng dịch vụ (06-4, 06-5 đã sửa theo).
- Khung chung (việc 1.2), mỗi phần một gói sâu, giao diện nhỏ:
  - `tenant`: kiểu `tenant.ID` và các hàm tạo từ danh tính.
  - `platform`: cấu hình koanf, slog với kiểu che, metric Prometheus, cổng quản trị, vòng đời và tắt êm.
  - `kafkax`: franz-go, produce chờ xác nhận, commit theo offset đã xử lý.
  - Kết nối pgx.
  - `ids`: `event_id`, `signal_id`, `alert_id`.
- Định danh:
  - `event_id` và `signal_id` là 16 byte đầu SHA-256, `FixedString(16)` ở ClickHouse, `bytea` 16 byte ở PostgreSQL.
  - `alert_id` là hex 64 ký tự.
  - Fixture theo 06-1 mục 3.1 và 06-10 mục 2.4.
- Protobuf (việc 1.3) theo 06-1 mục 4 và 06-10 mục 3.1:
  - `go_package` dưới `github.com/duongbui234/mini-siem/gen/siem/...`.
  - `buf lint` STANDARD, `buf breaking` so với `main`.
  - Mã sinh được commit; CI kiểm sinh lại không có diff.

**Luồng và hợp đồng** (tên topic theo HLD mục 9)

- Gateway → `ingest.raw` (khoá `tenant_id|source_id`, `RawRecord`) → Normalizer → `events.norm` (`NormalizedEvent`) → Event Sink → ClickHouse.
- Normalizer → `ingest.raw.dlq`, Event Sink → `events.norm.dlq` (`DeadLetter`).
- Event Sink → `sink.watermark` (khoá `sink_instance_id`).
- Detection Scheduler → `signals` (khoá `tenant_id|entity_key`) và `alert` (khoá `tenant_id`) → Alert & Case.
- Phase 1 chỉ có kênh syslog TLS và mTLS, framing octet-counting và LF. Không có RELP, HTTP, UDP, token ingest.
- Registry YAML theo 06-4 mục 5.1 sau interface `Resolver` (TD-01). Vân tay chứng chỉ do `make lab-certs` in ra.
- `loggen` vẫn gắn tenant trong STRUCTURED-DATA (TD-02). Gateway bỏ qua giá trị đó và lấy tenant từ chứng chỉ. E2E dùng một chứng chỉ cho mỗi tenant.

**Kho**

- Migration ClickHouse (việc 1.6) theo 06-1 mục 6.1, 6.2, 6.4, bản một node:
  - Cụm `siem` một shard, `MergeTree` có `non_replicated_deduplication_window`.
  - `events_raw_local` (Null) → MV → `events_local` → `Distributed` `siem.events`.
  - Năm tài khoản: `siem_sink`, `siem_search`, `siem_detect`, `siem_archive`, `siem_monitor`. Profile `siem_reader` có `readonly = 2`, profile `siem_sink` có các setting ghi `CONST`.
  - Row policy theo `SQL_siem_tenants`.
  - Cấu hình máy chủ `access_control_improvements.users_without_row_policies_can_read_rows = false` là bắt buộc. Lab hiện thiếu cấu hình này, và người dùng không có policy vẫn đọc hết (thử 12/12/2026).
  - Bảng `pipeline_counts` để Phase 2. Phase 1 đếm F-04 bằng `uniqExact(event_id)` trực tiếp.
- Migration PostgreSQL theo ADR-0010: database `siem`, Phase 1 có schema `detection` và `alertcase`, role `svc_detection`, `svc_alertcase`, migration chạy bằng `siem_migrate`. Công cụ `goose` **(tạm)**.
- `chquery` là cửa duy nhất tới ClickHouse:
  - Hàm đọc nhận `tenant.ID` sau `ctx` và tự đặt `SQL_siem_tenants`.
  - SQL chỉ dùng tham số `{name:Type}`.
  - depguard bật F-01 (ranh giới gói), F-02 (chỉ `chquery` import driver ClickHouse).

**Event Sink** (06-5 mục 3)

- Gom lô theo partition, tới 50 nghìn dòng hoặc 2 giây.
- INSERT `events_raw_local` của shard đích với token `events.norm|{partition}|{offset đầu}|{offset cuối}|{shard}`.
- Thành công thì commit; lỗi tạm thời thì thử lại cùng lô, cùng token; lỗi dữ liệu thì chia đôi tới bản hỏng, bản hỏng vào DLQ, commit sau khi cả hai xong.
- Watermark công bố sau mỗi lô và ít nhất mỗi 5 s.

**Detection Scheduler** (06-6 mục 3, 06-10 mục 9)

- `detection.schedule` nhận việc bằng thuê có hạn và `SKIP LOCKED`; checkpoint theo (luật, phiên bản, tenant).
- Cửa sổ `to = min(W − 5 s, from + max_window)`, với W là min watermark trên các sink còn sống.
- Luật SSH brute force viết tay bằng SQL (TD-05), theo 06-6 mục 3.3, qua `chquery` với tài khoản `siem_detect`.
- Nén bằng `detection.throttle_state`.
- Phase 1 chỉ có chế độ `alert` và chỉ `Emitter`; chưa có Matcher, luật rủi ro, suppression của analyst, bảng `signals` ở ClickHouse (ADR-0007, Phase 5).

**Alert & Case** (06-7 mục 3)

- Trong một giao dịch: chèn `alertcase.alert_signals` với `ON CONFLICT DO NOTHING`; chỉ khi chèn được mới upsert `alertcase.alerts` và tăng `hit_count`. Commit offset sau giao dịch.
- `GET /v1/alerts`: token tĩnh gắn một tenant (TD-04), trang theo con trỏ, JSON `snake_case`, thời gian RFC 3339 UTC.
- Chưa có vụ việc, SLA, thông báo.

**Parser** (việc 1.5)

- `syslog3164`, `syslog5424`, `sshd` viết bằng Go trong Normalizer (TD-09, trả ở Phase 3 khi có gói nội dung).
- Map OCSF Authentication (class 3002) theo OCSF 1.10.0, `metadata.version = "1.10.0"`.
- Lỗi parse thành Base Event (`class_uid = 0`) có `siem.parse_error`.

**Sửa tài liệu đi kèm**

- Kế hoạch triển khai: việc 1.7 ghi `events_raw` → `events_raw_local`; xếp lại 1.12 sau 1.13.
- 06-6 mục 3.3: SQL mẫu dùng `ingest_time`, còn DDL 06-1 gọi cột thời điểm nhận là `received_at`. Chốt một tên trong ticket của việc 1.8, sửa LLD cùng commit.
- Mỗi việc bắt đầu bằng commit LLD riêng khi mã làm khác thiết kế (CLAUDE.md).

## Testing Decisions

**Test tốt là test hành vi nhìn thấy được ở biên** (đầu vào ở biên vào, đầu ra ở biên ra), không phải chi tiết bên trong. Theo quy-tac-code mục 11:

- Chỉ dùng `testing` và `go-cmp`.
- Test dạng bảng, có `-race`; `synctest` cho mã có thời gian, không `time.Sleep`.
- Test bảo vệ một yêu cầu hay mối đe doạ ghi mã của nó trong tên (ví dụ `_F02`, `_T17`).

**Ba tầng seam** (ddevtk chốt ngày 12/12/2026):

1. **E2E hộp đen, seam chính cho tiêu chí thoát.**
   - Vào: `loggen` gửi syslog qua TLS có chứng chỉ client.
   - Ra: `GET /v1/alerts`, cộng số `event_id` khác nhau trong ClickHouse so với bộ đếm Ack của gateway.
   - Compose một node trong CI (TD-03), mỗi target một container từ cùng một image, để ca diễn tập kill riêng được Normalizer và Event Sink.
   - Ba ca diễn tập chạy lại đúng các kiểm của E2E.
   - Test T-17 chạy `-target=all` trong một tiến trình (quy-tac-code mục 4).
   - Bao các case KT-01, KT-03, KT-09, KT-15, và F-04, F-07 (một luật), F-11.
2. **Tích hợp theo target, mỗi target một test ở biên vào và ra.**
   - Build tag `integration`, dùng `testkit` nối tới lab đang chạy (`make lab-up`). Không dùng testcontainers.
   - Mỗi test tạo topic, database ClickHouse hoặc schema PostgreSQL tên ngẫu nhiên, xoá bằng `t.Cleanup`.
   - CI dựng cùng tệp Compose.
   - Không mock cơ sở dữ liệu.

   | Target | Vào | Ra |
   |---|---|---|
   | Ingest Gateway | socket TLS | `ingest.raw`, bộ đếm Ack |
   | Normalizer | `ingest.raw` | `events.norm`, DLQ |
   | Event Sink | `events.norm` | ClickHouse, `sink.watermark`, DLQ |
   | Detection Scheduler | ClickHouse, PostgreSQL, watermark | `signals`, `alert` |
   | Alert & Case | `alert` | PostgreSQL, `GET /v1/alerts` |

3. **Hàm thuần, không I/O:**
   - Fixture `event_id`, `signal_id`, `alert_id`.
   - Golden test parser `sshd` (20 dòng mẫu → OCSF) và Base Event khi lỗi.
   - Tách khung octet-counting và LF.
   - Chia đôi lô hỏng.
   - Watermark: không vượt mốc bắt đầu của INSERT đang chạy (`synctest`).
   - Cửa sổ của Scheduler từ checkpoint và W.

**Các ca bắt buộc nêu riêng:**

- Chứng chỉ lạ bị từ chối.
- Kafka dừng thì gateway ngừng đọc socket.
- Lô 2 hỏng giữa lô 1 và lô 3 thành công: offset đúng, đúng 1 bản DLQ (06-5 mục 3.2, KT-03).
- Cùng `alert_id` với 3 `signal_id` cho `hit_count = 3`; cùng `signal_id` 3 lần cho `hit_count = 1`.
- Đợt brute force cắt qua ranh giới cửa sổ cho 1 cảnh báo, `hit_count = 2`.
- Gói khác import driver ClickHouse thì CI đỏ (F-02).
- Tài khoản đọc không đặt tenant thấy 0 dòng.
- Đổi số trường protobuf thì CI đỏ (F-08).

**Benchmark ở đường nóng:** parser `sshd`, tách khung, mã hoá lô INSERT. Có số nền để F-05 bật ở Phase 3.

**Prior art trong repo:** test dạng bảng của `loggen` (generator, encode, source) và các script kiểm của Phase 0 (`lab-check`, `c4-check`).

## Out of Scope

Các phần sau không làm ở Phase 1; phase thực hiện ghi trong ngoặc:

- Registry PostgreSQL, REST Registry, thu hồi chứng chỉ (Phase 2).
- RELP, HTTPS NDJSON, UDP, token ingest, hạn mức theo tenant, OTLP (Phase 2).
- Đối soát đầu-cuối bằng `pipeline_counts`, canary, Platform Monitor (Phase 2).
- Gói nội dung có chữ ký, Content Service; parser ngoài `sshd` và syslog (Phase 3).
- Tra cứu, IAM, API Gateway, console; REST công khai ngoài `GET /v1/alerts` (Phase 4).
- Detection Matcher, Sigma, IoC, luật rủi ro, suppression của analyst, bảng `signals` ở ClickHouse (Phase 5).
- Vụ việc, SLA, thông báo, Integration (Phase 6).
- Nhiều shard, replica, Keeper, `insert_quorum = 2`, K8s, HA (Phase 7).
- Đo thông lượng NFR. F-06 bật ở Phase 2; Phase 1 chỉ chứng minh đúng, không chứng minh nhanh.

## Further Notes

- Nợ sinh ở Phase 1, ghi vào `docs/no-ky-thuat.md` khi sinh thật:
  - TD-01 (YAML Registry, Đỏ ở Phase 2).
  - TD-03 (E2E một node, Vàng).
  - TD-04 (token tĩnh, Đỏ ở Phase 4).
  - TD-05 (luật SQL viết tay, Đỏ ở Phase 5).
  - TD-09 (parser Go, Đỏ ở Phase 3).
- TD-02 (`loggen` gắn tenant trong nội dung) vẫn đang nợ. Phase 1 không dựa vào giá trị đó; trả ở Phase 2 trước test cách ly (KT-02).
- Thứ tự gợi ý: 1.2 và 1.3 trước (mọi target cần), 1.1 và 1.6 song song; rồi 1.4, 1.5, 1.7, 1.8, 1.9; khép bằng 1.10, 1.11, 1.13, 1.12.
- Việc mở 6 của quy trình kỹ thuật (đối chiếu với Claude Doc quy trình) có hạn tuần đầu Phase 1, làm cạnh việc 1.2.
- Kế hoạch triển khai ước lại thời lượng sau Phase 1 (mục 19 việc mở 1, 6), bằng tốc độ thật của lát cắt này.
- Lab đang chạy và xanh; cổng theo `docs/plan.md` mục 7, cổng Ingest syslog TLS dùng cổng đã ghi ở đó.
