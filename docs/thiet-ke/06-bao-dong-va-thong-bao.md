# LLD 06. Sự cố, thông báo, nguồn im lặng và chuông canh

**Trạng thái:** Đã duyệt (ddevtk, 26/12/2026), gồm tám chỗ ở mục 12 và cách chia 14 ticket.

**Thuộc giai đoạn:** [giai đoạn 2](../ke-hoach/giai-doan-2.md), nửa sau: khối 2.8, 2.6, 2.7, 2.9. **Spec:** [.scratch/giai-doan-2/spec.md](../../.scratch/giai-doan-2/spec.md). Nửa đầu là [LLD 05](05-doi-soat-va-ban-luu.md). **Ticket:** 27 tới 40 trong [.scratch/giai-doan-2/issues/](../../.scratch/giai-doan-2/issues/).

**Thay đổi 27/12/2026 (17), khi trả TD-45:** lệnh của người vận hành thắng lần gửi đang bay, và mọi giao dịch khoá kênh trước, tin sau (mục 3.7).

**Thay đổi 27/12/2026 (16), ddevtk chốt:** làm báo động "mốc đối soát chậm" mà bản trước bỏ: khoá `reconcile-late`, việc nền `watermark-check` (mục 3.13).

**Thay đổi 27/12/2026 (15), sau bài thoát 7:** thêm bài diễn tập làm mọi báo động kêu (`internal/e2e/drill_test.go`, `make alarm-drill`); `TestAlarms_EveryOneCanFire` đòi thêm mỗi khoá có một kịch bản ở đó, và không tính tệp đó là bài thử (mục 9). Thư không nói của bản cài nào: TD-42.

**Thay đổi 27/12/2026 (14), khi viết mã:** phần tạm dừng chuông đã viết: `deploy/single/heartbeat-pause.sh` và hai unit thay vì một, khoá API là `SINGLE_HEARTBEAT_API_KEY` trong `secrets.env`, unit chạy bằng chủ thư mục cài. Đã thử lệnh với Healthchecks.io thật; chưa thử lúc tắt hay ngủ máy thật (mục 3.9, T-48, TD-41).

**Thay đổi 26/12/2026 (13), sau khi rà soát mã:**

- Đo thật rồi sửa tiếp: ClickHouse chết ra hai tin, vì `search-late` mở sớm hơn `store-late` 4 phút và đóng muộn hơn nửa giờ (mục 3.1).
- Tin suy từ trạng thái của bảng ở mỗi lượt, không từ "vừa đổi"; một nguyên nhân một tin, hệ quả của nó im (mục 3.1).
- Không biết thì giữ nguyên, cả ở hàng đợi lẫn ổ của Kafka (mục 3.5, 3.12).
- Tuổi của log chưa vào kho tính từ lúc cửa nhận nhận nó (mục 3.4); cửa nhận vừa từ chối thì không nguồn nào bị đổ oan (mục 3.6).
- Mọi SQL lên `outbox` và `notify_channels` nằm ở `notify`; `app` nối `monitor` và `detect` vào (mục 3.7).
- Webhook giấu cả địa chỉ; tắt kênh thì tin còn nợ sang kênh khác; xoá kênh không cuốn theo tin, `00014_giu_tin.sql` (mục 3.7, 4).
- Đồng hồ máy bị chỉnh lùi thì việc nền và luật chạy tiếp ngay (mục 6).
- Ghi ra hai chỗ kế hoạch có mà mã không làm: mốc đối soát chậm (mục 3.13, đã làm ở thay đổi 16), và outbox chưa có trần (mục 5, TD-40).

**Thay đổi 26/12/2026 (12), khi viết mã:** bảng báo động cho người vận hành ở [bao-dong.md](../van-hanh/bao-dong.md), giữ khớp với mã bằng một bài test; Prometheus và Grafana của lab chạy trong mạng của máy chủ để hỏi được cổng quản trị (ticket 39).

**Thay đổi 26/12/2026 (11), khi viết mã:** `siemctl smoke` có `-wait`; chặng cuối đòi mọi kênh đang bật gửi được, và chưa khai kênh nào là hỏng; luật thử đi kèm là `thu-duong-di` (mục 3.10, ticket 38).

**Thay đổi 26/12/2026 (10), khi viết mã:** địa chỉ nhận nhịp là `SIEM_NOTIFY_HEARTBEAT_URL`, đi từ `secrets.env` như mọi bí mật, thay cho đường dẫn tới một tệp; chưa khai kênh nào thì nhịp vẫn đi (mục 3.9, ticket 37). Unit tạm dừng chưa viết: chờ thử trên máy thật.

**Thay đổi 26/12/2026 (9), khi viết mã:** bị từ chối thẳng (4xx, SMTP 5xx) thì kênh đỏ ngay; kênh khác chỉ nhận thay những tin mà kênh đỏ đáng lẽ nhận; `channel-down` do việc nền `channel-check` báo; đích và bí mật của ba kênh HTTP (mục 3.7, ticket 32).

**Thay đổi 26/12/2026 (8), khi viết mã:** kênh email khai thêm máy chủ thư, và đích lưu thành một dòng `smtp://…`; quãng lùi nằm ở kênh (`retry_at`), không ở từng tin; có `notify update`; tin thử đi qua `jobs` (mục 3.7, 4, ticket 31). Phần mã viết trước khi có thư thật, trái với mục 12: những phần đó không phụ thuộc nhà cung cấp thư.

**Thay đổi 26/12/2026 (7), khi viết mã:** nguồn im là việc `source-check`; quãng im dài nhất giữ theo ngày ở `source_gaps` thay cho một cột; đã gom thì gom tới khi hết hẳn; nguồn `smoke` không canh (mục 3.6, 4, ticket 36).

**Thay đổi 26/12/2026 (6), khi viết mã:** bốn việc riêng thay cho phần thêm vào `issues`: `store-check`, `queue-check`, `disk-check`, `rule-check`. Tuổi của log chờ xét ở cả hai chặng; mẫu của đĩa nằm trong `job_state`, không thêm bảng; ba loại sự cố của luật đều gom từ bốn (mục 3.4, 3.5, 3.11, 3.12, ticket 35).

**Thay đổi 26/12/2026 (5), khi viết mã:** sự kiện thử bật bằng `probe.token`; lượt nào có lần hỏng thì xét ngân sách ngay; Kafka chết thì sự cố mở sau khoảng một phút rưỡi, không phải năm; tên `smoke` bị chặn ở gói `source` thay vì ở ràng buộc (mục 3.3, ticket 34).

**Thay đổi 26/12/2026 (4), khi viết mã:** khoá bản cài là `SIEM_INSTALL_KEY` thay cho đường dẫn `install.key_file`; có dấu ở PostgreSQL; phiếu chưa kiểm hay thiếu mục là một sự cố nhẹ (mục 3.7, ticket 30).

**Thay đổi 26/12/2026 (3), khi viết mã:** `run_spans` nằm ở gói `lease`; sao lưu và khôi phục thử không xét theo tổng thời gian chạy; hai mức của `job-late` (mục 3.2, ticket 28).

**Thay đổi 26/12/2026 (2), khi viết mã:** gói tên `monitor`; mỗi việc một giao dịch, nên danh sách hỏng của một việc không giữ sự cố của việc khác; việc đã gỡ khỏi cấu hình thì sự cố của nó đóng; `siemctl issues` thoát lỗi khi việc canh đã dừng; `siem_app` chỉ sửa được năm cột (mục 3.1, 4, ticket 27).

**Thay đổi 26/12/2026:** chia 14 ticket (mục 8). Khi chia thì thấy hai dòng trong bảng báo động của kế hoạch chưa có cách làm: luật chạy trễ (mục 3.11) và hàng đợi sắp đầy (mục 3.12). Các phép thử ghi "phải thử trước khi duyệt" cần tài khoản của ddevtk, nên thành ô đầu tiên của ticket 31, 32 và 37: thử hỏng thì sửa thiết kế trước khi viết tiếp.

Đọc [kế hoạch giai đoạn 2](../ke-hoach/giai-doan-2.md) trước. Kế hoạch nói **làm gì và vì sao**; tài liệu này nói **làm thế nào**. Từ ngữ theo [GLOSSARY](../../GLOSSARY.md#vận-hành): "cảnh báo" là của luật, "sự cố" là của chính siem-go, "thông báo" là tin đã gửi đi.

## Tiêu chí đủ thiết kế

- [x] 1. Mục tiêu, không phải mục tiêu, `INV-xx` và `NFR-xx` liên quan (mục 1)
- [x] 2. Phương án đã loại, kèm lý do (mục 10)
- [ ] 3. Hợp đồng đã chạy thử: DDL và ba câu SQL khó ở mục 4 đã chạy trên PostgreSQL 18.7. **Chưa** thử: SMTP và Telegram thật, tạm dừng Healthchecks.io lúc tắt máy
- [x] 4. Trình tự có nhánh lỗi; mỗi phụ thuộc chết hoặc chậm thì sao (mục 3, 6)
- [x] 5. Danh tính và mối đe doạ: T-37; khoá bản cài và bí mật của kênh gửi là T-47
- [x] 6. Mọi trần có số và có hành vi khi chạm (mục 5)
- [x] 7. Metric và log (mục 7)
- [x] 8. Kế hoạch test, gồm ca hỏng (mục 9)
- [x] 9. Chuyển đổi từ mã hiện có (mục 8)
- [x] 10. Việc còn mở không chặn mã (mục 11)
- [x] 11. ddevtk đã duyệt (26/12/2026)

## 1. Phạm vi

**Mục tiêu.** Thứ gì trong siem-go hỏng, hay một nguồn ngừng gửi, thì có người biết trong vài phút, đúng một tin cho mỗi sự cố. siem-go chết hẳn thì một dịch vụ ở ngoài báo thay. Cảnh báo của luật cũng đi ra bằng cùng đường đó.

**Liên quan.** INV-05, 06, 10, 14, 15; NFR-03, 04, 19, 20, 27; T-04, 11, 16, 17, 37. Trả phần "chưa báo cho ai" mà LLD 05 để lại ở mọi mục.

**Không làm ở đây.** Trang web cho sự cố, nguồn và kênh gửi; Teams (3A.6). Báo khi định dạng log của một nguồn đổi (3B.1). Điều kiện báo động do người dùng tự viết.

**Chỗ khác kế hoạch.** Mục 12 nói cái mất.

| Chỗ | Vì sao |
|---|---|
| Không việc nào tự ghi `health_issues`. Mỗi việc trả danh sách sự cố đang đúng, một việc mới tên `issues` so với bảng rồi mở, đóng, gửi | Nửa đầu đã làm vậy: `lease.Problem` nằm sẵn trong `job_state.detail`. Mở và đóng ở một chỗ thì "một sự cố, một tin" chỉ phải đúng một lần |
| Bảng `health_issues` có cột `origin` | Việc nào thấy thì chỉ việc đó được đóng. Lượt đối soát xanh không nói gì về bản lưu |
| Sự cố nhẹ thành gấp thì gửi thêm một tin | Kế hoạch nói một sự cố một tin. Nhưng Telegram chỉ nhận tin gấp (G2-18): không gửi lại thì điện thoại không bao giờ biết bản lưu đã trễ một ngày |
| Khoảng siem-go không chạy nằm trong một bảng riêng, `run_spans` | Mọi điều kiện "quá lâu chưa…" cần trừ khoảng đó, kể cả khi khoảng nghỉ nằm giữa quãng đang xét. Một cột "giờ chạy cuối" chỉ biết lần nghỉ gần nhất |
| Kênh vừa đỏ thì chép các tin nó còn nợ sang kênh khác | Kế hoạch nói kênh khác "nhận thay mọi tin". Chỉ áp dụng cho tin mới thì tin làm kênh đỏ, thường là tin quan trọng nhất, vẫn kẹt lại |

## 2. Chạy thử khi xong

```sh
bin/siemctl smoke setup                       # tạo nguồn smoke và tệp token của nó
bin/siemctl notify add mail -kind email -target ban@vi-du.vn -server smtp.vi-du.vn:587
bin/siemctl notify test mail                  # một thư thật trong hộp thư
bin/siemctl smoke                             # bảy chặng, mỗi chặng một dòng "ok"
docker compose -f deploy/lab/compose.yaml stop clickhouse
# khoảng 5 phút sau: một thư "bản ghi chưa vào kho quá già"; bật lại thì sự cố tự đóng, không có thư thứ hai
bin/siemctl issues                            # đang mở gì, từ lúc nào, đã báo ai
bin/siemctl source health
```

## 3. Thiết kế

### 3.1 Từ một sự cố tới một tin

```text
việc nền (archive, reconcile, wal-check, health…)
  └─ trả []lease.Problem{Key, Urgent, Text}  →  job_state.detail.problems        đã có từ nửa đầu
việc "issues", mỗi 30 giây, mỗi việc nền một Held.Tx riêng:
  1. với mỗi việc: đọc detail.problems
       lượt cuối lỗi, hay việc trễ quá 3 chu kỳ  →  "không biết": không mở thêm, KHÔNG đóng gì của nó
  2. so với health_issues đang mở cùng origin
       mới thấy                 →  INSERT
       nhẹ thành gấp            →  UPDATE, urgent_at = now()
       không còn                →  closed_at = now(), không gửi gì
  3. với mỗi sự cố còn mở: lý do gần nhất là gì?                                  mở, thành gấp, hay đã qua 24 giờ
       là hệ quả của một sự cố khác  →  chưa nói gì
       còn lại                  →  tin "<id>:open", ":urgent" hay ":remind"
  4. INSERT outbox cho từng kênh, ON CONFLICT DO NOTHING, cùng giao dịch          INV-05 cho sự cố
```

**Tin suy từ trạng thái.** Bước 3 hỏi "bây giờ đáng nói gì", không phải "lượt này vừa đổi gì". Khoá duy nhất của outbox bỏ tin đã có, nên kể lại ở mỗi lượt là vô hại. Nhờ vậy tin bị hoãn tự ra ở lượt sau, và kênh vừa khai nhận đúng một tin về mỗi sự cố đang mở, với lý do gần nhất.

**Một nguyên nhân, một tin.** Đo thật ngày 26/12/2026: cắt ClickHouse 14 phút trên một bản cài vừa bật 6 phút, giờ tính từ lúc cắt:

```text
 0:00  ClickHouse chết
 2:00  search-late                      →  mở, chưa nói: có thể store-late sắp mở
 4:00  job-late:source-check            →  mở, chưa nói
 6:00  store-late                       →  tin gấp "log nhận từ … chưa vào kho"
 6:00  rule-late của hai luật           →  mở, không nói: store-late đang mở
14:00  ClickHouse sống lại
15:00  store-late, rule-late, job-late đóng
43:32  search-late đóng, vì cửa sổ 30 phút của nó vẫn chứa đoạn hỏng tới lúc này  →  không nói
```

Cả thảy một tin. Cắt Kafka 14 phút cũng một tin, `ingest-failing`, sau 1 phút; bốn sự cố kia im.

| Khi cái này đang mở | Thì im | Đóng rồi còn che |
|---|---|---|
| `store-late` | `search-late` | 45 phút |
| `store-late` | `rule-late:`, `job-late:` của việc cần ClickHouse | 10 phút |
| `search-late` | `rule-late:` | 10 phút |
| `ingest-failing` | `queue-unmeasured`, `job-late:` của việc cần Kafka | 10 phút |
| `queue-unmeasured` | `job-late:` của việc cần Kafka | 10 phút |
| `reconcile-stuck`, `job-late:reconcile` | `reconcile-late` | 10 phút |
| `reconcile-late` | `archive-late` | 10 phút cộng một quãng xuất (`archive.every`): bản lưu chỉ hết trễ ở lượt xuất đầu sau khi mốc chạy lại |

- Sự cố ở cột "thì im" luôn đợi 6 phút từ lúc mở rồi mới được nói, vì nguyên nhân có khi lộ ra sau nó. `siemctl issues` vẫn in đủ mọi sự cố ngay.
- Trong một lượt, việc thấy nguyên nhân gốc được ghi trước. `search-late` vừa là nguyên nhân vừa là hệ quả nên đứng giữa.
- `ingest-failing` không bao giờ là hệ quả: log đang bị từ chối là chuyện nặng nhất.
- Lời nhắc 24 giờ không bị che. Hết quãng che mà hệ quả vẫn mở thì nó là chuyện riêng, và được nói.
- `app` khai việc nào cần ClickHouse, việc nào cần Kafka. Bỏ sót một việc chỉ là thừa một tin.
- **Cái mất:** luật tự nó hỏng đúng lúc kho cũng chết thì tin về luật tới muộn, chậm nhất là lời nhắc 24 giờ. Kho chậm mà không chết, tức `search-late` đứng một mình, thì tin tới sau khoảng 8 phút thay vì 2; luật hay việc nền tự nó trễ cũng muộn thêm 6 phút.
- Sự cố mở ra đã gấp thì dòng log của nó là ERROR, như khi nhẹ thành gấp.

"Không biết" là chỗ dễ sai nhất. Kho chết thì việc `archive` không chạy được; coi danh sách cũ của nó là hiện tại thì một sự cố đã hết vẫn mở, còn coi là rỗng thì mọi sự cố của nó tự đóng đúng lúc hệ đang hỏng. Vì vậy trạng thái đứng yên, và bản thân việc `archive` không chạy là một sự cố của `issues`.

`job_state.detail.problems` chỉ ghi khi lượt tốt, nên một việc hỏng từ ngày đầu không có danh sách nào. `issues` tự sinh sự cố `job-late:<việc>` từ `last_ok_at` và `registered_at` (ca nano số 7). Đó cũng là thứ báo cho bản lưu mà mọi lượt đều lỗi.

- **Mỗi việc một giao dịch riêng.** Một việc trả khoá sai dạng thì chỉ phần của nó không tới nơi; lượt của `issues` vẫn là lỗi, để có người thấy. Khoá trùng trong một danh sách thì gộp: gấp nếu có một cái gấp, câu mô tả nối nhau.
- **Khoá dùng chung.** Hai việc lỡ trả cùng một khoá thì việc thứ hai không sửa và không đóng được sự cố của việc đầu.
- **Việc đã gỡ khỏi cấu hình** (tắt `archive.*`) thì không ai đóng hộ, nên sự cố của nó đóng ở lượt kế.
- **`siemctl issues`** thoát mã 1 khi `issues` chưa chạy lần nào hay đã dừng quá 2 phút: danh sách trống khi đó nghĩa là "không biết". Có sự cố đang mở thì vẫn thoát 0. `-all` thêm phần đã đóng trong 7 ngày.

### 3.2 Đồng hồ chỉ chạy khi siem-go chạy

Mỗi nhịp, `issues` nối dài dòng cuối của `run_spans`; cách nhịp trước quá 2 phút thì mở dòng mới. Tuổi của mọi thứ "quá lâu chưa…" là tổng phần giao của `[mốc, bây giờ]` với các dòng đó.

```text
nguồn "bastion" gửi lần cuối 22:58; máy tắt 23:00, bật 07:00; bây giờ 07:03
  run_spans      … → 23:00   07:00 → 07:03
  tuổi thật      8 giờ 5 phút
  tuổi để xét    2 phút + 3 phút = 5 phút   < 8 phút → chưa báo
jobs sập mỗi 5 phút, mỗi lần 10 giây mới lên lại; nguồn im từ 09:00, bây giờ 09:10
  run_spans      một dòng duy nhất, vì lần nghỉ nào cũng dưới 2 phút
  tuổi để xét    10 phút                      ≥ 8 phút → báo
```

Ca thứ hai là lý do không đếm lại từ 0 sau mỗi lần khởi động: làm vậy thì `jobs` sập đều đặn không bao giờ báo gì.

- **Bảng thuộc gói `lease`** (`Tick`, `Uptime`), vì `archive` và `recovery` cũng phải hỏi, mà chúng không biết `monitor`.
- **Ngưỡng xét bằng thời gian chạy, câu báo nói giờ thật:** "WAL chưa ra khỏi máy từ 8 giờ" là số người đọc cần, dù chỉ 10 phút trong đó siem-go chạy.
- **Sao lưu và khôi phục thử thì khác:** chúng xét bằng giờ thật, nhưng chỉ khi siem-go đã chạy ít nhất một giờ trong hai giờ qua, đủ để systemd chạy bù. Tính theo tổng thời gian chạy thì máy bật hai giờ mỗi ngày phải gần một tháng mới báo.
- **`job-late:<việc>`:** quá ba chu kỳ và ít nhất 5 phút là nhẹ; quá sáu chu kỳ và ít nhất một giờ là gấp. Tính từ lần chạy tốt gần nhất, hay từ lúc đăng ký. Câu báo mang loại lỗi của lượt cuối.

### 3.3 Sự kiện thử và ngân sách lỗi

Việc `probe` gửi mỗi 10 giây một dòng vào cửa HTTP thật, bằng token của nguồn `smoke`, rồi hỏi kho theo `event_id` mà nó tự tính được. Ba kết cục: `refused` (không phải 200), `late` (sau 60 giây chưa thấy), còn lại là tốt. Mỗi 5 phút một dòng trong `probe_buckets`, nên khởi động lại không mất lịch sử.

```text
đích 99,9%  →  ngân sách 0,1%
cửa sổ 1 giờ: 360 lần thử, 6 hỏng  →  1,67% / 0,1% = 16,7 lần  > 14,4
cửa sổ 5 phút: 30 lần thử, 6 hỏng  →  20% / 0,1%   = 200 lần   > 14,4   →  mở sự cố gấp
một lần hỏng lẻ: 1/360 = 2,8 lần                                        →  không
```

Dưới 30 mẫu, hay dưới 5 lần hỏng, thì không tính. Cặp cửa sổ thứ hai là 6 giờ và 30 phút, ngưỡng 6 lần. Tìm thấy trễ có đích 99% nên ngân sách là 1%, cùng bốn cửa sổ đó. Cửa sổ tính tròn theo thùng, nên năm phút thật ra là năm tới mười phút.

Khi viết mã:

- **Công tắc là `probe.token`** (`SIEM_PROBE_TOKEN`), đi với `probe.url` và `probe.ca_file`. Token do `siemctl smoke setup` in ra; bản cài một máy thì `up.sh` tự làm khi đã có nguồn đầu tiên. Chưa có nguồn nào thì chưa tạo: bảng nguồn rỗng là dấu hiệu nối nhầm database (T-33), và nguồn `smoke` sẽ che nó. Muốn tắt thì để dòng `SINGLE_SMOKE_TOKEN=` trống trong `tokens.env`.
- **Một lượt của việc là một phút, sáu sự kiện.** Có lần hỏng thì lượt dừng để xét ngân sách ngay. Đo ngày 26/12/2026: Kafka treo thì `ingest-failing` mở sau 77 giây.
- **Mỗi lần gửi có hạn 8 giây,** ngắn hơn nhịp. Kafka treo thì cửa nhận cũng treo; chờ trọn mười giây là lỡ nhịp sau, mất nửa số mẫu.
- **Đích là cửa của chính bản cài** nên không đi qua `platform/egress`. `http` trần chỉ được tới loopback, và không theo chuyển hướng, vì token nằm trong header.
- **Tên `smoke` vẫn không tạo được bằng `source create`:** gói `source` từ chối nó, còn ràng buộc của bảng chỉ cấm `audit` và `findings`.
- **`siemctl smoke status`** in hai tỉ lệ của 28 ngày, cắt xuống chứ không làm tròn, và ghi rõ không gồm lúc máy tắt.
- **Cái mất:** khởi động lại thì vài sự kiện đang chờ tìm bị quên. Chúng không được đếm là trễ, nên con số đẹp hơn thật một chút. Sự kiện thử cũng là sự kiện thật: 8.640 dòng mỗi ngày trong kho và bản lưu.

### 3.4 Bản ghi chưa vào kho quá già

Mức trễ tính bằng số bản ghi không nói được bao lâu. Việc `store-check`, mỗi phút, đọc đúng một bản ghi ở offset mà nhóm sắp đọc, trên mỗi partition còn tồn (`kafkax.OldestUnread`), và hỏi **cửa nhận đã nhận nó lúc nào**: giờ Kafka ở `ingest.raw`, `received_at` ở `events.norm`. Giờ Kafka của `events.norm` là lúc `normalizer` ghi; nó vừa đọc bù một giờ tồn đọng thì mọi bản ghi đều trông mới tinh. Quá 5 phút lúc siem-go chạy là sự cố gấp `store-late`. Câu hỏi này không chạm ClickHouse, nên kho chết vẫn báo được (ca nano số 8).

Khi viết mã:

- **Hỏi cả hai chặng:** phần `ingest.raw` mà `normalizer` chưa đọc, và phần `events.norm` mà `event-sink` chưa ghi. Chỉ hỏi chặng sau thì `normalizer` chết trông như đã đọc hết, và mọi nguồn bị mục 3.6 đổ oan là im lặng.
- Báo cáo của việc mang `through`: mọi log nhận trước lúc đó đã vào kho. Đó là mốc "kho đã đủ tới" của mục 3.6.
- **Một chặng không trả lời thì cả lượt hỏng,** nên sự cố đang mở đứng yên. Vì vậy nó là một việc riêng, không nằm chung với `queue-check`, vốn trả lời được cả khi Kafka chết.

### 3.5 Đĩa

Việc `disk-check` chạy mỗi 5 phút, và mỗi giờ ghi một mẫu cỡ kho. Tốc độ là độ dốc của 7 ngày gần nhất. Cỡ lúc đủ hạn = tốc độ × số ngày giữ. Còn lớn thêm nhiều hơn chỗ trống thì đầy sau (chỗ trống ÷ tốc độ) ngày; dưới 7 ngày là sự cố. Chưa đủ 24 giờ mẫu thì in "chưa đo". Còn dưới 15 GB là sự cố gấp mà không cần dự báo.

Khi viết mã:

- **Độ dốc là đường thẳng khớp nhất** (bình phương nhỏ nhất) qua mọi mẫu, không phải hiệu hai đầu. Kho đã đủ hạn giữ thì mỗi nửa đêm tụt đúng một ngày, và hiệu hai đầu tuỳ vào chúng rơi trước hay sau lần tụt.
- **Mẫu nằm trong `job_state`,** trong báo cáo của chính việc này: 168 mẫu, khoảng 4 KB. Không thêm bảng.
- Số ngày giữ là hạn dài nhất trong các lớp mà nguồn đang dùng. Cái mất: bản cài có vài lớp thì dự báo sớm hơn thật.
- Một khoá `disk-low` cho cả ổ của ClickHouse lẫn ổ của Kafka: ở kiểu một máy chúng là một ổ. Đã báo gấp thì phải lên quá 16 GB mới thôi. Không đo được ổ của Kafka thì giữ số lần trước: Kafka chết vì hết đĩa không được làm "sắp hết đĩa" tự đóng.
- `siemctl retention show` in dòng dự báo. Cái mất: phần khác trên cùng ổ, như ảnh Docker hay tệp của bạn, không nằm trong tốc độ; ngưỡng 15 GB lo phần đó.

### 3.6 Nguồn im lặng

Mỗi phút, hỏi kho giờ nhận mới nhất của từng nguồn trong phần **vừa vào kho** từ lượt trước (`ingest_time`, có `idx_ingest_time`), rồi cập nhật `source_seen`. Không quét cả bảng, nên giá không tăng theo hạn giữ log.

Im = (giờ kho đã đủ tới − lần cuối thấy), tính theo mục 3.2. Kho trễ thì "giờ kho đã đủ tới" đứng lại, nên không nguồn nào bị báo oan. Từ 4 nguồn cùng im trong một lượt thì gom thành một sự cố `source-silent:many`. Nguồn chưa gửi lần nào, đã thu hồi hết token, hay `silent_after` là NULL thì không canh.

**Cửa nhận phải thông 5 phút liền** rồi một nguồn mới bị coi là im. siem-go vừa từ chối log mười phút thì nguồn nào cũng im mười phút, và bộ chuyển log cần một lúc để gửi lại phần nó giữ. Đồng hồ 5 phút đó tính lại từ đầu khi lượt tốt trước đã quá 3 phút (Kafka, kho hay `jobs` vừa chết), khi hàng đợi bắt `ingest` ngừng nhận, hay khi `ingest-failing` đang mở và lượt thử gần nhất còn bị từ chối. Phải đủ cả hai: một yêu cầu rớt lẻ không tính, và sự cố đó còn mở nửa giờ sau khi cửa đã thông. Nguồn đã bị báo từ trước mà chưa gửi lại thì sự cố của nó vẫn mở.

**Cái mất:** nguồn chết đúng lúc cửa nhận cũng hỏng thì biết muộn, sau khi cửa thông lại 5 phút (đo: đúng 5 phút, với cả ClickHouse lẫn Kafka chết 14 phút; nguồn khoẻ không bị báo). Token của sự kiện thử bị thu hồi thì `ingest-failing` mở mãi, và trong lúc đó không nguồn mới nào bị báo im: phải sửa `ingest-failing` trước.

Khi viết mã, việc này tên `source-check`:

- **Nó tự hỏi Kafka mốc "kho đã đủ tới",** thay vì đọc báo cáo của `store-check`: báo cáo đó cũ tới một phút, và phút đó ăn vào mười phút của NFR-27. Nó cũng ghi nhịp `run_spans` trước khi tính, vì cùng lý do.
- **Hỏi mốc trước, hỏi kho sau.** Kafka hay kho không trả lời thì lượt hỏng, nên không mở và không đóng gì.
- Mỗi lượt hỏi lại 2 phút cuối của lượt trước: `ingest_time` đóng dấu lúc bắt đầu câu `INSERT`, còn dòng hiện ra lúc xong. Lượt đầu tiên nhìn lại 24 giờ.
- **Giá, đo 26/12/2026:** kho 90 ngày với 9 triệu sự kiện mất 9 ms một lượt, kho một ngày mất 7 ms.
- **Đo thật, 26/12/2026:** nguồn ngừng gửi thì sự cố mở sau 8 phút 41 giây, gửi lại thì đóng sau 1 phút, cả thảy một sự cố.
- **Đã gom thì gom tới khi hết hẳn.** Tách ra khi còn ba nguồn là ba tin mới, đúng lúc mọi thứ đang tốt lên.
- Quãng im dài nhất giữ mỗi ngày một dòng ở `source_gaps`, bảy ngày. Một cột duy nhất thì không biết khi nào con số cũ hết hạn. Độ mịn là một phút, vì ghi ở mỗi lượt.
- `siemctl source update -silent-after 38h`; để trống thì thôi canh. Nguồn có sẵn nhận ngưỡng 8 phút lúc lên bản mới, nên nguồn vốn thưa log sẽ báo ngay: `source health` in sẵn lệnh nới.
- `smoke` không canh: sự kiện thử có ngân sách lỗi của riêng nó.
- Cột log hỏng của `source health` đếm mọi sự kiện có `parse_error`. Cột bên cạnh đếm riêng dòng đọc được mà chưa có lớp OCSF, là thứ tới 30/12/2026 còn bị tính là hỏng (TD-39; [LLD 11](11-noi-dung-va-cai-dat.md) mục 3.12).

### 3.7 Gửi đi

`notify` là một vòng riêng trong `jobs`, không phải việc nền: nó phải gửi được trong vài giây, và một kênh treo không được chặn kênh khác. Mỗi kênh một goroutine.

```text
nhận tin tới hạn (FOR UPDATE SKIP LOCKED), tăng attempts và ĐẨY next_attempt_at đi trước  →  commit
gửi, có hạn 20 giây
  được   →  sent_at, kênh: failures = 0, last_ok_at
  hỏng   →  failures + 1; cả kênh lùi 10 giây × 2ⁿ, trần 15 phút; thử mãi
chết giữa hai bước  →  tới next_attempt_at thì gửi lại, cùng mã: có thể trùng, không bao giờ thiếu
failures = 3  →  kênh đỏ: sự cố gấp "channel-down:<tên>"; các tin nó còn nợ được chép sang mọi kênh khác
trên 20 tin chờ  →  gom thành một tin: tổng số và 20 mã đầu
```

- **Ai viết SQL:** chỉ `notify`, qua `TellIssues` và `TellAlerts`, chạy trong giao dịch của người gọi. `monitor` và `detect` chỉ khai một hàm "báo tin"; `app` nối hàm đó vào `notify`, nên ba gói vẫn không import nhau.
- **Cảnh báo:** tin được ghi trong đúng giao dịch ghi cảnh báo. Chỉ cảnh báo **mới** có tin; số đếm tăng thêm thì không. Cùng cửa sổ chạy lại trúng `UNIQUE (channel_id, kind, ref_id)` nên không sinh tin thứ hai. Hộp thư chờ từ chối thì cảnh báo và mốc của luật cũng không ghi (ticket 33).
- **Nội dung:** tên luật, mức, thực thể, số sự kiện, giờ, nguồn, mã. Không bao giờ có dòng log (G2-8). Xuống dòng và ký tự điều khiển bị thay trước khi vào tiêu đề thư (T-04).
- **Bí mật của kênh** nằm trong `secret_sealed`: AES-256-GCM (gói `secretbox`), khoá là `SIEM_INSTALL_KEY`, đi từ `secrets.env` như mọi bí mật khác của bản cài; dữ liệu kèm là mã kênh và `target`. Đổi đích mà không nhập lại bí mật thì không mở được: chặn việc lái một token đang có sang máy khác (ca nano số 18).
- **Dấu của khoá** ở `siem.install.key_check`: `siemctl migrate up` ghi lần đầu, và từ đó từ chối mọi khoá khác. Nhờ vậy gõ nhầm khoá lúc dựng lại máy thì biết ngay, không phải tới lần gửi đầu tiên. Bản cài cũ được `deploy/single/missing-secrets.sh` (trước 3A là `install-key.sh`) thêm khoá khi lên bản mới; script không bao giờ thay khoá đang có.
- **Đích của email** là một dòng: `smtp://người-dùng@máy:cổng/người-nhận`, thêm `?from=` khi khác tên đăng nhập. Không bao giờ có mật khẩu trong đó. Đổi máy chủ, tên đăng nhập hay người nhận đều là đổi đích, nên phải nhập lại mật khẩu. Cổng 465 là TLS từ đầu, mọi cổng khác là STARTTLS; máy chủ không nói TLS thì không gửi.
- **Quãng lùi nằm ở kênh.** Lùi theo từng tin thì hai mươi tin chờ là hai mươi lần gõ sai mật khẩu mỗi lượt. Sửa kênh, `notify retry` hay `notify test` thì thử lại ngay.
- **Lệnh của người thắng lần gửi đang bay.** Lần gửi đó hỏng sau khi có lệnh thì nó nói về mật khẩu hay mạng của lúc trước lệnh: không đếm là kênh hỏng, không ghi quãng lùi, nhịp kế thử lại. Nhận ra bằng mốc giữ mà lúc nhận tin đã ghi lên từng tin: mốc đổi là đã có người đụng vào. `notify test` không đổi tin nào khác, nên dấu của nó là một tin thử chưa ai gửi.
- **Khoá kênh trước, tin sau,** ở mọi giao dịch ghi cả hai bảng. Ngược nhau thì hai bên chờ nhau và PostgreSQL giết một bên; bên đó là câu ghi "đã gửi" thì người nhận có hai thư.
- **Tin cũng có quãng lùi riêng,** theo số lần chính nó đã thử, và tin chờ quãng dài hơn trong hai quãng. Kênh gửi được một tin là hết lùi; một tin mà bên nhận không bao giờ nhận sẽ đứng đầu hàng mãi nếu nó không tự lùi ra sau.
- **Tắt một kênh** (`notify update -enabled=false`) thì tin nó còn nợ được giao cho mọi kênh khác đang bật. Không còn kênh nào thì tin nằm lại, và lệnh nói còn bao nhiêu.
- **Một tin được giữ một phút** cho người đang gửi nó (hạn gửi là 20 giây). Chết giữa chừng thì sau một phút tin tới hạn lại.
- **`siemctl notify test`** đưa tin thử vào outbox và chờ `jobs` gửi, tối đa 40 giây, vì thứ cần biết là khoá, mạng và mật khẩu ở chỗ `jobs` chạy. Hỏng, hết hạn hay Ctrl-C thì tin thử bị bỏ.
- **Loại lỗi** lưu ở kênh là một từ (`smtp-535`, `timeout`, `blocked`, `secret-unreadable`…), không bao giờ là câu của máy chủ thư: câu đó hay chép lại địa chỉ (T-17).
- **Ba kênh HTTP:**

| Loại | Đích | Bí mật | Thân |
|---|---|---|---|
| `telegram` | Mã cuộc trò chuyện, hay `@tên` | Token của bot | Chữ thuần, không `parse_mode`, tối đa 4.000 đơn vị UTF-16. Mặc định chỉ nhận cảnh báo từ mức 4 và sự cố gấp |
| `slack` | `hooks.slack.com` | Cả địa chỉ webhook | `text`, đã thoát `&`, `<`, `>` |
| `webhook` | Chỉ `https://máy`; `http` chỉ tới IP nội bộ viết thẳng | Cả địa chỉ, rồi khoá ký từ 16 ký tự | JSON có `version`, kèm `Siem-Go-Delivery` và `Siem-Go-Signature: t=<giây>,v1=<HMAC-SHA256 của "giây.thân">` |

- **Địa chỉ webhook là bí mật** vì phần lớn dịch vụ để token trong đường dẫn. `siemctl` hỏi nó ở ô không hiện chữ, không nhận trên dòng lệnh; từ script thì một dòng stdin `địa-chỉ khoá-ký`. `notify list` chỉ in tên máy.
- **Bị từ chối thẳng thì đỏ ngay:** HTTP 4xx (trừ 408, 429), SMTP 5xx, không mở được bí mật, máy chủ thư không có TLS. Thử thêm hai lần không cho biết gì hơn.
- **Bên nhận bảo chờ thì cả kênh lẫn tin chờ đúng chừng ấy,** tối đa một giờ: `parameters.retry_after` của Telegram, `Retry-After` tính bằng giây ở nơi khác.
- **Kênh khác nhận thay** hai cách: mỗi lần kênh đỏ hỏng thêm thì chép phần nó còn nợ; và tin mới sinh ra lúc có kênh đỏ thì ghi luôn cho mọi kênh, nếu kênh đỏ đáng lẽ nhận tin đó và chưa gửi xong nó. Điện thoại đỏ thì hộp thư không nhận thêm gì, vì nó vốn đã nhận hết.
- **`channel-down:<tên>`** do việc nền `channel-check` báo mỗi phút, và đi qua `issues` như mọi sự cố.
- **Lỗi của `net/http` chép cả URL,** mà URL của Slack và Telegram là bí mật. Bóc `*url.Error` như `chquery` đã làm.

### 3.8 HTTP ra ngoài

`platform/egress` trả một `http.Client` duy nhất cho mọi lời gọi ra Internet: hạn 20 giây, không theo chuyển hướng, không đọc proxy từ môi trường, và `Dialer.Control` từ chối địa chỉ nội bộ sau khi đã phân giải tên. Danh sách chặn như ở kế hoạch 2.8. `s3x` và `chquery` không đi qua đây: đích của chúng do người vận hành khai, và ở lab chính là loopback.

- `egress.Client` có `Do` cho HTTP và `DialContext` cho giao thức khác (gửi thư), cùng một phép kiểm. IPv4 viết trong IPv6, NAT64, 6to4 và Teredo cũng bị chặn; NAT64 trỏ tới địa chỉ công cộng thì qua.
- `Do` bóc URL ra khỏi mọi lỗi, nên người gọi không phải nhớ (T-11).
- `egress.allow` nằm ở cấu hình của máy, tối đa /16 (IPv4) hay /48 (IPv6) mỗi dải. Người khai được kênh gửi không tự mở được mạng nội bộ.
- `forbidigo` cấm `http.Client`, `http.Transport` và `http.Get` ở mọi gói khác.

### 3.9 Chuông canh

`notify` gửi `POST` rỗng mỗi 60 giây tới `notify.heartbeat_url` (`SIEM_NOTIFY_HEARTBEAT_URL`, chỉ nhận `https`), chỉ khi cả ba điều này đúng: PostgreSQL vừa ghi được, `issues` đã chạy xong một lượt trong 2 phút, và có ít nhất một kênh không kẹt quá 15 phút. Hai điều đầu là một: `issues` ghi PostgreSQL ở mỗi lượt. Kẹt là đang hỏng **và** còn nợ một tin già hơn 15 phút: máy vừa bật, tin của tối qua đang chờ mà kênh chưa hỏng lần nào, thì chưa phải kẹt. Chưa khai kênh nào thì nhịp vẫn đi. Thiếu một điều thì im, và bên ngoài sẽ báo.

**Tạm dừng khi máy tắt hay ngủ.** `deploy/single/heartbeat-pause.sh <thư mục cài>` gọi lệnh tạm dừng của Healthchecks.io bằng khoá `SINGLE_HEARTBEAT_API_KEY`; mã mục canh lấy từ địa chỉ nhịp, nên chỉ làm được với `https://hc-ping.com/<mã>`. Khoá đi vào `curl` qua stdin. Không có lệnh bật lại: nhịp kế tiếp bật chuông, miễn mục canh để `manual_resume` tắt. Hai unit gọi script: `siem-go-heartbeat-pause.service` làm việc ở `ExecStop` và đứng `Before=docker.service siem-go.service`, nên lúc tắt máy nó chạy sau khi không còn nhịp nào; `siem-go-heartbeat-sleep.service` chạy trước `sleep.target`. Không unit nào gắn vào việc dừng `siem-go.service`: `docker compose down` vẫn làm chuông kêu. Người vận hành bật hai unit bằng `sudo systemctl enable`, chỉ khi đã khai chuông.

### 3.10 `siemctl smoke`

Bảy chặng, mỗi chặng một câu hỏi có hoặc không: cửa nhận trả 200; bản ghi ở `ingest.raw`; đã chuẩn hoá; đã vào kho; tìm thấy bằng `siemctl query`; luật thử đã kêu; thông báo thử đã ở outbox và được gửi. Hỏng ở đâu thì in chặng đó, lệnh nên xem tiếp, và thoát mã 1. Luật thử chỉ nhận nguồn `smoke`; lệnh tự đóng cảnh báo nó tạo ra.

Khi viết mã:

- **Luật thử là `content/rules/thu-duong-di.yaml`,** mức thấp nhất, chạy mỗi 30 giây, đi kèm mọi bản cài. Nó loại sự kiện thử của mục 3.3 bằng tên máy.
- Mã sự kiện và mã cảnh báo tính trước khi gửi, nên không chặng nào nhầm với lần thử trước.
- **Chặng 7 đòi mọi kênh đang bật gửi được:** kênh nhận mức thấp nhất thì phải gửi tin về chính cảnh báo thử, kênh chỉ nhận mức cao thì nhận một tin thử. Chưa khai kênh nào là hỏng.
- **Mỗi lần hỏi có ba kết cục:** đạt, chưa tới, hỏng hẳn. `TestSmoke_StopsAtTheBrokenStage` phá đủ bảy chặng theo cả ba kiểu, bằng chặng giả; bài E2E phá bằng tiến trình thật và chỉ tới được chặng 1, 3, 4, 6, 7.
- Lệnh đóng mọi cảnh báo còn mở của luật thử, kể cả của lần trước dừng giữa chừng.
- Cần mục `probe.*` như `jobs`, tài khoản quản trị PostgreSQL, tài khoản đọc ClickHouse và Kafka. `-wait` thay hạn của mọi chặng.
- Đo trên lab: bốn chặng đầu 2 giây, tới cảnh báo 35 giây, tới khi mọi kênh gửi xong 40 giây.

### 3.11 Luật chạy trễ

Mỗi phút, việc `rule-check` của gói `detect` đọc `siem.rule_state` và `siem.rule_gaps`, là hai bảng `detect` đã ghi từ giai đoạn 1:

| Khoá | Điều kiện | Loại |
|---|---|---|
| `rule-late:<luật>` | Mốc cũ hơn chu kỳ của luật 5 phút, tính theo mục 3.2; luật vừa bật lại thì tính từ lúc bật (LLD 09 mục 3.1) | Nhẹ; từ 1 giờ là gấp |
| `rule-disabled:<luật>` | Luật đã bị ngắt vì sập hay hết giờ nhiều lần | Gấp: từ đó không gì tự bật lại nó |
| `rule-gap:<luật>` | Có khoảng hở mới trong 24 giờ qua | Nhẹ; tự đóng sau 24 giờ |

Kế hoạch viết "chậm hơn chu kỳ cộng 60 giây quá 1% số lần". Đếm phần trăm thì phải lưu từng lần chạy của từng luật; mốc cũ 5 phút thì không phải lưu gì. Cái mất: luật chậm vài phút, lặp đi lặp lại, không thành sự cố, chỉ thấy ở `siem_detect_mark_age_seconds`. Từ 4 luật cùng trễ thì gom thành một sự cố `rule-late:many`, vì nguyên nhân gần như chắc chắn là kho. Luật bị ngắt và khoảng hở cũng gom như vậy: tắt máy năm ngày thì mọi luật cùng có một khoảng hở. Luật đã gỡ khỏi tệp hay đang tạm dừng thì không xét, kể cả khoảng hở cũ của nó.

### 3.12 Hàng đợi sắp đầy

`ingest` và `normalizer` đã đo mức đầy, nhưng chúng không được cần tới PostgreSQL (INV-15), nên không mở sự cố được. Việc nền `queue-check` của `jobs` tự đo lấy, bằng chính `kafkax.Fill` ở chế độ chỉ đọc: không gắn vào producer nào, không đăng ký số đo, tệp nhớ riêng ở `state_dir/jobs`. Khoá là `queue-filling:<topic>`, tên topic không có tiền tố. Hai hàng đợi cùng không đo được thì là một sự cố `queue-unmeasured`: nguyên nhân luôn là Kafka.

| Điều kiện, ở `ingest.raw` hay `events.norm` | Loại |
|---|---|
| Từ 50%, hoặc dự báo chạm ngưỡng dừng trong 6 giờ | Nhẹ |
| Từ 80%, hoặc người ghi phải dừng | Gấp |
| Không đo được quá 5 phút | Gấp |

Con số có thể lệch với `ingest` vài phần trăm, vì `jobs` không thấy phần còn nằm trong bộ đệm của `ingest`. Nó chỉ để báo, không để dừng ai.

Chưa đo được, hay số đã cũ quá 5 phút, là "không biết": `queue-filling` của hàng đợi đó giữ nguyên như lượt trước, kể cả khi `jobs` vừa khởi động lại.

### 3.13 Mốc đối soát đứng

Kế hoạch và [ADR-0024](../adr/0024-dinh-danh-on-dinh-va-doi-soat.md) có báo động "mốc đối soát chậm hơn 1 giờ". Việc nền `watermark-check` của gói `reconcile` làm nó: mỗi phút đọc `siem.reconcile_state` của topic mà lượt đối soát tốt gần nhất làm việc trên đó.

| Khoá | Điều kiện | Loại |
|---|---|---|
| `reconcile-late` | Một partition không được kiểm tới offset đã chốt quá 1 giờ siem-go chạy, tính theo mục 3.2 | Nhẹ; từ 24 giờ là gấp |

- Đây là lưới sau cùng của INV-12, cho trường hợp đối soát chạy tốt mà mốc không đi, vì một lý do chưa ai nghĩ tới. Nó đứng riêng và chỉ đọc PostgreSQL, để việc đối soát không tự chấm điểm cho mình.
- Partition chưa đuổi kịp lần nào thì không có `verified_time`; giờ việc canh thấy nó lần đầu được giữ trong báo cáo của chính việc canh, nên không đổi lược đồ.
- Một nguyên nhân, một tin: `reconcile-stuck` và `job-late:reconcile` che nó; nó che `archive-late`, vì bản lưu chỉ đi theo mốc. Cả `reconcile-late` lẫn `archive-late` vì thế đợi 6 phút trước khi được nói.
- Chưa có lượt đối soát tốt nào thì việc canh im; `job-late:reconcile` nói thay.
- **Cái mất của việc che:** che theo loại sự cố, không theo partition. Hai chuyện độc lập cùng lúc (một chỗ thiếu không bù được ở partition này, mốc đứng vì chuyện khác ở partition kia) thì chuyện sau đợi tới lời nhắc 24 giờ; `siemctl issues` vẫn in đủ ngay.
- **Không thấy được:** partition mà nhóm đọc không còn offset đã chốt thì đối soát coi là đã kiểm tới nơi. Nguyên nhân thực tế của chuyện đó là `event-sink` không chạy lâu ngày, và khi đó `store-late` đã nói.
- Mức gấp ở 24 giờ là chọn theo `archive-late`: kế hoạch chỉ nêu ngưỡng 1 giờ. ADR-0024 còn nêu hạn chót 72 giờ; hạn đó không còn đúng từ khi Kafka thôi xoá theo giờ (khối 2.2).

## 4. Dữ liệu

Đã chạy trên PostgreSQL 18.7, trong một database trống, ngày 25/12/2026.

```sql
CREATE TABLE siem.health_issues (
    id         uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    issue_key  text        NOT NULL CHECK (issue_key ~ '^[a-z][a-z0-9:._-]{2,199}$'),
    origin     text        NOT NULL,             -- việc đã thấy; chỉ nó đóng được
    urgent     boolean     NOT NULL,
    summary    text        NOT NULL,             -- không bao giờ có nội dung log (T-17)
    opened_at  timestamptz NOT NULL DEFAULT now(),
    seen_at    timestamptz NOT NULL DEFAULT now(),
    urgent_at  timestamptz,                      -- khác NULL: đã từng gấp, và đã báo là gấp
    closed_at  timestamptz
);
CREATE UNIQUE INDEX health_issues_open_idx ON siem.health_issues (issue_key) WHERE closed_at IS NULL;

CREATE TABLE siem.notify_channels (
    id            uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    name          text        NOT NULL UNIQUE CHECK (name ~ '^[a-z][a-z0-9-]{0,31}$'),
    kind          text        NOT NULL CHECK (kind IN ('email', 'webhook', 'slack', 'telegram')),
    target        text        NOT NULL CHECK (target <> ''), -- không bao giờ có bí mật
    secret_sealed bytea,
    min_severity  smallint    NOT NULL DEFAULT 1 CHECK (min_severity BETWEEN 1 AND 5),
    urgent_only   boolean     NOT NULL DEFAULT false,
    enabled       boolean     NOT NULL DEFAULT true,
    failures      integer     NOT NULL DEFAULT 0, -- liên tiếp; từ 3 là đỏ
    retry_at      timestamptz,                    -- chưa tới lúc này thì kênh không được thử
    last_ok_at    timestamptz,
    last_error    text,                           -- chỉ loại lỗi (T-17)
    created_at    timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE siem.outbox (
    id              uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    channel_id      uuid        NOT NULL REFERENCES siem.notify_channels, -- còn tin thì không xoá được kênh
    kind            text        NOT NULL CHECK (kind IN ('alert', 'issue', 'test')),
    ref_id          text        NOT NULL,         -- mã cảnh báo; hoặc '<mã sự cố>:open|urgent|remind'
    payload         jsonb       NOT NULL,
    attempts        integer     NOT NULL DEFAULT 0,
    next_attempt_at timestamptz NOT NULL DEFAULT now(),
    sent_at         timestamptz,
    dropped_at      timestamptz,                  -- chỉ người vận hành: `notify drop`, hay tắt kênh
    created_at      timestamptz NOT NULL DEFAULT now(),
    UNIQUE (channel_id, kind, ref_id)
);
CREATE INDEX outbox_due_idx ON siem.outbox (channel_id, next_attempt_at) WHERE sent_at IS NULL AND dropped_at IS NULL;

CREATE TABLE siem.run_spans (
    started_at   timestamptz PRIMARY KEY,
    last_tick_at timestamptz NOT NULL CHECK (last_tick_at >= started_at)
);
CREATE TABLE siem.probe_buckets (
    bucket  timestamptz PRIMARY KEY,              -- đầu của 5 phút
    sent    integer NOT NULL DEFAULT 0,
    refused integer NOT NULL DEFAULT 0 CHECK (refused <= sent),
    late    integer NOT NULL DEFAULT 0 CHECK (late <= sent)
);
ALTER TABLE siem.sources ADD COLUMN silent_after interval DEFAULT '8 minutes' CHECK (silent_after >= interval '2 minutes');
CREATE TABLE siem.source_seen (
    source_id   text PRIMARY KEY REFERENCES siem.sources,
    last_at     timestamptz NOT NULL
);
CREATE TABLE siem.source_gaps (                   -- quãng im dài nhất mỗi ngày, giữ 7 ngày, cho gợi ý ngưỡng
    source_id text     NOT NULL REFERENCES siem.sources,
    day       date     NOT NULL,
    longest   interval NOT NULL,
    PRIMARY KEY (source_id, day)
);
```

Quyền: `siem_app` không xoá được dòng nào ở `health_issues` và `outbox`, ở `health_issues` chỉ sửa được `urgent`, `summary`, `seen_at`, `urgent_at`, `closed_at`, và trong `notify_channels` chỉ sửa được `failures`, `retry_at`, `last_ok_at`, `last_error`. Ở `outbox` nó chỉ sửa được `attempts`, `next_attempt_at`, `sent_at`. Chiếm được `jobs` thì không giấu được một sự cố đã mở, và không thêm được kênh gửi ra ngoài.

Đồng bộ sự cố của một `origin` ($1) với danh sách đang đúng ($2, JSON) là một câu, `syncIssues` trong `internal/monitor/issues.go`. Nó dùng `old` của PostgreSQL 18 để biết dòng nào vừa thêm.

```sql
WITH seen AS (
    SELECT key, bool_or(urgent) AS urgent, string_agg(text, '; ' ORDER BY text) AS text
    FROM jsonb_to_recordset($2::text::jsonb) AS p(key text, urgent boolean, text text) GROUP BY key
), closed AS (
    UPDATE siem.health_issues AS i SET closed_at = now()
    WHERE i.origin = $1 AND i.closed_at IS NULL AND NOT EXISTS (SELECT FROM seen s WHERE s.key = i.issue_key)
    RETURNING i.issue_key, i.urgent, 'closed' AS change
), raised AS (
    INSERT INTO siem.health_issues AS i (issue_key, origin, urgent, summary, urgent_at)
    SELECT key, $1, urgent, text, CASE WHEN urgent THEN now() END FROM seen
    ON CONFLICT (issue_key) WHERE closed_at IS NULL DO UPDATE
    SET seen_at = now(), summary = excluded.summary, urgent = i.urgent OR excluded.urgent, urgent_at = coalesce(i.urgent_at, excluded.urgent_at)
    WHERE i.origin = excluded.origin
    RETURNING i.issue_key, i.urgent, CASE WHEN old.id IS NULL THEN 'opened' WHEN i.urgent AND NOT old.urgent THEN 'urgent' END AS change
)
SELECT issue_key, urgent, change FROM closed
UNION ALL SELECT issue_key, urgent, change FROM raised WHERE change IS NOT NULL ORDER BY issue_key;
```

Rồi trong cùng giao dịch, `notify` ghi tin. `$1` là loại tin, `$2` là các tin, `$3` là số lần hỏng để coi là đỏ. Cảnh báo có `severity`, sự cố thì không:

```sql
INSERT INTO siem.outbox (channel_id, kind, ref_id, payload)
SELECT c.id, $1, n.ref, n.payload
FROM jsonb_to_recordset($2::text::jsonb) AS n(ref text, urgent boolean, severity integer, payload jsonb) CROSS JOIN siem.notify_channels AS c
WHERE c.enabled AND (CASE WHEN n.severity IS NULL THEN n.urgent OR NOT c.urgent_only ELSE n.severity >= c.min_severity END OR EXISTS (
    SELECT FROM siem.notify_channels AS red WHERE red.enabled AND red.failures >= $3
        AND CASE WHEN n.severity IS NULL THEN n.urgent OR NOT red.urgent_only ELSE n.severity >= red.min_severity END
        AND NOT EXISTS (SELECT FROM siem.outbox AS o WHERE o.channel_id = red.id AND o.kind = $1 AND o.ref_id = n.ref AND (o.sent_at IS NOT NULL OR o.dropped_at IS NOT NULL))))
ON CONFLICT DO NOTHING;
```

Tuổi chỉ tính lúc siem-go chạy, từ mốc $1. Đã thử với hai khoảng chạy cách nhau 8 giờ: hỏi từ 13 giờ trước thì ra 5 giờ.

```sql
SELECT coalesce(sum(upper(o) - lower(o)), '0')
FROM (SELECT tstzrange(started_at, last_tick_at) * tstzrange($1, now()) AS o FROM siem.run_spans WHERE last_tick_at > $1) s
WHERE NOT isempty(o);
```

## 5. Trần

| Trần | Giá trị | Chạm thì | Số từ đâu |
|---|---|---|---|
| Nhịp của `issues` | 30 giây | | NFR-27: 8 phút im, cộng 1 phút hỏi kho, 30 giây nhịp, vài giây gửi, vẫn dưới 10 phút |
| Việc nền trễ | 3 chu kỳ, sàn 5 phút; gấp từ 6 chu kỳ, sàn 1 giờ | Sự cố `job-late:<việc>` | Đoán |
| Nghỉ bao lâu thì tính là không chạy | 2 phút | Mở dòng mới trong `run_spans` | Bốn nhịp lỡ |
| Tin chờ trong một kênh | 20 | Gom thành một tin | Kế hoạch, đoán |
| Thân một tin | 20 KB; Telegram 4.000 ký tự | Cắt, có dòng "đã cắt" | `sendMessage` nhận tối đa 4.096 |
| Lùi khi gửi hỏng | 10 giây tới 15 phút | Thử mãi | Kế hoạch |
| Hạn một lần gửi | 20 giây | Tính là hỏng | Đoán |
| Số nguồn canh trong một lượt | Không chặn | | `source_seen` một dòng mỗi nguồn, `source_gaps` bảy |
| `probe_buckets` | 28 ngày, 8.064 dòng | Xoá dòng cũ | Cửa sổ của NFR-19 |
| Tin gom trong một lần | 5.000 | Phần còn lại gom ở lần sau | Đoán |
| Hệ quả đợi nguyên nhân | 6 phút | Được nói như một chuyện riêng | Đo: `search-late` mở sau 2 phút, `store-late` sau 6 |
| Nguyên nhân đã đóng còn che hệ quả | 10 phút; 45 phút với `search-late` | Như trên | Luật đuổi kịp trong một phút (đo); cửa sổ ngắn 30 phút của ngân sách lỗi, tròn lên 35 |
| Cửa nhận thông bao lâu rồi mới đổ cho nguồn | 5 phút | | Bộ chuyển log gửi lại trong một hai phút |
| Dòng đã gửi trong `outbox` | **Chưa có trần** (TD-40) | Bảng lớn dần, khoảng 1 KB mỗi tin mỗi kênh | Nghìn tin một ngày là 0,4 GB một năm |

## 6. Khi lỗi

| Tình huống | Người dùng thấy | Bên trong |
|---|---|---|
| PostgreSQL chết | Chuông canh báo sau khoảng 3 phút | Không mở, không gửi được gì; nhịp chuông ngừng |
| ClickHouse chết | Một tin "log chưa vào kho" sau 6 phút (đo 26/12/2026), đóng 1 phút sau khi kho sống lại | Nguồn im đứng yên, không mở không đóng |
| Hai thứ trên kéo theo luật trễ và việc nền trễ | Không thêm tin nào; `siemctl issues` in đủ | Bảng nguyên nhân ở mục 3.1 |
| Kafka chết | Một tin "nhận log hỏng" sau khoảng một phút rưỡi; siem-go vừa bật dưới 5 phút thì chờ đủ 30 mẫu | Sự kiện thử bị 503 hay không được trả lời |
| `jobs` chết | Chuông canh báo | Không gì khác báo được |
| Một kênh hỏng | Tin tới bằng kênh kia, kèm sự cố `channel-down` | Kênh đỏ vẫn thử lại; được một lần là hết đỏ |
| Mọi kênh hỏng quá 15 phút | Chuông canh báo | Nhịp ngừng dù siem-go còn sống |
| Mất Internet | Chuông canh báo | Tin nằm trong outbox, có mạng lại thì gửi |
| Máy tắt êm 8 giờ | Không tin nào từ siem-go. Đã khai chuông và bật unit ở mục 3.9 thì chuông tạm dừng; chưa bật thì chuông canh báo | Tuổi trừ khoảng nghỉ |
| Máy mất điện | Chuông canh báo | Không kịp tạm dừng |
| Đồng hồ máy nhảy lùi | `siemctl issues` nói "chưa biết" vài giây rồi thôi | Giờ hẹn xa hơn một chu kỳ là giờ của đồng hồ cũ, nên việc nền và luật chạy ngay. Mốc của luật ở tương lai thì mỗi lần chạy xét một chu kỳ gần nhất, tới khi đồng hồ đuổi kịp mốc. `last_tick_at` không lùi. Việc đang hỏng suốt quãng đó thì `job-late` tới muộn bằng đúng quãng lùi |

## 7. Quan sát

| Metric | Nhãn | Ý nghĩa |
|---|---|---|
| `siem_issues_open` | `urgent` | Số sự cố đang mở |
| `siem_outbox_waiting`, `siem_outbox_oldest_seconds` | `channel` | Tên kênh do người vận hành đặt, số lượng có hạn |
| `siem_notify_total` | `channel`, `result` = `ok`, `error` | |
| `siem_probe_total` | `result` = `ok`, `refused`, `late` | |
| `siem_probe_seconds` | | histogram từ lúc gửi tới lúc tìm thấy |
| `siem_unstored_age_seconds` | | Tuổi của bản ghi cũ nhất chưa vào kho; `NaN` khi không hỏi được |
| `siem_normalize_records_total`, `siem_normalize_parse_errors_total` | thêm `source` | Tên nguồn chỉ do người quản trị tạo, nên nhãn có hạn (T-17) |
| `siem_heartbeat_last_ok_age_seconds` | | |

Tệp luật Prometheus mẫu là `deploy/lab/prometheus-rules.yml`, cho ai đã có sẵn Alertmanager. siem-go không cần nó. Bảng Grafana là `deploy/lab/grafana/dashboards/siem-go.json`; nó đọc được cả bản chạy từ cây mã lẫn bản cài kiểu một máy trên cùng máy.

## 8. Chuyển đổi từ mã hiện có

Mỗi dòng một ticket, tự chạy thử được, cây xanh sau mỗi dòng.

| Ticket | Việc |
|---|---|
| 27 | `00008_su_co.sql`; việc `issues`, `siemctl issues`; mọi sự cố của nửa đầu tự có mặt |
| 28 | `run_spans`, tuổi chỉ tính lúc chạy; `job-late` cho cả việc chưa chạy lần nào |
| 29 | `platform/egress`, bảng 20 địa chỉ của T-37 |
| 30 | `platform/secretbox`, `SIEM_INSTALL_KEY`; phiếu khôi phục có thêm một mục |
| 31 | `notify`: outbox, vòng gửi, kênh email; `siemctl notify` |
| 32 | Telegram, Slack, webhook; kênh đỏ và nhận thay |
| 33 | Cảnh báo của `detect` vào outbox |
| 34 | Nguồn `smoke`, việc `probe`, ngân sách lỗi |
| 35 | Bản ghi chưa vào kho; dự báo đĩa; luật trễ; hàng đợi |
| 36 | Nguồn im lặng, `siemctl source health`, nhãn nguồn ở số đo của `normalize` |
| 37 | Chuông canh, unit tạm dừng |
| 38 | `siemctl smoke` |
| 39 | Bài "báo động nào cũng kêu được", dashboard, bỏ Jaeger |
| 40 | Bật trên bản cài hằng ngày; bài thoát 4, 5, 7 |

## 9. Test

Theo từng khối ở [kế hoạch](../ke-hoach/giai-doan-2.md#28-gửi-thông-báo), cùng mã `INV`, `NFR`, `T` và ca nano đã nêu ở đó. Thêm:

| Kiểm | Tên |
|---|---|
| Không biết thì đứng yên | `TestIssues_FailedJobClosesNothing_INV06` |
| Việc khác không đóng hộ | `TestIssues_OriginOwnsItsIssues` |
| Nhẹ thành gấp | `TestIssues_EscalationReachesUrgentOnly` |
| Nghỉ giữa quãng đang xét | `TestRunSpans_GapInTheMiddle` |
| Kênh đỏ còn nợ tin | `TestChannel_RedHandsOverBacklog`, `TestIssues_RedChannelIsReplaced` |
| Bí mật trong URL không vào lỗi | `TestNotify_ErrorsHideURL_T11` |
| Mốc đối soát đứng là nhẹ, rồi gấp, chỉ tính lúc chạy, và không thành tin thứ hai khi đã có nguyên nhân | `TestWatermarkCheck_INV12`, `TestIssues_StalledWatermarkIsOneMessage` |
| Kho trễ không phải nguồn im | `TestSilence_StoreDownIsNotSilence` |
| Lịch sử sự kiện thử qua lần khởi động lại | `TestProbe_RefusedSurvivesRestart` |
| Sự kiện thử đi hết đường thật | `TestE2E_ProbeFindsItsOwnEvent` |
| Chỉ có nhịp khi còn báo được cho người | `TestHeartbeat_StopsWhenBlind`, `TestHeartbeat_BodyIsEmpty_T11` |
| Từng chặng của `siemctl smoke` hỏng được | `TestSmoke_StopsAtTheBrokenStage` (đủ bảy, chặng giả), `TestSmoke_EachStageCanFail` (tiến trình thật) |
| Báo động nào cũng có bài, có kịch bản diễn tập và có dòng trong bảng; số đo của bảng Grafana có thật; khoá cấu hình nào cũng được dùng | `TestAlarms_EveryOneCanFire`, `TestDashboards_MetricsExist`, `TestConfig_EveryKeyIsRead` |
| Mỗi báo động thành một tin thật trên bản cài thử (bài thoát 7; chạy tay, không nằm trong CI, TD-43) | `TestDrill_EveryAlarmSendsAMessage_INV06`, qua `make alarm-drill` |
| Đổi đích của kênh | `TestChannel_NewTargetNeedsSecret_Nano18` |
| `siem_app` không xoá, không thêm kênh | `TestNotify_AppCannotHide` |
| Chết giữa lúc gửi và lúc ghi | `TestOutbox_KillBetweenSendAndMark`, `TestOutbox_KillBeforeSend` |
| Sự cố và tin cùng một giao dịch | `TestIssues_SameTxAsMessage_INV05` |
| Một nguyên nhân một tin; kênh vừa khai nghe đúng một lần | `TestIssues_OneCauseOneMessage`, `TestIssues_SearchLateOutlivesItsCause`, `TestIssues_NewChannelHearsOnce` |
| Ai nhận tin nào; tắt kênh thì tin sang kênh khác | `TestTell_WhoGetsWhat`, `TestChannel_DisabledHandsOverDebt` |
| Không biết thì giữ nguyên | `TestQueueProblems_INV06`, `TestDiskReport_Next_INV06` |
| Cửa nhận từ chối không phải là nguồn im | `TestSilence_ClosedDoorIsNotSilence`, `TestReceivedAt` |
| Đồng hồ máy bị chỉnh lùi | `TestRunner_ClockGoesBack`, `TestStateStore_ClockGoesBack` |
| Cảnh báo và tin cùng một giao dịch | `TestOutbox_SameTxAsAlert_INV05` |
| Bên ghi và bên gửi hiểu payload như nhau | `TestLetters_FromRealWriters` |
| Mật khẩu sai không bị gõ lại theo số tin | `TestChannel_BacksOffAsAWhole` |

## 10. Phương án đã loại

| Phương án | Vì sao loại |
|---|---|
| Mỗi việc tự mở, tự đóng sự cố của mình | "Một sự cố một tin" phải đúng ở mười chỗ; và việc đã chết thì không ai đóng hay báo hộ |
| `LISTEN/NOTIFY` để gửi ngay | Mất kết nối là mất tín hiệu, nên vẫn phải quét. Quét mỗi 5 giây là đủ |
| Đặt lại đồng hồ khi khởi động | `jobs` sập mỗi 5 phút thì không báo động nào bao giờ kêu |
| Thư viện gửi thư của bên thứ ba | `net/smtp` đủ dùng, và là thứ đáng tự nối một lần |
| Prometheus tính báo động | G2-5: thêm hai dịch vụ mà vẫn cần chuông canh |

## 11. Việc còn mở

- Phải thử trước khi duyệt: một thư SMTP thật và một tin Telegram thật từ laptop này; lệnh tạm dừng Healthchecks.io chạy được lúc `shutdown.target`, khi mạng có thể đã tắt.
- Khoá bản cài đã lên phiếu khôi phục, mục 6. Phiếu in ở ticket 22 chưa có nó: phải in lại, và tới lúc đó có một sự cố nhẹ `kit-unchecked`.
- Chưa có lệnh đổi khoá bản cài. Mất khoá thì nhập lại bí mật của từng kênh, sau khi quản trị xoá dấu cũ bằng `UPDATE siem.install SET key_check = NULL`.
- Healthchecks.io và Telegram cần tài khoản của ddevtk.

## 12. Cần ddevtk xem

| # | Chỗ | Được | Cái mất |
|---|---|---|---|
| A | Sự cố nhẹ thành gấp thì gửi tin thứ hai | Điện thoại biết khi một chuyện nhỏ kéo dài thành chuyện lớn | Hộp thư có hai thư cho cùng một sự cố |
| B | Việc không chạy được thì sự cố cũ của nó đứng yên | Không tự đóng đúng lúc hệ đang hỏng | Một sự cố đã hết có thể còn mở tới khi việc đó chạy lại được |
| C | Đóng thì không gửi tin | Ít thư | Muốn biết đã hết chưa thì phải gõ `siemctl issues` |
| D | `jobs` cầm khoá bản cài, tức mở được bí mật của mọi kênh | Không thêm tiến trình | Chiếm được `jobs` là gửi được tin giả bằng kênh của bạn |
| E | Mọi kênh kẹt 15 phút thì ngừng nhịp chuông, dù siem-go còn sống | Không có lúc nào hỏng mà không ai biết | Nhà mạng chặn Telegram và hộp thư cùng lúc thì có một báo động từ Healthchecks.io |
| F | Bỏ trống `silent_after` là không canh nguồn đó | Máy in không làm phiền | Người quên đặt lại thì nguồn đó im mãi không ai biết; `source health` ghi rõ "không canh" |
| G | Luật trễ xét bằng tuổi của mốc, không bằng phần trăm số lần (mục 3.11) | Không phải lưu lịch sử chạy của từng luật | Luật chậm vài phút lặp đi lặp lại thì chỉ thấy ở số đo |
| H | `jobs` tự đo hàng đợi lần nữa (mục 3.12) | `ingest` vẫn không cần PostgreSQL | Thêm vài câu hỏi Kafka mỗi 10 giây; con số lệch vài phần trăm |
