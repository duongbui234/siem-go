# LLD 09. Vòng đời của luật và các trang của đợt 3

**Trạng thái:** Đã duyệt theo uỷ quyền ddevtk ngày 27/12/2026 ([quy trình](../quy-trinh-ky-thuat.md) mục 2.4). Mục 12 ghi những chỗ người viết tự chọn.

**Thuộc giai đoạn:** [giai đoạn 3A](../ke-hoach/giai-doan-3a.md), đợt 3: các lát 3A.5, 3A.6c. **Spec:** [.scratch/giai-doan-3a/spec.md](../../.scratch/giai-doan-3a/spec.md). **Ticket:** 27 tới 45 trong [.scratch/giai-doan-3a/issues/](../../.scratch/giai-doan-3a/issues/).

**Thay đổi 28/12/2026 (ticket 29, khi viết mã):** mục 3.3 và 3.4 ghi theo mã: cách luật bỏ qua tín hiệu, câu SQL phạm vi nguồn và nghĩa của `findings` trong danh sách quyền, cột thực thể và `raw_data`, hạn và loại lỗi khi ghi tín hiệu.

Đọc [kế hoạch 3A](../ke-hoach/giai-doan-3a.md) mục 3A.5 và 3A.6, [ADR-0034](../adr/0034-hanh-vi-va-tep-luat.md), [ADR-0036](../adr/0036-nam-cho-vo-truoc-khi-co-ma.md), [ADR-0046](../adr/0046-tai-khoan-rieng-cho-api.md) và [ADR-0047](../adr/0047-chuyen-moi-tren-canh-bao-da-xu-ly.md) trước. Kế hoạch và ADR nói **làm gì và vì sao**; tài liệu này nói **làm thế nào**, và ghi số đã đo.

## Tiêu chí đủ thiết kế

- [x] 1. Mục tiêu, không phải mục tiêu, `INV-xx` và `NFR-xx` liên quan (mục 1)
- [x] 2. Phương án đã loại, kèm lý do (mục 10)
- [x] 3. Hợp đồng đã chạy thử trên PostgreSQL 18.7 và ClickHouse 26.8 (mục 3.0). Riêng Microsoft Teams chưa thử được với dịch vụ thật (mục 3.10)
- [x] 4. Trình tự có nhánh lỗi; mỗi phụ thuộc chết hoặc chậm thì sao (mục 3.3, 6)
- [x] 5. Danh tính lấy từ đâu; `T-xx` mới đã vào mô hình đe doạ (mục 3.4, 3.9; T-56 tới T-60)
- [x] 6. Mọi trần có số và có hành vi khi chạm (mục 5)
- [x] 7. Metric và log cho biết nó chạy đúng (mục 7)
- [x] 8. Kế hoạch test, gồm ca hỏng (mục 9)
- [x] 9. Chuyển từ mã hiện có sang thế nào mà cây mã luôn xanh, và quay lui thì sao (mục 8)
- [x] 10. Việc còn mở không chặn mã (mục 11)
- [x] 11. Không còn chỗ nào phải hỏi riêng ddevtk: không cần ADR mới, không chỗ nào yếu hơn điều đã chốt lúc grill (mục 12)

## 1. Phạm vi

**Mục tiêu:**

- Luật sửa được trên web và REST, có phiên bản, bốn chế độ; không phải dựng lại hay khởi động lại gì.
- Mỗi lần khớp để lại một tín hiệu tìm được; cảnh báo là tín hiệu đã qua ngoại lệ và thời gian nguội.
- Đợt tấn công vắt ranh giới cửa sổ không lọt, và một đợt là một cảnh báo (NFR-13, trả TD-15, TD-30).
- Thêm nguồn, người, kênh, ngoại lệ và xem sức khoẻ không cần dòng lệnh.

**Không phải mục tiêu:** luật trong Git và `siemctl rule sync`/`diff`/`test` (3B.7); khoá tệp luật `dataset`, "bỏ qua khi", "đáng ngờ khi"; luật tức thời (3B.3); điểm rủi ro (giai đoạn 6); `eval`, `rex` và lệnh trên từng dòng trong luật; TLS cho web (ticket 49).

**Bất biến và yêu cầu:** INV-03 (nguồn từ danh tính), INV-05 (chạy lại không thêm cảnh báo), INV-06 (mất độ phủ phải thấy), INV-07, INV-09, INV-10 (trần phải báo), INV-11 (mỗi sự kiện một lần), INV-14; NFR-13, NFR-17.

## 2. Chạy thử khi xong

```bash
# Sửa ngưỡng: sửa version lên 2 và "lan >= 10" thành "lan >= 8" trong YAML rồi gửi.
curl -X PUT -H "Authorization: Bearer $KEY" --data-binary @do-mat-khau.yaml http://localhost:8443/v1/rules/do-mat-khau
siemctl query 'class_uid=2004 unmapped.rule_id=do-mat-khau'   # tín hiệu, kể cả cái bị ngoại lệ chặn
curl -X POST -H "Authorization: Bearer $KEY" -d '{"days":7}' http://localhost:8443/v1/rules/do-mat-khau/test
# Trình duyệt: /rules, /exceptions, /sources, /health, /admin
```

## 3. Thiết kế

### 3.0 Đã đo ngày 28/12/2026

Trên `siem_bench` (86,4 triệu sự kiện một ngày, khoảng 1.000 sự kiện mỗi giây), tài khoản `siem_reader`, 60 cửa sổ 5 phút bước 1 phút:

| Câu | p50 | p95 | Ghi chú |
|---|---|---|---|
| `do-mat-khau` (`where lan >= 10`) | 110 ms | 168 ms | 100 nhóm |
| Như trên, bỏ `where` | 130 ms | 176 ms | 38.893 nhóm |
| `dc(user.name)` và `avg(src_endpoint.port)` theo IP | 318 ms | 392 ms | tối đa 400 ms |

Mỗi lần chạy `do-mat-khau` (1 phút một lần) tính khoảng 7 cửa sổ, tức khoảng 1 giây. Thử trên dữ liệu cũ ở tải này chỉ kịp khoảng 2.700 cửa sổ, tức gần 2 ngày của `do-mat-khau`, trong 5 phút (TD-56).

Đã chạy thật:

- DDL ở mục 4 chạy hai lần liền trên bản sao database có người, cảnh báo và câu tìm cũ; không lỗi. Cột `origin_source_ids` thêm hai lần vào bảng ClickHouse có dữ liệu.
- **Đóng và thêm nguồn cùng lúc.** `jobs` khoá hàng trước thì người đóng (kèm danh sách nguồn đã thấy) nhận 0 dòng; người đóng trước thì `jobs` chờ khoá rồi thấy hàng đã đóng. `siem_app` không đóng và không mở lại được: ràng buộc `status`/`verdict`/`closed_at` chặn.
- Câu ghi `rule_signals`: chạy lại cùng phiên bản không trả dòng nào, nên số lần ngoại lệ chặn không đếm lại.
- Chốt một chiều của `revoked_at`: khôi phục khoá đã thu hồi là lỗi.
- **Bản cũ trên lược đồ mới** (đường quay lui): test tích hợp của `detect`, `alert`, `api`, `web`, `search`, `notify`, `source`, `siemctl` hiện tại chạy trên lược đồ đã thêm DDL đều qua. Ba test đỏ đều khẳng định quyền cũ của `siem_api` mà [ADR-0046](../adr/0046-tai-khoan-rieng-cho-api.md) cho mở (ticket 41, 43, 44 viết lại).
- Điều kiện phạm vi nguồn của tín hiệu ở ClickHouse cho đúng tập dòng với người chỉ xem một nguồn và người bị trừ một nguồn.

### 3.1 Luật trong PostgreSQL (ticket 28)

**Sự thật là `siem.rules` cùng `siem.rule_versions`.** `rules.version` trỏ tới dòng đang chạy; `rule_versions.source` là YAML nguyên văn, cùng khuôn với tệp, chỉ thêm.

- **Gieo hạt.** `siemctl migrate up` chèn mọi luật trong `jobs.rules_dir` mà bảng chưa có `id` đó: `version` và `mode` lấy từ tệp, `author` là `siemctl`, `mode_since` là `1970-01-01` (luật đang chạy thì mọi cửa sổ vẫn được cảnh báo). Luật đã có mà nội dung tệp khác bản đang chạy thì in `rules: <tệp> differs from version N in the database; the database is the truth`. Chạy lại không đổi gì. Tệp sai thì dừng cả lệnh, như `jobs` hôm nay.
- **`jobs` đọc bảng mỗi nhịp** (5 giây): `(rule_id, version, mode, mode_since, resumed_at, source)`, biên dịch mỗi cặp `(id, version)` một lần. Một bản không biên dịch được (chỉ xảy ra khi đổi phiên bản phần mềm) thì riêng luật đó đỏ với loại lỗi `query-error`; luật khác chạy. Bảng rỗng là cảnh báo trong log, không phải lỗi.
- **Số phiên bản trong `rule_state` tách làm hai.** `rule_version` giữ nguyên nghĩa cũ (bản của tệp), cột mới `config_version` là bản trong bảng; câu chọn luật tới hạn dùng `coalesce(config_version, rule_version)`. Nhờ vậy quay lui về bản đọc tệp thì luật đã sửa trên web vẫn chạy (theo tệp). Ghi đè `rule_version` thì bản cũ thấy "có bản mới hơn" và **bỏ qua luật đó**. Luật chưa từng có dòng trạng thái thì `rule_version` ghi 1 (cột `NOT NULL`, bản mới không đọc); `config_version` còn `NULL` là dòng do bản cũ ghi, và lần đăng ký đầu điền nó mà giữ nguyên mốc.
- **Ghi (`POST`, `PUT`)** kiểm bằng đúng `detect.Parse` của `siemctl rule validate`; lỗi là 400 kèm `dòng` và `khoá`. Trong một giao dịch: `UPDATE siem.rules SET version = $mới WHERE rule_id = $id AND version = $mới - 1` trước (0 dòng là 409 kèm bản đang chạy; dòng bị khoá nên người thứ hai chờ người thứ nhất rồi mới biết mình thua), sau đó mới thêm dòng `rule_versions`. Thiếu khoá bắt buộc thì số dòng báo lỗi là dòng đầu của tài liệu YAML. `version` trong YAML phải bằng bản đang chạy cộng một, `id` phải trùng đường dẫn, `mode` phải bằng chế độ hiện tại.
- **Đổi chế độ cũng là một phiên bản mới.** Máy chủ sửa đúng hai giá trị `version` và `mode` trong YAML theo vị trí của `yaml.Node`, rồi đọc lại để chắc câu in ra hợp lệ. Nên `source` luôn nói đúng luật đang ra sao. Số phiên bản tăng làm `rule_state` xoá bộ đếm ngắt, tức là tạm dừng rồi bật lại cũng là "thử lại" một luật bị ngắt.
- `api` và `web` import `detect` (mũi tên mới trong sơ đồ gói, không vòng). `detect` không import `api` hay `search`.
- Trần: 200 luật, 64 KiB mỗi YAML.

**Khoá của tệp luật.** Khoá cũ giữ nghĩa và vẫn bắt buộc. Khoá mới đều tuỳ chọn:

| Khoá | Mặc định | Kiểm |
|---|---|---|
| `step` | `window / 2` | từ `window/10` tới `window`; `window` chia hết cho `step` |
| `cooldown` | `60m` | `0` hay từ `1m` tới `24h` |
| `wait` | `5m` | từ `0` tới `1h`; **chỉ** cho luật "ít hơn N" (mục 3.3), khai ở luật khác là lỗi kèm lý do |
| `author` | rỗng | ≤ 200 ký tự; người thật của mỗi bản nằm ở `rule_versions.author` |
| `technique` | rỗng | ≤ 10 mã `T1110` hay `T1110.001` |
| `tests` | rỗng | ≤ 20 mục, mỗi mục đúng một `match` hay `no_match` |

```yaml
tests:
  - match:    {class_uid: 3002, status_id: 2, src_endpoint.ip: 45.9.1.2}
  - no_match: {class_uid: 3002, status_id: 1}
```

**Từ ticket 17 và 18 của giai đoạn 3B** tệp luật có thêm `kind`, `license`, và tệp nằm trong Git đòi mẫu ở hai bên: [LLD 11c](11c-tep-luat-va-git.md).

Mỗi mục là **một** sự kiện giả; trường không khai là rỗng; chạy bộ lọc của luật bằng đúng bộ so Go của `internal/query`. Chạy lúc lưu, lúc gieo và lúc `rule validate`; `jobs` không chạy, để một test sai không tắt luật đang canh. Ngưỡng sau `stats` không thử được.

**Lệnh nào dùng được trong luật.** Một trong hai dạng:

1. `bộ lọc | stats <phép gộp bất kỳ> by <1–2 trường cơ bản> [| where …]`; `entity` đúng bằng danh sách `by`.
2. Chỉ bộ lọc (luật khớp từng sự kiện); `entity` là 1–2 trường cơ bản, hoặc `event_id`.

Vẫn từ chối: `eval`, `rex` và mọi lệnh trên từng dòng, hàm đọc giờ, `earliest`/`latest`, trường `unmapped` làm thực thể. Cái mất: điều kiện cần tính toán (tỉ lệ, độ dài chuỗi) chưa viết thành luật được.

### 3.2 Bốn chế độ (ticket 30)

| Từ \ sang | `draft` | `record` | `alert` | `paused` |
|---|---|---|---|---|
| `draft` | — | được | 409 | 409 |
| `record` | được | — | được | được |
| `alert` | 409 | được | — | được |
| `paused` | 409 | được | được | — |

Đổi sang chính chế độ đang có: 200, không thêm phiên bản và không thêm dòng kiểm toán. Luật tạo mới chỉ vào `draft` hoặc `record`. Bảng này là `Mode.CanBecome` trong `internal/detect/mode.go`; chuyển không có trong bảng là 409.

- `draft`, `paused`: không chạy.
- `record`: tính và ghi tín hiệu, không cảnh báo, không tin.
- `alert`: thêm cảnh báo, nhưng chỉ cho cửa sổ **kết thúc sau** `mode_since`. Lọc **sau** khi ghi tín hiệu: mọi lần khớp đều có tín hiệu, chế độ nào cũng vậy.
- Từ `draft`/`paused` sang `record`/`alert` thì `rules.resumed_at = now()`. `jobs` thấy `resumed_at > covered_until` thì ghi khoảng hở `event_window` lý do `paused` từ mốc tới `resumed_at`, và đặt mốc bằng `resumed_at`: không chạy bù (INV-06). `rule-check` cũng tính trễ từ `resumed_at`, không từ mốc cũ, nên vừa bật lại không kêu `rule-late:`. Dựa vào cột này chứ không vào việc `jobs` kịp thấy trạng thái tạm dừng, nên đúng cả khi `jobs` chết suốt lúc đó.
- Luật mới chưa có dòng `rule_state`: mốc bắt đầu từ lúc chạy lần đầu (G1-9).
- Khoảng hở `paused` ghi trong cùng giao dịch dời mốc. Lần chạy hỏng thì không có gì được ghi và lần sau tính lại đúng khoảng đó.
- Tạm dừng rất ngắn cũng mất đoạn từ mốc tới lúc bật lại (thường khoảng một chu kỳ `every`), và đoạn đó hiện thành khoảng hở chứ không im lặng.

**Sửa YAML khi đổi chế độ** (`internal/detect/rewrite.go`): chỉ hai giá trị `version` và `mode` bị thay, tại dòng và cột của `yaml.Node`; chú thích, thứ tự khoá và kiểu dấu nháy còn nguyên. Câu in ra được đọc lại để chắc hai giá trị đúng như đòi (không biên dịch lại câu tìm, nên luật đang hỏng vẫn tạm dừng được). Cách viết không sửa tại chỗ được (bí danh, thẻ kiểu, khối `>` hay `|`) là 400 `invalid-rule`, chế độ không đổi; người viết gửi lại tệp viết thẳng bằng `PUT` rồi đổi.

**Phản hồi.** `POST /v1/rules` trả 201 `{"rule_id", "version": 1}` (201 từ ticket 31, cho giống các đường tạo khác; trước đó là 200). `POST /v1/rules/{id}/mode` nhận `{"mode": …}` và trả `{"rule_id", "version", "previous_version", "mode", "previous_mode"}`; đổi sang chế độ đang có thì hai số phiên bản bằng nhau. Lưu (`POST` và `PUT`) một luật "ít hơn N" thì thân có thêm `"warnings": ["…"]`; không có gì để nhắc thì vắng khoá này (ticket 35).

### 3.3 Một lần chạy (ticket 29, 34, 35, 36)

```mermaid
sequenceDiagram
    participant J as jobs
    participant CH as ClickHouse
    participant K as Kafka events.norm
    participant PG as PostgreSQL
    J->>CH: cửa sổ bị chạm, rồi tính trọn từng cửa sổ
    J->>PG: ngoại lệ đang bật, rule_signals, cảnh báo ứng viên (không khoá)
    J->>CH: đếm event_id khác nhau cho cảnh báo sẽ gộp
    J->>K: tín hiệu mới hay đổi, chờ acks=all
    Note over J,K: hỏng thì dừng ở đây, mốc đứng yên
    J->>PG: BEGIN, dời mốc theo thế hệ quyền
    J->>PG: rule_signals, khoá ứng viên, gộp hay tạo cảnh báo, outbox, số chặn, khoảng hở, sức khoẻ
    J->>PG: COMMIT
```

Không câu ClickHouse nào chạy trong lúc đang giữ khoá PostgreSQL. Chết giữa Kafka và `COMMIT` thì lần sau ghi lại cùng `signal_id`, cùng phiên bản: kho có hai bản giống hệt, người đọc giữ một (INV-05).

**Cửa sổ của luật `stats`.** Luật không đọc tín hiệu: câu của luật chạy với phạm vi "mọi nguồn trừ `findings`", và câu tìm cửa sổ bị chạm cũng loại nguồn đó (nguồn `audit` thì vẫn đọc). Kho trả các **bước** bị chạm (cỡ `step`); mỗi bước `b` nằm trong các cửa sổ bắt đầu ở `b − k·step`, `0 ≤ k < window/step`.

```text
window 5m, step 1m, sự kiện ở 09:03:50          # bước 09:03
→ cửa sổ 08:59, 09:00, 09:01, 09:02, 09:03      # mỗi cái tính trọn lại
đợt 12 lần từ 09:03:50 tới 09:06:20 (≤ window − step = 4m)
→ cửa sổ 09:03–09:08 chứa đủ 12 → kêu           # cửa sổ chia cứng 09:00/09:05 thì không
```

Trang luật ghi "chắc chắn bắt đợt dài tới `window − step`". `step` từ `window/10` tới `window` (bằng `window` là tắt gối), mặc định `window/2`. `detect.Rule.Step` bằng 0, tức luật dựng bằng tay không qua đọc tệp, được hiểu là không gối: vòng đi lùi nhảy theo bước, và bước 0 đã từng làm test chạy tới hết RAM.

**Giá của gối nhau.** Mỗi cửa sổ khớp là một tín hiệu, và nếu bị ngoại lệ chặn thì là một lần chặn: một đợt gọn để lại tới `window/step` tín hiệu (`do-mat-khau`: 5). Cảnh báo vẫn một, vì `Decide` nhập các cửa sổ giao nhau kể cả khi `cooldown: 0`.

Đo 28/12/2026 trên ClickHouse của lab, 3,6 triệu sự kiện trong 1 giờ (1.000/giây), luật `do-mat-khau` với 20 địa chỉ dò liên tục, mỗi ô 7 lần, lấy trung vị. Số là thời gian `Evaluate`, chưa gồm đếm lại và ghi PostgreSQL:

| `step` | trễ 1 phút (bình thường) | bù 59 phút |
|---|---|---|
| 5m (không gối) | 41 ms | 234 ms |
| 2m30s (mặc định) | 66 ms | 431 ms |
| 1m (`do-mat-khau`) | 241 ms | 1,2 s |
| 30s | 304 ms | 2,2 s, chạm trần 2.000 lần khớp một lần chạy |

`every` của luật là 1 phút, nên luật vẫn đúng hạn (NFR-17). Bù một quãng trễ dài với bước nhỏ và rất nhiều thực thể thì chạm trần một lần chạy, phần bỏ thành khoảng hở.

**Luật "nhiều hơn N" và "ít hơn N".** Bộ biên dịch gọi một điều kiện là **chỉ lớn lên** khi nó gồm `AND`/`OR` của: `count`, `dc` với `>`, `>=`; `max` với `>`, `>=` **trên trường kiểu số**; `min` với `<`, `<=`; phần chỉ đọc trường của `by` (kể cả `NOT`, `!=`: giá trị của nhóm không đổi). Không có `where` cũng là chỉ lớn lên. Mọi thứ khác (`<`, `=`, `!=`, `NOT` trên phép gộp, `sum`, `avg`, phân vị) là luật "ít hơn N". `max` trên trường chữ nằm ở nhóm này vì thứ tự so sánh đặt chữ sau mọi số, nên một giá trị chữ tới sau làm `max > 5` thôi đúng:

- Chỉ tính cửa sổ đã đóng: `đầu + window + wait ≤ giờ kho`.
- Cửa sổ cần tính gồm cửa sổ vừa tới lượt trong lần chạy này (`đầu + window + wait` rơi vào khoảng đang xét, tính bằng số học, không hỏi kho; cửa sổ rỗng chỉ ra một câu không dòng nào) và cửa sổ đã đóng nhưng vừa có log tới muộn.
- Log tới muộn làm thực thể hết thoả mà cảnh báo của cửa sổ đó đã có: đếm lại cửa sổ (không `where`) và ghi `alerts.recount`, câu của cảnh báo nói "tính lại ra 12 sự kiện". Cảnh báo giữ nguyên; thực thể khớp trở lại thì xoá số đó. Chỉ xét cảnh báo sinh từ **đúng câu và đúng độ dài cửa sổ** đang chạy. Không ghi được gì cho: cửa sổ quá 100.000 nhóm hay quá trần số dòng, thực thể bị cắt vì dài quá 1.024 byte, và cửa sổ đã nhập vào cảnh báo của cửa sổ trước (thời gian nguội).
- Log đến chậm hơn `wait` cả loạt (đường ống nghẽn) thì luật báo sai; cảnh báo được ghi thêm số tính lại khi log tới (TD-57).
- Lưu loại luật này thì câu trả lời kèm lời nhắc: máy có 0 sự kiện không nhìn thấy được.

**Luật khớp từng sự kiện** (ticket 36, `internal/detect/instant.go`). Cửa sổ không gối nhau (bước = `window`); luật khai `step` bị từ chối. Quét đúng các cột `time`, `event_id`, `source_id`, trường thực thể và trường mà ngoại lệ nhắc (`query.Matches`), mới nhất trước, bỏ trùng theo `event_id`, và đếm theo thực thể. Mỗi sự kiện là một tín hiệu mang giờ của sự kiện; cảnh báo gộp theo (luật, thực thể, cửa sổ) rồi theo thời gian nguội. Thực thể rỗng được thay bằng `event_id` (ADR-0036 mục 2).

- Ngoại lệ xét trên **từng sự kiện** lúc đọc kho, nên `jobs` đọc ngoại lệ **trước** khi tính. Tín hiệu bị chặn vẫn ghi. Cảnh báo đếm mọi sự kiện của thực thể, kể cả cái bị chặn (đếm lại khi gộp cũng vậy); lần khớp chỉ bị chặn khi mọi sự kiện của nó bị chặn.
- Đếm lại của cảnh báo đã gộp đi cùng đường đọc và cùng cách lập thực thể (`recountMatched`); quãng quá trần số dòng thì giữ số cũ và lần chạy mang `last_error = limit`.

**Trần một lần chạy** (cả hai dạng): tối đa 2.000 lần khớp. Quá thì giữ trước mỗi thực thể một lần (lớn nhất với `stats`, mới nhất với từng sự kiện), rồi lấp chỗ còn lại theo cùng thứ tự (`internal/detect/cap.go`); phần bỏ thành khoảng hở `too_many_results`. Cách chọn tất định, nên chạy lại giữ đúng tập cũ. Luật có `stats` không bị cắt dữ liệu vào.

Với luật từng sự kiện, trần áp cho cả lần khớp lẫn tín hiệu chờ ghi (mỗi thứ 2.000 một lần chạy), còn số đếm trên cảnh báo vẫn đủ. Bộ nhớ: mỗi cửa sổ giữ tối đa 2.000 thực thể cộng 2.000 tín hiệu thêm, và cắt lại sau từng cửa sổ.

Hai trường hợp mở thêm sự cố gấp `rule-uncovered:<luật>` ("luật không phủ hết", việc `rule-check`, giữ 24 giờ như khoảng hở):

- `too_many_entities`: có thực thể không còn lần khớp nào (hơn 2.000 thực thể).
- `too_many_events`: một cửa sổ có hơn 1 triệu sự kiện khớp, phần cũ nhất không được đọc; thực thể chỉ có ở đó bị sót mà không biết là ai (TD-58).

Sau khi cắt, các lần khớp được xử lý **theo đầu cửa sổ tăng dần**, để cửa sổ sau gộp vào cảnh báo do cửa sổ trước tạo ra.

### 3.4 Tín hiệu (ticket 29)

`event_id` của tín hiệu là `signal_id` (ADR-0036 mục 5): `ids.ScheduledSignalID` cho luật `stats`, `ids.InstantSignalID` (theo `event_id` của sự kiện) cho luật khớp từng sự kiện.

| Cột / trường | Giá trị |
|---|---|
| `class_uid`, `category_uid` | 2004, 2 (OCSF Detection Finding) |
| `activity_id`, `type_uid` | 1 và 200401 lần đầu; 2 và 200402 khi ghi lại |
| `severity_id` | mức của luật |
| `status_id` | 1 (mới); 3 (bị ngoại lệ chặn, từ ticket 31) |
| `source_id`, `source_auth` | `findings`, `internal` (giá trị mới của `SourceAuth`) |
| `time` | đầu cửa sổ (hay giờ sự kiện) cộng `revision − 1` mili giây, tức bản sau muộn hơn bản trước 1 ms |
| `received_at`, `expires_at` | lúc ghi; lớp thời hạn 0, đổi cùng `siemctl retention` |
| cột thực thể | giá trị thực thể vào đúng cột: `user_name`, `src_ip`, `src_port`, `dst_ip`, `dst_port`, `device_hostname`, `process_name`, `process_cmd_line`. Trường không có cột, hay giá trị không đổi được về kiểu cột, thì chỉ còn trong `raw_data` |
| `raw_data` | `<tên luật> <trường>=<giá trị> … count=N`; mỗi giá trị cắt ở 1 KiB, không cắt giữa một rune |
| `unmapped` | `rule_id`, `rule_version`, `signal_count`, `window_start`, `window_end`, `exception_id` |
| `origin_source_ids` | các nguồn của lần khớp |

Mỗi phiên bản có `time` muộn hơn 1 ms vì người đọc giữ bản có `time` mới nhất, ở cả câu danh sách lẫn câu gom (`TestSignal_RewriteTakesNewest`). Trong `NormalizedEvent` thêm trường `repeated string origin_source_ids = 32`.

**Khi nào ghi lại.** `jobs` đọc dòng `rule_signals` của các `signal_id` trước. Ghi khi: chưa có; hoặc số đếm ≥ 2 lần số đã ghi; hoặc trạng thái bị chặn đổi. Trong giao dịch:

```sql
INSERT INTO siem.rule_signals AS s (signal_id, rule_id, window_end, written, revision, exception_id)
VALUES ($1, $2, $3, $4, $5, $6)
ON CONFLICT (signal_id) DO UPDATE
SET written = EXCLUDED.written, revision = EXCLUDED.revision, exception_id = EXCLUDED.exception_id
WHERE s.revision < EXCLUDED.revision
RETURNING old.signal_id IS NULL, old.exception_id IS NULL AND new.exception_id IS NOT NULL;
```

Cột thứ nhất là "tín hiệu mới", cột thứ hai là "vừa chuyển sang bị chặn" (mục 3.5).

Một lượt ghi tín hiệu có hạn 20 giây, chạy khi quyền chạy vẫn đang được gia hạn, và chỉ bắt đầu sau khi hàng đợi `events.norm` đã đo được lần đầu. Hỏng thì mốc đứng yên, `rule_state.last_error` là `kafka-full` (hàng đợi đóng ở 90%) hay `kafka-unavailable`, và lượt kế chạy sau `min(every, 1 phút)`.

Không trả dòng nào nghĩa là không có gì mới. `jobs` xoá dòng có `window_end` và `created_at` đều quá 32 ngày: cửa sổ cũ hơn 96 giờ không được tính lại, nhưng dò lùi (ADR-0062, LLD 14 mục 3.6) nhìn lại 30 ngày và cần biết sự kiện nào đã báo.

**Phạm vi nguồn.** `source_id` của tín hiệu luôn là `findings`, nên người bị giới hạn nguồn được xét theo `origin_source_ids`, trong SQL **và** lúc kiểm lại ở Go (`query.Sources.Allows` nhận thêm tập nguồn gốc):

```text
chỉ xem [web]:   (source_id IN ('web') AND source_id != 'findings')
                 OR (source_id = 'findings' AND notEmpty(origin) AND hasAll(['web'], origin))
mọi nguồn trừ X: source_id NOT IN ('X') AND (source_id != 'findings' OR (notEmpty(origin) AND NOT hasAny(origin, ['X'])))
```

Tín hiệu không có nguồn gốc bị ẩn: đóng khi nghi ngờ. Ghi `findings` vào danh sách "chỉ xem" không mở được tín hiệu nào; ghi nó vào danh sách "trừ" thì ẩn hết tín hiệu. Câu danh sách chỉ đọc cột `origin_source_ids` khi người hỏi bị giới hạn nguồn, để câu thường không trả thêm một cột mảng.

**Phần khác phải biết có nguồn `findings`:** đường đếm nhanh và câu tìm bản trùng loại `findings` ra, để mỗi lần ghi lại không làm cả giờ đó thành "có trùng" (tín hiệu luôn đi đường bỏ trùng); câu **Xem sự kiện** thêm `source_id!=findings`; đối soát, bản lưu và khôi phục thử phủ tín hiệu như mọi dòng.

**TD-37.** `kafkax.Fill` nhận số bên ghi là 2 (`normalizer` và `jobs`): mất số đo thì mỗi bên tính byte của mình nhân hai, nên tổng không vượt 90%. `jobs` cũng dừng ở 90%.

### 3.5 Ngoại lệ (ticket 31)

```text
ngoại lệ: rule_id=do-mat-khau, điều kiện "src_endpoint.ip=10.0.0.7"
lần khớp (10.0.0.7, lan=12) → qua điều kiện → tín hiệu status_id=3, exception_id; KHÔNG cảnh báo
lần khớp (45.9.1.2,  lan=12) → không qua     → tín hiệu status_id=1; cảnh báo
```

- **Điều kiện** là một bộ lọc của ngôn ngữ truy vấn, không có `|` (`query.CompileRowFilter`, `internal/query/rowfilter.go`): cùng bộ phân tích và cùng hàm so với câu tìm. Lúc lưu: luật `stats` chỉ được nhắc trường sau `by` và tên cột đếm (cột `dc`, `avg` hay `count` thứ hai bị từ chối, vì lần khớp không mang chúng); luật từng sự kiện được mọi trường cơ bản; ngoại lệ cho mọi luật (`rule_id` rỗng) được trường cơ bản, không được cột đếm. Tìm chữ, `ioc`, `unmapped.*` ngoài `by`, và `*` đứng một mình bị từ chối.
- **Thiếu cột thì không khớp**, kể cả với `NOT`: ngoại lệ cho mọi luật chỉ chặn lần khớp có đủ mọi trường nó nhắc trong thực thể. Luật khớp từng sự kiện cũng vậy: ở đó ngoại lệ của riêng luật thấy cả sự kiện, còn ngoại lệ cho mọi luật chỉ thấy thực thể.
- **Đang bật:** `disabled_at IS NULL AND expires_at > lúc lần chạy bắt đầu`, theo giờ PostgreSQL, không theo giờ sự kiện. `jobs` đọc ngoại lệ một lần mỗi lần chạy có lần khớp, biên dịch mỗi điều kiện một lần. Đọc hỏng thì lần chạy hỏng: chạy tiếp như không có ngoại lệ là bắn đúng thứ người vận hành đã bảo im.
- Nhiều ngoại lệ cùng khớp thì lấy cái tạo sớm nhất (`created_at`, rồi mã).
- **Bị chặn:** tín hiệu ghi `status_id=3` và `unmapped.exception_id`; không cảnh báo, không gộp. `hits` cộng một khi câu ở mục 3.4 báo dòng mới bị chặn, hay dòng cũ chuyển từ không chặn sang chặn, trong cùng giao dịch dời mốc. Tính lại cửa sổ không đếm thêm.
- **Điều kiện không còn hợp với luật** (sửa `by`, đổi tên cột đếm): nó không chặn gì, tức hỏng theo hướng kêu; `jobs` log `WARN` một lần cho mỗi (ngoại lệ, bản luật), không chép điều kiện. `GET /v1/exceptions` trả `stale: true` và trang `/exceptions` ghi "không chặn gì" (`detect.Usable`); ngoại lệ của luật đang có tệp hỏng không bị gọi là hết hợp, vì luật đó không chạy và trang luật đã nói.
- Ngoại lệ không xoá cảnh báo đã có. Hết hạn hay bị tắt thì cửa sổ nào được tính lại (có log mới) kêu bình thường.
- **Trần lúc lưu:** lý do 3–500 ký tự, điều kiện ≤ 4 KiB, hạn ở tương lai và ≤ 366 ngày, ≤ 1.000 đang bật.
- **REST:** `POST /v1/exceptions` trả 201 `{"exception_id"}`; `DELETE /v1/exceptions/{id}` trả 204, gửi lại cũng 204 và không thêm dòng kiểm toán; `GET` trả cái đang bật trước, tối đa 2.000 dòng. Tắt đặt `disabled_at`, `disabled_by`; không có đường xoá. Dòng kiểm toán `exception.create` mang `rule_id`, điều kiện và hạn, không mang lý do; `exception.disable` không có chi tiết.

### 3.6 Thời gian nguội và cảnh báo (ticket 32, 33)

`entity_hash` là SHA-256 của các cặp (tên, giá trị) xếp theo tên, ghép theo độ dài (hàm mới `ids.EntityHash`), nên giá trị 32 KB cũng tra được. `quiet_until = window_end + cooldown`, chốt lúc tạo, không dài thêm.

**Ứng viên** của một lần khớp W (mọi giá trị thực thể rỗng thì `cooldown` tính là 0: chỉ gộp cửa sổ giao nhau):

```sql
SELECT … FROM siem.alerts
WHERE rule_id = $1
  AND (alert_id = ANY ($mã_của_các_cửa_sổ)
       OR ((entity_hash = ANY ($2) OR entity_hash IS NULL)
           AND window_start < $cuối_muộn_nhất + $cooldown AND coalesce(quiet_until, window_end) > $đầu_sớm_nhất))
ORDER BY window_start, alert_id
FOR UPDATE;   -- chỉ trong giao dịch ghi
```

Câu này rộng hơn cần thiết; `alert.Decide` (hàm thuần, `internal/alert/cooldown.go`) mới là chỗ quyết. Nhánh `entity_hash IS NULL` là cảnh báo tạo trước đợt này: chúng so theo `entity_fields`, `entity_values` và vẫn nhận cửa sổ giao nhau, nên nâng cấp không sinh cảnh báo thứ hai.

**Quyết định** (`Decide`), dùng chung cho `jobs` và thử trên dữ liệu cũ:

1. Có ứng viên mang đúng mã của W: gộp vào nó.
2. Không thì lấy ứng viên sớm nhất cùng thực thể mà `[đầu, quiet_until)` giao `[W.start, W.end + cooldown)`. **Bỏ qua** cái đã đóng mà W bắt đầu từ lúc đóng trở đi và (kết luận là đúng là tấn công, hoặc W có nguồn ngoài `coalesce(closed_sources, source_ids)`). Dòng đóng trước đợt này không có `closed_sources`, nên danh sách đang có được hiểu là danh sách lúc đóng.
3. Không còn ai: tạo cảnh báo mới, `quiet_until = W.end + cooldown`.

`jobs` sắp lần khớp theo đầu cửa sổ rồi quyết **hai lần**. Lần đầu trước giao dịch (`alert.Spans`, đọc không khoá, diễn cả những cảnh báo mà chính lần chạy này sẽ tạo) để biết cảnh báo nào sẽ phủ hơn một cửa sổ và quãng phải đếm. Lần hai trong giao dịch, từng lần khớp một, trên hàng đã khoá (`Store.Record`).

**Gộp** làm: `source_ids` hợp lại; `first_event_time`, `last_event_time` rộng ra; `event_count = greatest(cũ, số của cửa sổ, số đếm lại)`; `merged_windows + 1` khi tín hiệu của lần khớp **mới** (mục 3.4) và cửa sổ của nó khác cửa sổ tạo cảnh báo. Câu `reason` nói "và N cửa sổ khác cũng khớp". JSON của REST không thêm trường.

**Số đếm lại** là số `event_id` khác nhau của thực thể đó khớp bộ lọc của luật trong `[đầu sớm nhất, max(last_event_time + 1ms, cuối muộn nhất))`, trong đó đầu sớm nhất tính cả `first_event_time` của cảnh báo đã có (cửa sổ sớm hơn nhập vào sau thì cửa sổ tạo cảnh báo không còn là mốc đầu): chạy câu của luật bỏ `where` trên quãng đó (`Evaluator.Recount`), mỗi quãng khác nhau một câu. Không cộng các cửa sổ, vì cửa sổ gối nhau đếm trùng (INV-11). Nguồn của những sự kiện đếm được cũng vào `source_ids`: số trên cảnh báo không được gồm sự kiện của một nguồn mà cảnh báo không khai. Số chỉ được dùng khi lần ghi rốt cuộc vào đúng cảnh báo đã đo. Kho không đếm nổi (đường Go quá trần dòng, hay thực thể bị trần nhóm bỏ) thì giữ số cũ và lần chạy mang `last_error = limit`.

**Cảnh báo đã đóng chỉ được đếm lại trên nguồn của nó** và của những lần khớp nhập vào nó (`Span.Only`). Quãng của cảnh báo cũ trùm cả quãng của cảnh báo mới đã thay nó: đếm mọi nguồn thì sự kiện web chảy ngược vào cảnh báo "báo nhầm" của bastion, nó biến khỏi màn hình người chỉ xem bastion, và một lần đóng đã làm im thứ người đóng chưa thấy. `Recount.Closed` ghi số đó đo theo kiểu nào; cảnh báo đổi giữa hai lượt đọc thì số bị bỏ.

`quiet_until` chốt lúc tạo: đổi `cooldown` của luật không đổi cảnh báo đã có, và `siem_app` không sửa được cột đó.

**Đã nhận mà thêm nguồn** (ADR-0047 quy tắc 2), trong chính câu upsert thêm nguồn: `status = 'new'`, `acknowledged_at = NULL`, `returned_at = now()`, `returned_sources`; `Record` trả `Returned`. Một tin với `ref_id = <mã>:src:<nguồn mới, xếp tên>` nên mỗi nguồn tối đa một tin; payload thêm `added_sources`, `acknowledged_by` (chỉ tin này có). `api` ghi `acknowledged_by` khi nhận. Câu `reason`, khi trạng thái còn "mới", nói "Thêm nguồn web, trước đó truc-1 đã nhận": trang và REST cùng hiện mà JSON không thêm trường. Câu nhận thua vì người khác đã nhận, rồi đọc lại thấy `new` (vừa bị đưa về), thì nhận lại chứ không trả "không gì đổi".

**Đóng** ghi `closed_sources = source_ids` ngay trong câu đóng của `alert.Store`, nên mọi đường đóng đều ghi. Trang web gửi kèm danh sách nguồn người đóng đã thấy, REST nhận trường `sources` tuỳ chọn; câu đóng thêm `AND source_ids <@ $đã_thấy`, không trúng là 409 "cảnh báo vừa thêm nguồn". `jobs` khoá dòng ứng viên `FOR UPDATE`, nên đóng và thêm nguồn cùng lúc thì một bên chờ rồi xét lại trên dòng mới. REST không gửi `sources` thì không có phép so đó: người viết script tự chịu.

**Nút Xem sự kiện** lấy khoảng từ `min(window_start, first_event_time)` tới `max(window_end, last_event_time)` làm tròn lên: cảnh báo đã gộp mà chỉ tra cửa sổ tạo ra nó thì ra ít hơn số trên trang.

**`siemctl smoke`** thôi tính trước mã cảnh báo từ `at.Truncate(window)`: với cửa sổ gối nhau, cửa sổ sớm hơn tạo cảnh báo trước. Nó tìm theo luật và tên máy.

### 3.7 Thử trên dữ liệu cũ (ticket 37)

`POST /v1/rules/{id}/test` với `{"days": 1..30, "source": "<YAML tuỳ chọn, chưa lưu>"}` tạo một câu tìm loại `backtest` (`searches.kind`; `params` = `{rule, job, warnings}`, `rule` để trang chỉ mở lần thử dưới đúng luật của nó) và trả 202 cùng `search_id`, như `POST /v1/searches`. Nó đi qua hàng chờ, tiến độ, huỷ, hạn giữ kết quả và trần của `internal/search`, đọc bằng `siem_search`, trong phạm vi nguồn của người bấm, bỏ tín hiệu như `jobs`. `search` không import `detect`: nó khai `BacktestFunc`, `app` nối `detect.Backtester.Run` vào.

- **Tệp được thử.** Không gửi `source` thì thử bản đang lưu, đọc như `jobs` đọc. Gửi thì tệp được kiểm như lúc lưu (400 `invalid-rule` kèm dòng và khoá), id trong tệp phải đúng `{id}`; luật chưa lưu cũng thử được. Chế độ và phiên bản ghi trong tệp không có tác dụng.
- **Câu nhắc** (đi cùng kết quả, không chặn): luật "ít hơn N" không thấy máy im hẳn; luật đang lưu ở `record` dưới 7 ngày.
- **Khoảng thử** là từ 0 giờ của ngày cách đây `days - 1` ngày tới lúc bấm, chia ngày theo múi giờ của người bấm.

Cách tính:

1. Hỏi một lần mọi bước có sự kiện khớp trong cả khoảng, rồi suy ra các cửa sổ (cùng hàm `covering` với `jobs`). Cửa sổ bắt đầu trước khoảng thử không tính; luật "ít hơn N" chỉ tính cửa sổ đã đóng và đã chờ đủ `wait` lúc bấm.
2. Tính cửa sổ **từng ngày, ngày mới nhất trước**, mỗi lần một cửa sổ bằng đúng hàm tính cửa sổ của `jobs`, nên trần một lần chạy (2.000 lần khớp, 1 triệu dòng) áp cho từng cửa sổ. Giữ trong bộ nhớ một lần khớp cho mỗi thực thể của mỗi cửa sổ (≤ 200.000); tín hiệu của luật từng sự kiện chỉ được đếm, không giữ.
3. Hết 5 phút (cờ `backtest-time`), giữ đủ số lần khớp hay một câu chạm trần của kho (cờ `backtest-cap`) thì bỏ cả ngày đang dở và trả những ngày đã xong, `partial`. Chưa xong ngày nào mà chạm trần của kho thì câu `failed`. Cửa sổ quá trần một lần chạy: ngày đó vẫn có, kèm cờ `backtest-limit`, số là số tối thiểu. Kho đang quá số câu thì chờ 500 ms rồi hỏi lại.
4. Chạy ngoại lệ **đang bật lúc bấm** và hàm quyết định mục 3.6 theo thời gian tăng dần trên phần đã tính. Nhờ vậy phần đã phủ ra đúng như chạy thật bắt đầu từ ngày cũ nhất trong phần đó (`TestBacktest_SameAsLive`). Không ai đóng cảnh báo giả định, nên chúng chỉ gộp theo thời gian nguội; `mode_since` không áp.

Kết quả mỗi ngày một dòng, cũ trước, cả ngày không khớp gì: `day`, `signals`, `entities`, `suppressed`, `alerts`. Cảnh báo đếm vào ngày của cửa sổ tạo ra nó. Không ghi tín hiệu, cảnh báo, tin hay số lần chặn. `GET /v1/searches/{id}` trả thêm `kind: "backtest"`; lần thử không nằm trong danh sách câu gần đây. Kiểm toán là một dòng `events.search` mang `kind`, `rule`, `days`, câu của luật và khoảng giờ.

`internal/search` cho một lần thử chạy tối đa 6 phút (hơn 5 phút của bộ tính, để phần đã xong kịp trả về), và nó chiếm một chỗ chạy như mọi câu tìm.

### 3.8 Sức khoẻ của luật (ticket 38)

`jobs` ghi vào `rule_state` cùng câu dời mốc hay trả quyền, nên số liệu không lệch khỏi mốc:

| Cột | Ghi khi | Nghĩa |
|---|---|---|
| `last_run_at` | ghi mốc; trả quyền kèm lỗi | lần chạy gần nhất. Tắt êm và mất quyền không tính |
| `last_ok_at` | ghi mốc mà không bỏ gì | lần chạy trọn gần nhất |
| `last_error` | như `last_run_at` | **loại** lỗi, danh sách đóng: `limit-rows`, `limit-memory`, `timeout`, `store-unavailable`, `kafka-unavailable`, `kafka-full`, `clock-skew`, `query-error`, `panic`, `crash` (tiến trình chết giữa lần chạy), `error` (không xếp được, xem log của `jobs`). Không bao giờ thông điệp (T-17) |
| `error_since` | trả quyền kèm lỗi (giữ giờ đầu tiên); ghi mốc thì xoá | khác NULL nghĩa là đang hỏng |
| `partial_at` | ghi mốc mà có cửa sổ bị bỏ hay khoảng hở do chạm trần | lần chạy "một phần" gần nhất |
| `last_match_at` | có tín hiệu mới | không xoá khi đổi phiên bản |
| `matches`, `empty_entities` | có tín hiệu mới | số tín hiệu mới, và số trong đó mọi giá trị thực thể đều rỗng |

Đăng ký phiên bản mới xoá `last_error`, `error_since`, `partial_at` và hai số đếm, cùng các bộ đếm ngắt: chúng nói về câu cũ. Migration `00031` đổi tên loại lỗi của dòng cũ và điền `last_match_at` từ cảnh báo và tín hiệu đã có, để nâng xong không luật nào đang kêu bị gọi là im.

Trạng thái, xét theo thứ tự: `draft`, `paused`, `disabled` (bị ngắt), `broken` (lần gần nhất hỏng), `never_ran`, `partial` (trong 24 giờ), `silent_30d` (30 ngày không khớp, và bản đầu tiên đã lưu quá 30 ngày), `ok`. Luật panic không bị ngắt hẳn: nó lùi dần theo ADR-0041, ở trạng thái `broken`, và báo bằng `rule-late:` (câu báo kèm loại lỗi).

Phản hồi `GET /v1/rules` và `/v1/rules/{id}` thêm ô `health`: `state`, `last_run_at`, `last_ok_at`, `last_match_at`, `error`, `error_since`, `disabled_at`, `partial_at`, `matches`, `empty_entity` `{ratio, sample}` (vắng khi chưa có tín hiệu), và `gaps` `{kind, reason, from, to}`: 20 khoảng mới nhất trong 30 ngày. `kind` là `paused`, `late` (`catch_up_limit`, `too_old`) hay `cut` (mọi trần), cộng một quãng `broken` còn mở (từ mốc tới giờ) khi luật hỏng hay bị ngắt.

### 3.9 Quyền và đường REST

Quyền mới, theo bảng ở kế hoạch 3A.1. Vai trò tự tạo giữ danh sách cũ; thêm bằng `siemctl role update`.

| Quyền | `admin` | `analyst` | `viewer` |
|---|---|---|---|
| `health.read` | có | có | có |
| `rules.read`, `rules.draft`, `exceptions.write`, `sources.read`, `apikeys.own` | có | có | |
| `rules.publish`, `sources.write`, `notify.write`, `users.write` | có | | |

| Đường | Quyền | Ghi chú |
|---|---|---|
| `GET /v1/rules`, `/v1/rules/{id}` | `rules.read` | kèm sức khoẻ và mọi phiên bản |
| `POST /v1/rules` | `rules.draft`; `mode: record` cần `rules.publish` | |
| `PUT /v1/rules/{id}` | luật `draft`: `rules.draft`; luật đang chạy hay tạm dừng: `rules.publish` | sửa là có hiệu lực ngay |
| `POST /v1/rules/{id}/mode` | `rules.publish` | |
| `POST /v1/rules/{id}/test` | `rules.draft` và `events.search` | |
| `GET /v1/exceptions` | `rules.read`, **mọi nguồn** | điều kiện có thể chứa giá trị từ log |
| `POST`, `DELETE /v1/exceptions` | `exceptions.write`, mọi nguồn | `DELETE` là tắt |
| `GET /v1/sources` | `sources.read` | chỉ nguồn trong phạm vi người gọi |
| `POST /v1/sources` | `sources.write`, mọi nguồn | `silent_after` vắng là ngưỡng mặc định, `""` là không canh |
| `DELETE /v1/sources/{id}/tokens/{token}` | `sources.write`, mọi nguồn | thu hồi; **không có đường REST cấp token** |
| người, vai trò, khoá của người khác | `users.write` | |
| khoá của chính mình | `apikeys.own`, chỉ bằng phiên trình duyệt | khoá API không tạo được khoá |
| kênh, tin đã gửi | `notify.write` | |

**Một bàn làm việc cho hai cửa.** REST và trang đều gọi `api.RuleDesk` (`internal/api/ruledesk.go`), `api.ExceptionDesk` (`internal/api/exceptiondesk.go`) và `api.SourceDesk` (`internal/api/sourcedesk.go`). Ở đó có phần quyền phụ thuộc nội dung (chế độ trong tệp mới, chế độ của luật đang sửa, `events.search` khi thử), dòng kiểm toán khi từ chối, trần 64 KiB và byte NUL, hai lời nhắc, và việc đổi lỗi của kho thành mã HTTP, nên hai cửa không lệch nhau được. Gói `web` không import `detect` hay `source`, nên kiểu trả về là kiểu của `api`. `api` cũng không import `source`: nó khai `SourceStore`, `app` cài trên `source.Store` (cùng hàm mà `siemctl` gọi, cùng tên việc và chi tiết kiểm toán).

`rules.publish`, `exceptions.write` và `sources.write` chỉ có tác dụng khi vai trò xem được mọi nguồn (G3A-5). Người chỉ xem vài nguồn vẫn viết nháp và thử, trong phạm vi của họ. Thiếu quyền là 403 kèm dòng kiểm toán. Tên việc trong kiểm toán: `rule.create`, `rule.update`, `rule.mode`, `exception.create`, `exception.disable`, `source.create`, `source.update`, `token.create`, `token.revoke`, `user.create`, `user.role`, `user.disable`, `user.enable`, `role.create`, `role.update`, `apikey.create`, `apikey.revoke`, `notify.add`, `notify.update`, `notify.test`, `notify.cleanup`. Việc trên người dùng và trên kênh đúng tên mà `siemctl` đã ghi từ trước, nên lọc theo việc ra cả hai cửa. Dòng của luật mang số phiên bản cũ và mới.

### 3.10 Các trang (ticket 39 tới 44)

Theo 3A.6: máy chủ dựng, chạy được khi tắt JavaScript, đổi trạng thái chỉ bằng form `POST`, chữ tiếng Việt, mọi giá trị từ log qua bộ lọc ký tự giấu mặt.

**Trang luật (ticket 39).** Người thiếu quyền không thấy nút; gửi thẳng thì 403 kèm dòng kiểm toán như REST.

| Đường | Quyền của đường | Ghi chú |
|---|---|---|
| `GET /rules`, `/rules/{id}` | `rules.read` | `?diff=N` so phiên bản N với bản trước |
| `GET /new-rule` | `rules.draft` | không phải `/rules/new`, vì `new` là một mã luật hợp lệ |
| `POST /rules` | `rules.draft` | `mode: record` trong tệp đòi thêm `rules.publish` |
| `POST /rules/{id}` | `rules.draft` | luật không còn nháp đòi thêm `rules.publish` |
| `POST /rules/{id}/mode` | `rules.publish` | form mang `version` người bấm đang xem; luật đã sang bản khác thì 409, không đổi |
| `POST /rules/{id}/test` | `rules.draft`, thêm `events.search` | `then=enable` thử bản đang lưu; không thì thử chữ trong ô, không lưu |
| `GET /rules/{id}/test/{search}` | `rules.draft` | chỉ lần thử của chính luật này và của chính người xem |

- Ô sửa điền sẵn bản đang lưu, riêng dòng `version:` ngoài cùng đã cộng một (`detect.NextVersion`, sửa đúng dòng đó, giữ nguyên chú thích và cách trình bày).
- Lưu hỏng: cùng mã HTTP như REST (400, 409, 503), chữ trong ô còn nguyên, mỗi chỗ sai kèm số dòng, khoá và chính dòng đó; lỗi cú pháp YAML không gắn với khoá nào nên số dòng lấy từ câu lỗi. Xuống dòng CRLF của trình duyệt đổi về LF trước khi lưu. Thân form trần 1 MiB, rộng hơn trần tệp, để tệp quá cỡ vẫn được trả lại nguyên.
- 409 khi lưu: trang nói ai lưu bản nào lúc nào và so bản đó với chữ vừa gõ.
- "Bật cảnh báo" đi hai bước: nút ở trang luật (cần `rules.publish` và `events.search`) đặt một lần thử 7 ngày của bản đang lưu; trang bảng số mới có nút bật, và chỉ khi bảng đã hiện (lần thử hỏng, huỷ, hết hạn hay mất kết quả thì không), luật còn đúng phiên bản đã thử, và chế độ còn đổi sang `alert` được.
- So phiên bản theo dòng, tự viết (dãy con chung dài nhất sau khi cắt phần đầu và cuối giống nhau); quá 4 triệu ô thì hiện phần khác là bỏ cả rồi thêm cả.
- Ký tự giấu mặt trong tệp hiện thành `⟨U+…⟩` cả trong ô sửa (T-04), kèm lời báo rằng bấm Lưu sẽ ghi mấy chữ đó thay cho ký tự; muốn giữ ký tự gốc thì sửa qua API.
- Trang bảng số tự cập nhật bằng `search.js`; tắt JavaScript thì `meta refresh` 2 giây.

**Trang ngoại lệ (ticket 40).**

| Đường | Quyền của đường | Ghi chú |
|---|---|---|
| `GET /exceptions` | `rules.read`, **mọi nguồn** | đang bật còn dưới 14 ngày đứng đầu, rồi đang bật, rồi đã hết |
| `GET /new-exception?alert=…` | `exceptions.write`, mọi nguồn | cảnh báo đọc trong phạm vi người xem |
| `POST /exceptions` | `exceptions.write`, mọi nguồn | nút "xem" không ghi gì; nút "tạo" lưu |
| `POST /exceptions/{id}/disable` | `exceptions.write`, mọi nguồn | tắt sớm |

```text
cảnh báo do-mat-khau, thực thể src_endpoint.ip=45.9.1.2
  → query.RowCondition viết "src_endpoint.ip=45.9.1.2", biên dịch lại, so từng lá với đầu vào
  → detect.Blocked chạy điều kiện trên cảnh báo 7 ngày của luật: "luật có 3 cảnh báo; điều kiện này khớp 1 cái"
  → gõ lý do, bấm Tạo → 303 /exceptions?created=1
```

- **Điều kiện điền sẵn không bao giờ bỏ bớt một trường:** bỏ là chặn rộng hơn điều người bấm thấy. Luật đã đổi cách gom, giá trị có byte hỏng (cảnh báo giữ `U+FFFD` thay cho byte gốc), cảnh báo không có thực thể, hay không viết được đúng thì ô để trống và trang nói vì sao.
- **Chỗ chặn rộng hơn đúng thực thể thì nói trước:** giá trị bị cắt trên cảnh báo thành `STARTSWITH`; phép `=` không phân biệt hoa thường A–Z; chữ trông như số so theo số; giá trị rỗng chặn mọi lần khớp không rõ trường đó.
- Điều kiện có ký tự giấu mặt thì chỉ đọc, hiện `⟨U+…⟩`; form mang cờ `built` và máy chủ dựng lại từ cảnh báo, nên byte lưu là byte gốc.
- **Xem trước rồi mới tạo:** bảng mang băm của điều kiện (`previewed`). Sửa điều kiện rồi bấm Tạo ngay thì chưa lưu: trang tính lại bảng và đòi bấm lần nữa. Đây là lời nhắc cho người bấm, không phải kiểm quyền; REST không có bước này.
- Xem trước chạy trên **cảnh báo** 7 ngày qua (tối đa 1.000, chạm trần thì nói "ít nhất"), không trên sự kiện. Điều kiện nhắc trường cảnh báo không giữ (luật khớp từng sự kiện) thì trang nói không xem trước được.
- Hạn gõ bằng số ngày, 1–365, điền sẵn 30.

**Trang nguồn (ticket 41).**

| Đường | Quyền của đường | Ghi chú |
|---|---|---|
| `GET /sources`, `/sources/{id}` | `sources.read` | nguồn ngoài phạm vi là 404; form chỉ hiện cho người được ghi |
| `POST /sources` | `sources.write`, mọi nguồn | tạo rồi 303 tới trang của nguồn |
| `POST /sources/{id}` | `sources.write`, mọi nguồn | chỉ ghi trường khác giá trị lúc mở trang (`was_*`) |
| `POST /sources/{id}/tokens` | `sources.write`, mọi nguồn | trả **200 kèm token**, không chuyển hướng |
| `POST /sources/{id}/tokens/{token}/revoke` | `sources.write`, mọi nguồn | một chiều |

```text
POST /sources/web-1/tokens  have=0
  → app: trong một giao dịch: thêm danh tính, đếm lại = 1 = have+1, ghi kiểm toán → 200, token trong <pre>, no-store
tải lại trang (trình duyệt gửi lại have=0)
  → đếm lại = 2 ≠ 1 → lui cả giao dịch → 409 "form này đã gửi rồi", không token nào được cấp
```

- **Token chỉ ở trong một phản hồi.** Chuyển hướng thì token phải nằm trong địa chỉ, cookie hay bộ nhớ của một bản; cả ba đều tệ hơn. `have` giữ cho tải lại trang không cấp thêm, không cần nhớ gì ở máy chủ, nên chạy được sau bộ cân bằng tải.
- **Không biết đã ghi hay chưa** (`ErrCommitUnknown`): vẫn hiện token, mã 503, kèm mã ngắn để người dùng tự kiểm; giấu đi mà đã ghi thì token không bao giờ lấy lại được.
- Trạng thái: còn danh tính dùng được và log cuối trong 8 phút là "đang gửi"; quá ngưỡng im của nguồn là "im, quá ngưỡng"; còn lại "không im quá ngưỡng". Giờ log cuối đọc `source_seen`, `jobs` ghi mỗi phút.
- Sự kiện đọc không ra 24 giờ: đọc kho bằng `siem_search` trong phạm vi người xem; kho không trả lời thì trang vẫn mở, ô ghi "không đếm được".
- "Gửi không có mã lô": `ingest` đếm theo nguồn trong bộ nhớ, `app` cộng vào `siem.source_stats` mỗi 60 giây (`ingest` không import `pgx`); chết thì mất tối đa 60 giây số đếm hiển thị.
- Chứng chỉ chỉ xem; thêm và thu hồi bằng `siemctl source cert`. Nguồn `smoke` chỉ xem.
- Trang kèm mẫu `curl`, Vector và syslog TLS; máy chủ không biết địa chỉ công khai của cửa nhận nên mẫu để chỗ trống `MAY-SIEM-GO`.

**Các trang còn lại.**

- **`/health`** (quyền `health.read`, ticket 42): chỉ đọc PostgreSQL: `health_issues`, `job_state` (hàng đợi, đĩa, đối soát, việc nền), `reconcile_state`, `sources`, `source_seen`, `source_gaps`, `rule_state`, `rule_gaps`. Mục chưa có số ghi "chưa có dữ liệu". Kiểu một máy và kiểu `lab` ghi "bản cài này không chịu được mất máy". `api` khai `HealthStore` bằng kiểu của mình, `app` cài bằng các hàm đọc của `lease`, `monitor`, `reconcile`, `detect` (không thêm mũi tên phụ thuộc). Không có đường REST.
  - Mỗi số kèm giờ của việc đã đo nó; việc lỡ quá ba nhịp (sàn 2 phút) hay lượt cuối hỏng thì ghi "số cũ".
  - **Kho sự kiện** là "không trả lời" khi lượt đo đĩa gần nhất hỏng, hay một luật báo `store-unavailable` sau lượt đo tốt cuối (đo đĩa 5 phút một lần, luật chạy dày hơn). **Kafka** xét theo `store-check`. Không ai hỏi gần đây thì "chưa rõ".
  - Việc canh sự cố không chạy thì danh sách sự cố ghi "CHƯA BIẾT", không ghi "không có sự cố".
  - Người bị giới hạn nguồn: bảng nguồn chỉ có nguồn của mình; sự cố im lặng của riêng một nguồn khác thì bỏ; sự cố nào có khoá hay tóm tắt nhắc tên một nguồn khác thì chỉ còn loại, giờ mở và mức. So theo nội dung, không theo danh sách loại sự cố, nên loại mới cũng được che.
  - Người không có `rules.read` chỉ thấy số luật đang mù, không thấy tên luật trong bảng luật (tên vẫn có thể nằm trong sự cố `rule-*`).
  - Hạn chứng chỉ (ticket 50) và bản sao kiểm toán (ticket 60) ghi "chưa có dữ liệu" khi việc nền của chúng chưa chạy lần nào. Bản sao kiểm toán có thêm nơi nó nằm lại: ở cùng máy, chưa rời máy, hay ở nơi khác.
- **`/admin`, `/me`, `/audit`** (ticket 43). Trang gọi `auth.Directory`, nơi giữ mọi luật; không có đường REST cho người, vai trò hay khoá.

  | Đường | Quyền của đường | Ghi chú |
  |---|---|---|
  | `GET /admin` | `users.write` | người, vai trò, khoá của mọi người (không bao giờ có chính khoá) |
  | `POST /admin/users` | `users.write` | trả **200 kèm mật khẩu đầu**, không chuyển hướng; gửi lại thì 409 vì tên đã có |
  | `POST /admin/users/{login}/role`, `/disable`, `/enable` | `users.write` | |
  | `POST /admin/roles`, `/admin/roles/{id}` | `users.write` | tạo, sửa vai trò tự tạo; phạm vi nguồn phải chọn rõ "mọi nguồn" hay "chỉ các nguồn đánh dấu" |
  | `POST /admin/keys/{owner}/{name}/revoke` | `users.write` | |
  | `POST /me/keys`, `/me/keys/{name}/revoke` | `apikeys.own` | khoá của chính mình; khoá trả **200**, hiện một lần |
  | `GET /audit` | `audit.read` | lọc `actor`, `action`, `from`, `to`; 100 dòng một trang, `before=` đi về dòng cũ. Quyền này chỉ có hiệu lực khi vai trò còn xem được nguồn `audit` (T-56) |

  - **Không cấp được thứ mình không có** (T-51): `Principal.CanGrant(vai trò)` đòi mọi quyền và mọi nguồn của vai trò đó nằm trong người làm, và vai trò `admin` chỉ `admin` đụng được. Kiểm cả vai trò **đang có** lẫn vai trò **sẽ có** (đổi vai trò, khoá, sửa vai trò), trong cùng giao dịch với thay đổi; vượt thì lùi cả giao dịch và ghi một dòng `denied`. Hôm nay chỉ `admin` có `users.write` nên luật này chưa chặn ai; nó có mặt để vai trò mới sau này không thành lối nâng quyền.
  - Quản trị viên cuối không khoá, không hạ (409), cùng câu lệnh mà `siemctl` dùng.
  - **Mật khẩu đầu tiên:** máy chủ sinh 20 ký tự A–Z, 2–7 (100 bit), hiện một lần, `must_change_password`, hết hạn sau 72 giờ. Người còn cờ đó không có quyền nào (`UserPrincipal` bỏ hết), bảng đường chỉ cho mở đường khai `Setup` (lúc ticket 43 tên là `FirstPassword`, đổi ở ticket 47; trang đổi mật khẩu, đăng xuất): trang khác chuyển về `/me`, REST trả 403. Khoá API của họ chưa dùng được. Đổi sang chính mật khẩu đầu thì bị từ chối. Đổi xong thì người tạo không còn biết mật khẩu. Quá hạn mà chưa đổi thì đăng nhập bị từ chối như sai mật khẩu, phiên đã mở cũng chết; cứu bằng `siemctl user password`.
  - **Khoá API của mình:** quyền chọn trong quyền đang có, trừ `apikeys.own` và `users.write` (chỉ dùng trên trang); hạn 1 tới 365 ngày. Khoá không tạo được khoá.
  - **Kiểm toán:** chuỗi được kiểm khi mở trang và giữ kết quả 1 phút (đọc cả bảng; đo 62 ms cho 50.000 dòng, TD-59). Gãy thì dải đỏ nói dòng đầu tiên gãy. Trang nói rõ điều nó không thấy được: dòng bị xoá ở cuối, cả chuỗi bị viết lại.
- **`/admin/channels`** (quyền `notify.write`, ticket 44): kênh, gửi thử, 100 tin mới nhất. `web` không import `notify`: nó khai interface `Channels`, `app` cài bằng các hàm của `notify` (không thêm mũi tên phụ thuộc). Không có đường REST.

  | Đường | Ghi chú |
  |---|---|
  | `GET /admin/channels` | kênh kèm tình trạng và số tin còn nợ; tin mới nhất kèm tiêu đề đúng như kênh nhận |
  | `POST /admin/channels` | thêm; mức và "chỉ việc gấp" để trống thì theo loại kênh, như `siemctl` |
  | `POST /admin/channels/{name}` | sửa; ô trống là giữ nguyên; đổi đích mà không nhập lại bí mật thì 422; không đổi gì thì không ghi gì |
  | `POST /admin/channels/{name}/enable`, `/disable` | tắt thì tin còn nợ giao cho kênh đang bật, như `siemctl` |
  | `POST /admin/channels/{name}/test` | xếp tin thử cùng dòng kiểm toán, **chờ tối đa 20 giây** `jobs` gửi; tới thì 303, không tới thì 422 kèm vì sao và tin thử bị bỏ |

  - **Quyền:** chỉ `admin` có `notify.write`, và nó chỉ có tác dụng khi vai trò xem được mọi nguồn (kênh nhận cảnh báo của mọi nguồn). Khoá API không xin được quyền này: không có đường REST để dùng.
  - **Bí mật đi một chiều.** `siem_api` cầm khoá bản cài và ghi được `secret_sealed`, nhưng **không được cấp quyền đọc cột đó** (mục 4): lỗi ở trang không làm lộ mật khẩu hộp thư hay token đang cất. Ô bí mật không bao giờ được điền lại, kể cả khi form bị từ chối.
  - **Gửi thử đi qua `jobs`**, không gửi từ `api`: thứ cần biết là khoá, mạng và `egress.allow` ở chỗ tin thật đi.
  - Lỗi hiện theo loại (`timeout`, `blocked`, `http-403`…), đổi thành câu tiếng Việt; không chữ nào của bên nhận được cất hay hiện (T-17). Cột mới `outbox.last_error` ghi loại lỗi của chính tin đó.
- **Kênh `teams`:** địa chỉ là webhook của Workflows; cả địa chỉ là bí mật (chỉ hiện tên máy), chỉ nhận https. Bộ chặn địa chỉ nội bộ áp như cũ (T-37). Tin là thẻ Adaptive Card 1.2 dùng `RichTextBlock`, vì khối đó không đọc Markdown: chữ từ log không thành liên kết (T-04). Thân quá 27 KiB thì cắt bớt (giới hạn của Teams là 28 KiB). Định dạng lấy theo tài liệu công khai của Microsoft, thử bằng máy chủ giả; **chưa thử với Teams thật**. Teams trả 2xx trước khi đăng tin, nên luồng Workflows hỏng sau đó thì siem-go không biết (TD-60).
- **TD-40:** `siemctl migrate up` xoá theo lô 5.000 dòng (mỗi lô một giao dịch) các tin đã gửi hay đã bỏ, cũ hơn 90 ngày. Giữ lại tin của sự cố **còn mở** (mất dòng là `jobs` gửi lại) và tin mà một kênh khác còn đang nợ. Tin cảnh báo cũ hơn 90 ngày xoá được: cửa sổ cũ hơn 96 giờ không được tính lại, nên không sinh lại được. Tin chưa gửi không bao giờ bị xoá. `jobs` vẫn không có quyền xoá.

## 4. Dữ liệu

PostgreSQL, migration `00024` trở đi (mỗi ticket thêm phần của mình; dưới đây là bản gộp đã chạy thử, mỗi lệnh chạy lại được):

```sql
CREATE TABLE IF NOT EXISTS siem.rules (
    rule_id    text        PRIMARY KEY CHECK (rule_id ~ '^[a-z0-9][a-z0-9-]{0,63}$'),
    version    integer     NOT NULL CHECK (version > 0),
    mode       text        NOT NULL CHECK (mode IN ('draft', 'record', 'alert', 'paused')),
    mode_since timestamptz NOT NULL DEFAULT now(),
    resumed_at timestamptz,
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS siem.rule_versions (          -- chỉ thêm
    rule_id    text        NOT NULL REFERENCES siem.rules,
    version    integer     NOT NULL CHECK (version > 0),
    source     text        NOT NULL CHECK (octet_length(source) BETWEEN 1 AND 65536),
    author     text        NOT NULL CHECK (author <> ''),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (rule_id, version)
);
GRANT SELECT ON siem.rules, siem.rule_versions TO siem_app, siem_api;
GRANT INSERT ON siem.rules, siem.rule_versions TO siem_api;
GRANT UPDATE (version, mode, mode_since, resumed_at, updated_at) ON siem.rules TO siem_api;

ALTER TABLE siem.rule_state
    ADD COLUMN IF NOT EXISTS config_version integer,
    ADD COLUMN IF NOT EXISTS last_run_at    timestamptz,
    ADD COLUMN IF NOT EXISTS last_match_at  timestamptz,
    ADD COLUMN IF NOT EXISTS error_since    timestamptz,
    ADD COLUMN IF NOT EXISTS partial_at     timestamptz,
    ADD COLUMN IF NOT EXISTS matches        bigint NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS empty_entities bigint NOT NULL DEFAULT 0;
GRANT SELECT ON siem.rule_state, siem.rule_gaps TO siem_api;

CREATE TABLE IF NOT EXISTS siem.rule_signals (
    signal_id    bytea       PRIMARY KEY CHECK (octet_length(signal_id) = 16),
    rule_id      text        NOT NULL,
    window_end   timestamptz NOT NULL,
    written      bigint      NOT NULL CHECK (written > 0),
    revision     integer     NOT NULL DEFAULT 1 CHECK (revision > 0),
    exception_id uuid,
    created_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS rule_signals_age_idx ON siem.rule_signals (window_end);
GRANT SELECT, INSERT, DELETE ON siem.rule_signals TO siem_app;
GRANT UPDATE (written, revision, exception_id) ON siem.rule_signals TO siem_app;

CREATE TABLE IF NOT EXISTS siem.exceptions (
    exception_id uuid        PRIMARY KEY,
    rule_id      text        REFERENCES siem.rules,      -- NULL: mọi luật
    condition    text        NOT NULL CHECK (octet_length(condition) BETWEEN 1 AND 4096),
    reason       text        NOT NULL CHECK (char_length(reason) BETWEEN 3 AND 500),
    author       text        NOT NULL CHECK (author <> ''),
    created_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL CHECK (expires_at > created_at AND expires_at <= created_at + interval '366 days'),
    disabled_at  timestamptz,
    disabled_by  text,
    hits         bigint      NOT NULL DEFAULT 0 CHECK (hits >= 0),
    last_hit_at  timestamptz
);
GRANT SELECT ON siem.exceptions TO siem_app, siem_api;
GRANT INSERT ON siem.exceptions TO siem_api;
GRANT UPDATE (disabled_at, disabled_by) ON siem.exceptions TO siem_api;
GRANT UPDATE (hits, last_hit_at) ON siem.exceptions TO siem_app;   -- siem_app không tạo, không sửa điều kiện

ALTER TABLE siem.alerts
    ADD COLUMN IF NOT EXISTS entity_hash      bytea CHECK (octet_length(entity_hash) = 32),
    ADD COLUMN IF NOT EXISTS quiet_until      timestamptz,
    ADD COLUMN IF NOT EXISTS merged_windows   integer NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS recount          bigint CHECK (recount > 0),
    ADD COLUMN IF NOT EXISTS closed_sources   text[],
    ADD COLUMN IF NOT EXISTS acknowledged_by  text,
    ADD COLUMN IF NOT EXISTS returned_at      timestamptz,
    ADD COLUMN IF NOT EXISTS returned_sources text[];
CREATE INDEX IF NOT EXISTS alerts_entity_idx ON siem.alerts (rule_id, entity_hash, window_start);
CREATE INDEX IF NOT EXISTS alerts_window_idx ON siem.alerts (rule_id, window_start);   -- ticket 35: xét lại cửa sổ đã đóng
CREATE INDEX IF NOT EXISTS alerts_legacy_entity_idx ON siem.alerts (rule_id, window_start) WHERE entity_hash IS NULL;
GRANT UPDATE (merged_windows, recount, returned_at, returned_sources) ON siem.alerts TO siem_app;
GRANT UPDATE (closed_sources, acknowledged_by) ON siem.alerts TO siem_api;

ALTER TABLE siem.searches
    ADD COLUMN IF NOT EXISTS kind   text NOT NULL DEFAULT 'query' CHECK (kind IN ('query', 'backtest')),
    ADD COLUMN IF NOT EXISTS params jsonb;

CREATE TABLE IF NOT EXISTS siem.source_stats (
    source_id text   NOT NULL,
    day       date   NOT NULL,
    batches   bigint NOT NULL DEFAULT 0 CHECK (batches >= 0),
    unnamed   bigint NOT NULL DEFAULT 0 CHECK (unnamed BETWEEN 0 AND batches),
    PRIMARY KEY (source_id, day)
);
GRANT SELECT, INSERT, DELETE ON siem.source_stats TO siem_app;
GRANT UPDATE (batches, unnamed) ON siem.source_stats TO siem_app;
GRANT SELECT ON siem.source_stats TO siem_api;

ALTER TABLE siem.users
    ADD COLUMN IF NOT EXISTS must_change_password boolean NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS password_expires_at  timestamptz;
GRANT INSERT ON siem.users, siem.roles TO siem_api;
GRANT UPDATE (role_id, disabled_at, must_change_password, password_expires_at) ON siem.users TO siem_api;
GRANT UPDATE (permissions, source_ids) ON siem.roles TO siem_api;
GRANT INSERT ON siem.api_keys TO siem_api;
GRANT UPDATE (revoked_at) ON siem.api_keys TO siem_api;

GRANT SELECT, INSERT ON siem.sources, siem.source_identities TO siem_api;
GRANT UPDATE (parser, timezone, storage_class, silent_after) ON siem.sources TO siem_api;
GRANT UPDATE (revoked_at) ON siem.source_identities TO siem_api;
GRANT SELECT ON siem.storage_classes, siem.config_versions TO siem_api;
GRANT UPDATE (version) ON siem.config_versions TO siem_api;

-- Thu hồi là một chiều: api ghi được cột này, nên database chặn việc khôi phục thay cho quyền theo cột.
CREATE OR REPLACE FUNCTION siem.refuse_unrevoke() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'revoked_at of % cannot change once set', TG_TABLE_NAME USING ERRCODE = 'check_violation';
END $$;
DROP TRIGGER IF EXISTS api_keys_revoke_once ON siem.api_keys;
CREATE TRIGGER api_keys_revoke_once BEFORE UPDATE OF revoked_at ON siem.api_keys
    FOR EACH ROW WHEN (OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at)
    EXECUTE FUNCTION siem.refuse_unrevoke();
DROP TRIGGER IF EXISTS source_identities_revoke_once ON siem.source_identities;
CREATE TRIGGER source_identities_revoke_once BEFORE UPDATE OF revoked_at ON siem.source_identities
    FOR EACH ROW WHEN (OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at)
    EXECUTE FUNCTION siem.refuse_unrevoke();

ALTER TABLE siem.notify_channels DROP CONSTRAINT IF EXISTS notify_channels_kind_check;
ALTER TABLE siem.notify_channels ADD CONSTRAINT notify_channels_kind_check CHECK (kind IN ('email', 'webhook', 'slack', 'telegram', 'teams'));
ALTER TABLE siem.outbox ADD COLUMN IF NOT EXISTS last_error text;
CREATE INDEX IF NOT EXISTS outbox_created_idx ON siem.outbox (created_at DESC);
GRANT UPDATE (last_error) ON siem.outbox TO siem_app;
-- Không có secret_sealed trong danh sách đọc: api ghi được bí mật, không đọc lại được.
GRANT SELECT (id, name, kind, target, min_severity, urgent_only, enabled, failures, retry_at, last_ok_at, last_error, created_at)
    ON siem.notify_channels TO siem_api;
GRANT INSERT ON siem.notify_channels, siem.outbox TO siem_api;
GRANT UPDATE (target, secret_sealed, min_severity, urgent_only, enabled, failures, retry_at) ON siem.notify_channels TO siem_api;
GRANT SELECT ON siem.outbox TO siem_api;
GRANT UPDATE (dropped_at, next_attempt_at) ON siem.outbox TO siem_api;

-- Trang sức khoẻ và trang nguồn chỉ đọc.
GRANT SELECT ON siem.health_issues, siem.job_state, siem.source_seen, siem.source_gaps, siem.reconcile_state TO siem_api;
```

Hàm có khối `$$` nên trong tệp migration phải đứng giữa `-- +goose StatementBegin` và `StatementEnd`.

ClickHouse, migration `0007`: `ALTER TABLE ${db}.events ADD COLUMN IF NOT EXISTS origin_source_ids Array(LowCardinality(String))`. Proto: `SOURCE_AUTH_INTERNAL = 4`, `NormalizedEvent.origin_source_ids = 32`.

## 5. Trần

| Thứ | Trần | Chạm thì |
|---|---|---|
| Luật | 200 | 409 khi tạo |
| YAML một luật | 64 KiB | 400 |
| Cửa sổ / bước | ≤ 10 | 400 |
| Lần khớp một lần chạy | 2.000 | mục 3.3 |
| Dòng quét một cửa sổ (đường Go) | 1 triệu | khoảng hở `limit` (luật `stats`), `too_many_events` và sự cố "không phủ hết" (luật từng sự kiện) |
| Ngoại lệ đang bật | 1.000 | 409 khi tạo |
| Điều kiện / lý do | 4 KiB / 3–500 ký tự | 400 |
| Hạn ngoại lệ | 366 ngày | 400 |
| Thử trên dữ liệu cũ | 30 ngày, 5 phút, 200.000 lần khớp (thực thể × cửa sổ) | 400, `partial` |
| `rule_signals` | 32 ngày | `jobs` xoá |

Một lần chạy `do-mat-khau` ở 1.000 sự kiện mỗi giây khoảng 1 giây (mục 3.0). Tối đa 4 luật chạy cùng lúc, nên 200 luật cỡ đó chu kỳ 1 phút không kịp: ticket 34 đo lại với bộ luật đi kèm và ghi số; luật trễ đã hiện ở `rule status` và báo động.

## 6. Khi lỗi

| Chết hay chậm | Luật | Người dùng thấy |
|---|---|---|
| Kafka, hay `events.norm` đầy 90% | tín hiệu không ghi được, mốc đứng, không cảnh báo; sống lại thì chạy bù (INV-06) | sức khoẻ luật `kafka-unavailable` / `kafka-full` |
| ClickHouse | như hôm nay: mốc đứng | `store-unavailable`; `/health`, `/rules` vẫn mở |
| PostgreSQL | không chạy, không ghi gì | trang ra 503 tĩnh |
| Chết giữa Kafka và `COMMIT` | chạy lại, tín hiệu cùng mã và phiên bản | một tín hiệu, một cảnh báo |
| Luật panic hay quá nặng | ngắt như LLD 04 | `disabled`; luật khác đúng hạn (NFR-17) |
| Bản trong bảng không biên dịch được | riêng luật đó không chạy | `broken`, `query-error` |
| Đóng và thêm nguồn cùng lúc | khoá hàng xếp hai bên | 409 hay cảnh báo quay về "mới"; không im lặng |

## 7. Quan sát

Thêm vào số đo của `detect`: `siem_rule_signals_total{rule,suppressed}`, `siem_rule_matches_dropped_total{rule}`, `siem_alerts_total{rule,outcome="returned"}` cho cảnh báo quay về "mới"; `siem_search_backtests_total{state}`. Log như LLD 04: không giá trị thực thể, không điều kiện ngoại lệ, không token, không mật khẩu.

## 8. Chuyển đổi và quay lui

Thứ tự ticket giữ cây mã xanh: 28 (bảng, gieo, `jobs` đọc bảng) → 29 (tín hiệu) → 30 → 31 → 32 → 33, 34, 35, 36 → 37, 38 → 39, 40. Ticket 41, 43, 44 không đụng `detect`.

Bản cài một máy nâng cả bốn tiến trình cùng lúc. Ai đặt `jobs.rules_dir` khác mặc định thì phải đặt ở chỗ `siemctl migrate up` đọc được (tệp cấu hình chung, hay env của chính lệnh đó), không chỉ ở env của `jobs`: không thì luật tự viết không được gieo và **ngừng chạy sau khi nâng**. Kiểu tách tiến trình phải nâng `event-sink` **trước** `jobs`, vì `event-sink` cũ từ chối `source_auth` mới.

**Luật đi kèm đổi ở bản mới không tự vào bản cài cũ** (bảng là sự thật). Bản cài đã có bảng luật với `do-mat-khau` bản 1 thì phải gửi bản 2 (`step: 1m`) một lần bằng `PUT` sau khi nâng; không gửi thì nó chạy với bước nửa cửa sổ, vẫn hơn hôm nay. Bản nâng thẳng từ giai đoạn 2 hay từ đợt 2 chưa có bảng luật, nên `migrate up` gieo luôn bản 2 (đã thử cả hai ở ticket 45).

**Quay lui** (`current` trỏ lại bản cũ, lược đồ giữ nguyên) chạy được, với những cái mất sau:

- Luật chạy theo **tệp**: sửa, chế độ, ngoại lệ và nguội trên bản mới đều không còn tác dụng. Chép lại YAML từ `GET /v1/rules/{id}` trước khi quay lui nếu cần.
- Tín hiệu còn nằm trong Kafka vào DLQ của `event-sink` cũ. Cảnh báo không mất.
- Bản cũ không biết `findings`: luật có bộ lọc rất rộng đếm cả tín hiệu.
- Mật khẩu tạm của người mới tạo thành mật khẩu thường; kênh `teams` không gửi được.

## 9. Test

Tên test theo ticket 28 tới 44 và ADR; thêm:

- `TestRules_SeedThenEdit_INV05`: gieo, sửa, gieo lại không đè.
- `TestE2E_ExceptionFromAlert`: đợt vắt ranh giới ra một cảnh báo; tạo ngoại lệ bằng Chrome từ cảnh báo đó; phát lại thì chỉ có tín hiệu bị chặn (3A.5).
- `TestRules_OldVersionColumnUntouched`: nâng từ dòng trạng thái của bản cũ thì mốc giữ nguyên; sửa luật trên bản mới không đổi `rule_state.rule_version`. `alert_id` không mang số bản (`TestAlert_CountOnlyGrows_INV05`), nên tính lại cửa sổ cũ ra đúng mã cũ.
- `TestRuleMode_ResumeAfterDowntime_INV06`: tạm dừng và bật lại khi `jobs` không chạy; vẫn có khoảng hở `paused`, không chạy bù.
- `TestDecide_Table`: hàm quyết định với mọi trạng thái của ADR-0047, dùng chung cho chạy thật và thử.
- `TestRule_Cooldown_ClosedKeepsSources`: số đếm lại của cảnh báo đã đóng không kéo sự kiện của nguồn khác vào.
- `TestSignal_RewriteTakesNewest`: ghi lại khi gấp đôi; câu danh sách và câu gom cùng lấy bản mới.
- `TestAlert_NarrowCoversMergedWindows`: cảnh báo đã gộp, câu Xem sự kiện ra đủ số.
- `TestRoles_UnrevokeRefused_T54`: `siem_api` thu hồi được, không khôi phục được.
- `TestSmoke_OverlappingWindows`: chặng "luật" tìm được cảnh báo ở cửa sổ lệch nửa bước.
- `TestRule_UpgradeNoSecondAlert_INV05`: cửa sổ đã tính theo kiểu không gối, nâng lên rồi có log muộn: không ra cảnh báo lần hai.
- `TestRule_OverlapKillJobs_INV05_F07` (E2E): đợt 20 phút, giết `jobs` giữa đợt: một cảnh báo đủ số (bài thoát 7).

## 10. Phương án đã loại

| Phương án | Vì sao không |
|---|---|
| `jobs` tự gieo luật lúc khởi động | `siem_app` không ghi được bảng luật (ADR-0046) |
| Chế độ là cột riêng, không nằm trong YAML | YAML đang hiện nói một đằng, luật chạy một nẻo |
| `migrate up` đè luật chưa ai sửa trên web bằng tệp mới | Người sửa tệp rồi tưởng luật đã đổi theo tệp; hai nguồn sự thật |
| Ghi đè `rule_state.rule_version` bằng bản trong bảng | Quay lui là bản cũ bỏ qua mọi luật đã sửa |
| Cửa sổ trượt theo từng sự kiện | Chỉ làm được với luật đếm, và thêm một bộ tính thứ hai phải giữ khớp |
| Đếm theo bước rồi cộng trượt trong Go | Nhanh hơn nhiều cho luật `count()`, nhưng là đường tính thứ hai cho một phần luật; làm khi số đo đòi (TD-56) |
| Ghi tín hiệu mỗi lần số đếm đổi | Luật cửa sổ 24 giờ ra hàng nghìn dòng cho một tín hiệu |
| Số sự kiện của cảnh báo = tổng các cửa sổ | Đếm trùng (INV-11) |
| Mật khẩu đầu tiên bằng liên kết dùng một lần | Người tạo cũng thấy liên kết, không hơn gì mà thêm một loại token |
| Trang sức khoẻ hỏi thẳng ClickHouse, Kafka | Kho chết là mất đúng trang cần lúc đó |

## 11. Nợ và việc còn mở

- **TD-56** (đã ghi vào sổ): thử trên dữ liệu cũ và mỗi lần chạy tính từng cửa sổ một câu; ở 1.000 sự kiện mỗi giây, 5 phút chỉ phủ gần 2 ngày của `do-mat-khau`.
- TD-15, TD-30 trả bởi ticket 34, 32; TD-37 bởi 29; TD-40 bởi 44; TD-16 cập nhật ở 35.
- Số trên tín hiệu có thể thấp tới một nửa số thật (ADR-0036 đã nhận); số đúng nằm trên cảnh báo.
- Số khớp và tỉ lệ thực thể rỗng của một luật tính trên mọi nguồn, ai có `rules.read` cũng thấy.

## 12. Cần ddevtk xem

Người viết tự chọn các chỗ sau; không chỗ nào yếu hơn điều đã chốt lúc grill.

1. Đổi chế độ cũng tăng số phiên bản (mục 3.1).
2. Theo bảng quyền đã chốt, `analyst` chỉ viết nháp và thử; bật, tạm dừng và sửa luật đang chạy là việc của `admin`.
3. Luật khớp từng sự kiện lấy mã tín hiệu theo `event_id`, công thức ADR-0036 ghi cho "luật tức thời"; công thức theo cửa sổ sẽ gộp mọi lần khớp của một thực thể thành một tín hiệu, trái "mỗi lần khớp là một tín hiệu".
4. Thu hồi một chiều chặn bằng trigger; T-54 đổi vì người thường tự tạo khoá trên web.
5. Bản cài hằng ngày đang chạy giai đoạn 2 chưa có bảng luật, nên nâng là gieo thẳng `do-mat-khau` bản 2, không phải gửi `PUT` (ticket 45 đã thử).
6. Danh sách ngoại lệ chỉ người xem được mọi nguồn mới thấy.
7. Giá trị đã bị cắt trên cảnh báo thì điều kiện điền sẵn so phần đầu, rộng hơn đúng thực thể đó; trang nói trước khi lưu. Chọn khác là không điền sẵn.
8. `sources.write` đòi xem mọi nguồn, như `rules.publish`: người chỉ xem vài nguồn mà cấp được token thì gửi được log giả vào nguồn họ không thấy.
9. Nhãn "danh tính yếu" ở trang nguồn (kế hoạch 3A.6c) làm cùng nguồn nhận theo địa chỉ của 3B: bản này chưa có loại nguồn nào như vậy.
10. Cấp token không có đường REST: token chỉ hiện cho người, một lần. Kịch bản thì dùng `siemctl token create`.
11. Trang sức khoẻ che theo nội dung: tên nguồn trùng một chữ thường trong câu sự cố (ví dụ nguồn tên `events`) thì người bị giới hạn thấy ít hơn cần, không bao giờ nhiều hơn. Không có `GET /v1/health`; máy giám sát ngoài đã có `/metrics` và kênh gửi sự cố.
12. Người, vai trò, khoá không có đường REST: ticket 43 chỉ đòi "không cần dòng lệnh". Ai cần tự động hoá thì dùng `siemctl`.
13. Trang quản trị không đặt lại mật khẩu của ai và không mở khoá chờ đăng nhập (`siemctl user password`, `user unlock`): ngoài phạm vi ticket, và đặt lại mật khẩu từ web là một cách chiếm tài khoản người khác. Cái mất: người mới để quá 72 giờ thì quản trị phải vào máy chủ.
14. Kênh Teams yếu hơn các kênh khác một chỗ: "đã gửi" chỉ nghĩa là Microsoft đã nhận, không phải tin đã hiện trong Teams (TD-60). Trang kênh cũng không bỏ hay gửi lại hàng đợi (`siemctl notify drop`, `retry`), và không xoá kênh: ngoài phạm vi ticket.
