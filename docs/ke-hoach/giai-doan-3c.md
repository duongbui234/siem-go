# Giai đoạn 3C: Nhân bản phần Go

**Trạng thái:** Grill xong hai vòng ngày 02/01/2027 (mục 9); ddevtk duyệt ADR-0068 và 0069 cùng ngày. [Spec và 27 ticket](../../.scratch/giai-doan-3c/spec.md) đã viết. Soát lại theo mã 3B và thử trước phần cân bằng tải ngày 02/01/2027 ([số đo 02/01/2027](../nghien-cuu/2027-01-02-do-truoc-giai-doan-3c.md)). Chưa có mã.

**Cần xong trước:** mã của giai đoạn [2](giai-doan-2.md) và [3B](giai-doan-3b.md); bài thoát của 2, 3A, 3B chỉ chặn tag `v0.3.0` (G3C-13). **ADR:** [0022](../adr/0022-luat-tuc-thoi-doc-kafka.md), [0023](../adr/0023-ban-chup-nguon-va-token.md), [0027](../adr/0027-luat-theo-lich-nhieu-ban.md), [0029](../adr/0029-can-bang-tai-va-san-sang.md), [0030](../adr/0030-ba-mien-loi-hai-kieu-cai.md), [0068](../adr/0068-han-muc-va-dia-chi-udp.md), [0069](../adr/0069-hai-phien-ban-chay-lan.md). **Tag khi xong:** `v0.3.0`, tag chung của cả giai đoạn 3.

## 1. Xong thì bạn làm được gì

Trên máy này sẽ có ba `ingest`, hai bản của mỗi loại tiến trình Go còn lại, và hai HAProxy chung một địa chỉ ảo đứng trước. Bạn giết bất kỳ tiến trình Go nào khi đang có tải: log gửi qua HTTP không mất, cảnh báo không trùng. Bạn thay từng tiến trình sang bản mới rồi lùi lại, và người gửi không thấy lỗi nào.

Hai điều nói trước:

- Kafka vẫn ba broker trên một máy, ClickHouse và PostgreSQL vẫn **một** bản. Giết hai thứ sau thì hệ thống dừng một phần; nhân bản chúng là giai đoạn 4.
- Kiểu `single` bạn dùng hằng ngày vẫn chạy một tiến trình. Nó được hưởng hạn mức theo nguồn, trần bộ nhớ và cách tắt mới, nhưng không được hưởng "nâng cấp không gián đoạn" (câu G3C-2).

Kết quả dưới đây là dự kiến, tên lệnh `make` có thể đổi khi viết LLD.

```sh
make lab-multi-up          # dựng 3 ingest, 2 bản mỗi loại còn lại, 2 HAProxy
# → 13 tiến trình Go sẵn sàng; địa chỉ ảo 172.31.86.100 đang ở lb-1

bin/loggen -url https://172.31.86.100:8444/ingest -token-file /tmp/bastion.token \
  -rate 1000 -duration 5m &
docker kill siem-go-lab-ingest-2-1
# → loggen: gửi 300000, nhận 300000, lô phải gửi lại 3, lô bỏ 0

make drill-rolling FROM=v0.3.0-rc.1 TO=HEAD    # nâng từng tiến trình rồi lùi lại
# → yêu cầu lỗi 0; đối soát: nhận 300000, trong kho 300000; cảnh báo trùng 0
```

## 2. Hôm nay có gì

| Trong mã | Còn thiếu |
|---|---|
| `internal/app/app.go`: nhận SIGTERM thì hạ `/readyz` rồi **huỷ ngay** mọi việc; `-target` nhận một tên hoặc `all`; hạn tắt mặc định 30 giây | Khoảng chờ 6–10 giây của ADR-0029. Hôm nay cổng đóng trước khi cân bằng tải biết |
| `internal/ingest`: syslog TLS và `POST /ingest`; Kafka đứng thì trả 503 mà `/readyz` vẫn 200 | Năm cửa đã đủ từ 3A.7. Chưa cửa nào biết mình đứng sau cân bằng tải |
| `internal/ingest/conn.go`: địa chỉ người gửi là `RemoteAddr()`; lúc tắt thì ngừng đọc ngay | Sau cân bằng tải, `RemoteAddr()` là địa chỉ cân bằng tải. Dữ liệu đã tới socket mà chưa đọc thì mất |
| `ingest.queue_bytes` 8 MiB mỗi nguồn, `ingest.total_queue_bytes` 64 MiB cả tiến trình; mỗi cửa tối đa 1.024 kết nối | Hạn mức theo giây cho từng nguồn; trần kết nối theo nguồn (TD-33) |
| `kafkax.Fill`: đo hàng đợi, dừng ở 90% | Mất số đo thì mỗi bản chỉ đếm byte của mình, nhân với số bên ghi cố định (`FillConfig.Writers`, 2 với `events.norm`); ở đây phải là số bản đang sống (TD-37) |
| `internal/auth/limiter.go`: đăng nhập hỏng 20 lần trong 10 phút từ một địa chỉ thì địa chỉ đó phải chờ, tối đa một phút mỗi lần | Địa chỉ lấy từ `RemoteAddr()`. Sau HAProxy mọi người chung một địa chỉ, nên một người gõ sai làm **cả tổ chức** phải chờ; kiểm toán cũng ghi địa chỉ của HAProxy |
| `internal/e2e/chaos_test.go`: giết `ingest`, `normalizer`, `event-sink`, `jobs` hay bản `all` | Chưa giết `matcher` và `api`; mỗi loại mới một bản |
| `internal/lease`: quyền chạy, thế hệ, trả quyền khi tắt; dùng cho luật và mọi việc nền | Không thiếu |
| `internal/platform/kafkax`: nhận ra lúc bị loại khỏi nhóm đọc (`ErrFenced`), không tự commit | Không thiếu; `matcher` (3B.4) dùng lại |
| `internal/sink`: test hai bản chia lại, bị loại khi đang ghi, bị giết sau khi ghi | Test hai bản cho `matcher`, `jobs`, `normalizer`; test dừng hình tiến trình thật |
| `deploy/lab/compose.yaml`: 3 Kafka, 1 ClickHouse, 1 PostgreSQL, Prometheus, Grafana, Jaeger | Chưa có cân bằng tải. siem-go đã có image và chạy trong container ở `deploy/single/`, nhưng chỉ một tiến trình |
| `.github/workflows/ci.yml`: `buf breaking` so lược đồ protobuf với commit trước | Không chỗ nào chạy **bản cũ** của chương trình |

## 3. Làm và không làm

**Làm:**

- Hai HAProxy, một địa chỉ ảo, ba `ingest`; PROXY protocol chỉ tin địa chỉ đã khai.
- Hạn mức theo nguồn, tự chia lại khi số `ingest` đổi; trần byte của cả tiến trình.
- Trả nợ ở 3C.2: TD-33 (trần kết nối syslog theo nguồn, và đóng ngay kết nối im của chứng chỉ đã thu hồi), TD-37 (mức đầy hàng đợi khi nhiều bản cùng ghi).
- Tắt có thứ tự; đóng êm kết nối syslog sống lâu.
- Hai `jobs`, hai `matcher`: chết, dừng hình, lệch giờ.
- Bài thử chạy lẫn hai phiên bản, nâng rồi lùi (F-17), nằm trong CI.

**Không làm:**

- Nhân bản Kafka cho đúng nghĩa ba máy, ClickHouse, PostgreSQL: giai đoạn 4.
- Đồng hồ lệch ở máy chạy ClickHouse và PostgreSQL: 4.6.
- Lệnh cài và nâng cấp cho kiểu ba máy: 5.2.
- Cắt máy thật, đo gói UDP mất trên mạng thật (F-19): giai đoạn 7.
- Tự thêm bản khi tải tăng, Kubernetes: không có trong kế hoạch tới 1.0.

Không ca nào trong 24 ca thử lấy từ nano, và không ý nào trong báo cáo AiSOC, được giao cho 3C.

## 4. Đi theo một ví dụ

Nguồn `bastion` có hạn mức 3 MB/giây. Nó gửi lô `b-7`, 500 dòng, 180 KB, **đúng lúc** `ingest-2` đang được thay sang bản mới.

```text
09:01:00  ingest-2 nhận SIGTERM
          /readyz của nó                      → 503
          cổng 8444 của nó                    → VẪN mở, vẫn nhận
          dòng của nó ở siem.instances → đã xoá

09:01:02  lb-1 hỏi /readyz của ingest-2       → hỏng 1/3 lần, vẫn còn trong danh sách
09:01:03  lô b-7 tới 172.31.86.100:8444       → lb-1 giữ địa chỉ ảo, chọn đúng ingest-2
          người kết nối là 172.31.86.11       → có trong trusted_proxies
          X-Forwarded-For: 172.31.86.1        → được tin, là địa chỉ người gửi
          token                               → nguồn bastion (từ bản chụp, không hỏi PostgreSQL)
          N ingest-2 đang nhớ = 3             → phần của máy này: 3 / 3 = 1 MB/giây
          thùng của bastion còn 9,8 MB        → đủ, không 429
          byte đang giữ 2 MB, trần 64 MiB     → đủ, không 503
          Kafka xác nhận                      → 200 kèm "Connection: close"

09:01:05  ingest-1, ingest-3 đọc lại số máy   → N = 2, mỗi máy cho bastion 1,5 MB/giây
09:01:06  lb-1 hỏi lần 3                      → 503, loại ingest-2; không gửi gì tới nó nữa
09:01:08  ingest-2 đóng cổng, chờ lô đang chạy, đẩy hết producer, đóng Kafka
09:01:09  ingest-2 thoát                      → đã trả lời mọi yêu cầu nó nhận
09:01:15  bản mới lên, /readyz 200 hai lần    → lb-1 nhận lại; N = 3
```

- **Nhánh chạy:** "đang tắt mà vẫn nhận". Đó là cả lý do có 8 giây chờ.
- **Nhánh không chạy:** 429, 503, và gửi lại. Với mã hôm nay, cổng đóng ngay ở 09:01:00 và lô `b-7` gặp "từ chối kết nối" ở 09:01:03.
- Nếu `ingest-2` bị `kill -9` lúc 09:01:03 thì không có 200 nào. Người gửi gửi lại **cùng mã lô** `b-7`, rơi vào `ingest-1`. Nếu Kafka đã nhận lần đầu, hai lần có cùng `event_id` nên kho chỉ giữ một.

## 5. Các lát, theo thứ tự làm

Hai đợt (G3C-14), mỗi đợt một LLD và một lần nâng bản cài hằng ngày ở cuối: **đợt 1** là 3C.1 đến 3C.3, **đợt 2** là 3C.4 và 3C.5.

| Khối | Lát | Cần trước | Số ticket dự kiến |
|---|---|---|---|
| 3C.1 | Hai HAProxy, địa chỉ ảo, ba `ingest`, PROXY protocol | 1.3, 3A.7, 3B.10 | 4 |
| 3C.2 | Hạn mức theo nguồn, trần byte của tiến trình | 3C.1, 1.2 | 3 |
| 3C.3 | Tắt có thứ tự, đóng êm syslog | 3C.1 | 3 |
| 3C.4 | Hai `jobs`, hai `matcher` | 2.1, 3B.4, 3C.1 | 3 |
| 3C.5 | Chạy lẫn hai phiên bản (F-17) | 3C.1 đến 3C.4 | 4 |
| Thoát | Chạy trọn mục 7, ghi số đo | 3C.5 | 1 |

### 3C.1 Hai HAProxy, một địa chỉ ảo, ba ingest

**Việc:** Dựng cỡ lab nhiều bản. Hai container cân bằng tải, mỗi container có HAProxy và keepalived. keepalived giữ địa chỉ ảo bằng VRRP: máy chính báo "tôi còn sống" mỗi giây, máy phụ không nghe thấy nữa thì nhận địa chỉ.

```mermaid
flowchart LR
  A["Người gửi"] --> V["Địa chỉ ảo 172.31.86.100"]
  V --> L1["lb-1: HAProxy, keepalived"]
  V -. "lb-1 chết" .-> L2["lb-2: HAProxy, keepalived"]
  L1 --> I1["ingest-1"]
  L1 --> I2["ingest-2"]
  L1 --> I3["ingest-3"]
  L1 --> P["api-1, api-2"]
```

**Chỗ chạm:** mới `internal/platform/proxyproto`, `deploy/lab/compose.multi.yaml`, `deploy/lab/lb/`; sửa `internal/ingest`, `internal/api` (tin `X-Forwarded-For`), `scripts/lab-certs.sh` (chứng chỉ có địa chỉ ảo), [mo-hinh-de-doa.md](../mo-hinh-de-doa.md) (T-30). Image của siem-go đã có từ 2.10.

**Hợp đồng:**

| Cửa | HAProxy làm gì | Địa chỉ người gửi |
|---|---|---|
| HTTP 8444, web và API 8086 | L7: giải TLS, chia **từng yêu cầu**, mã hoá lại tới tiến trình (câu G3C-1) | `X-Forwarded-For`, HAProxy ghi đè giá trị người gửi tự đặt |
| Syslog TLS 6514, TCP 5514 | L4: chuyển thẳng, `send-proxy-v2` | PROXY protocol v2 |
| Syslog UDP 5514 | Không qua HAProxy: một địa chỉ ảo riêng, nằm ở một `ingest` đang dùng được ([ADR-0068](../adr/0068-han-muc-va-dia-chi-udp.md)) | Địa chỉ gói tin |
| HTTP có mTLS | **Chưa làm ở 3C:** `ingest` chưa có cửa này, HTTP chỉ nhận token (TD-142). Khi có thì L4 ở một cổng riêng | PROXY protocol v2 |

HAProxy hỏi `GET /readyz` ở cổng 9464: `inter 2s fall 3 rise 2`. Trang 503 của chính HAProxy cũng kèm `Retry-After`.

```yaml
ingest:
  trusted_proxies: ["172.31.86.11/32", "172.31.86.12/32"]  # từng máy, không khai cả dải
api:
  trusted_proxies: ["172.31.86.11/32", "172.31.86.12/32"]
```

```go
// Listener bọc một net.Listener và thay RemoteAddr bằng địa chỉ trong header.
// Accept không bao giờ chờ header: một người lạ gửi chậm không chặn được người khác.
type Listener struct {
    net.Listener
    Trusted       []netip.Prefix // những địa chỉ được gửi header, và BẮT BUỘC phải gửi
    HeaderTimeout time.Duration  // 5 giây
}
```

Lớp bọc này chỉ dùng cho cửa syslog; cửa HTTP thường đọc `X-Forwarded-For`. Header nằm **trước** TLS, vì HAProxy không giải mã. Luật đọc, theo [đặc tả PROXY protocol](https://www.haproxy.org/download/3.2/doc/proxy-protocol.txt):

| Kết nối | Có header | Kết quả |
|---|---|---|
| Từ địa chỉ đã khai | v2 lệnh `PROXY` | Dùng địa chỉ trong header |
| Từ địa chỉ đã khai | v2 lệnh `LOCAL` | Dùng địa chỉ thật của kết nối; đặc tả bắt phải nhận |
| Từ địa chỉ đã khai | Không, thiếu, hoặc quá hạn | Đóng |
| Từ nơi khác | 12 byte đầu là chữ ký PROXY | Đóng, tăng số đo (T-30) |
| Từ nơi khác | Không | Kết nối thẳng, xử lý bình thường |

Hai chỗ ADR-0029 nói mà HAProxy không có sẵn, tra ở [tài liệu cấu hình 3.4](https://docs.haproxy.org/3.4/configuration.html):

- "Không bao giờ loại quá nửa": HAProxy không có tham số này. Sẽ dựng bằng hai nhóm máy: nhóm một loại máy theo tỉ lệ lỗi, và khi nhóm một còn dưới hai máy thì chuyển sang nhóm hai, chỉ nhìn `/readyz` (G3C-8). Đã thử: yêu cầu nhận 503 giảm từ 33,9% xuống 1,4%.
- UDP: bản cộng đồng không chia UDP thường, nên UDP đi bằng địa chỉ ảo riêng; đó là [module của bản trả tiền](https://www.haproxy.com/documentation/haproxy-enterprise/enterprise-modules/udp-load-balancing/overview/).

Trong container, `ingest` không còn chỉ nghe ở `127.0.0.1`, nên theo T-21 nó bắt buộc có TLS, kể cả chặng từ HAProxy vào. Mạng này là mạng cầu nối riêng của Docker trên máy; không mở cổng nào ra ngoài.

**Khi hỏng:**

- Một `ingest` chết: HAProxy không nối được thì chuyển sang máy khác (`option redispatch`); yêu cầu đang dở nhận 502, người gửi gửi lại. Loại hẳn sau tối đa 6 giây.
- `lb-1` chết: `lb-2` nhận địa chỉ sau khoảng 3,6 giây, đo được 3,0–3,7 ([RFC 5798](https://www.rfc-editor.org/rfc/rfc5798.txt), ba nhịp cộng một phần theo độ ưu tiên). Mọi kết nối TCP qua `lb-1` đứt. Người gửi HTTP gửi lại; dòng syslog đang bay thì mất.
- HAProxy chết mà keepalived sống: `vrrp_script` hỏi mỗi giây và làm keepalived nhả địa chỉ, gián đoạn khoảng 1 giây. Không dùng `track_process`: đã thử, trong container nó không nhả ([số đo 02/01/2027](../nghien-cuu/2027-01-02-do-truoc-giai-doan-3c.md)).
- Kafka nghẽn: cả ba `/readyz` vẫn 200, yêu cầu nhận 503.

**Test:**

- `TestListener_TrustedHeader`, `TestListener_LocalCommand`, `TestListener_SlowHeaderDoesNotBlockAccept`.
- `TestListener_UntrustedHeaderClosed_T30`: header từ địa chỉ lạ bị đóng, không đọc tiếp byte nào.
- `TestIngest_ForwardedForFromStranger_T30`: `X-Forwarded-For` từ nơi khác không đổi địa chỉ ghi lại.
- `FuzzReadHeader`: byte bất kỳ không làm panic, không đọc quá 4 KiB.
- `TestE2E_RevokeAcrossThreeIngest_INV09`: thu token, cả ba bản trả 401 trong 10 giây.
- `TestE2E_KafkaStalled60s`: `/readyz` của cả ba là 200, yêu cầu nhận 503 kèm `Retry-After`, không yêu cầu nào treo.
- `TestLogin_LimiterSeesClientBehindProxy_T30`: 20 lần sai từ một người sau HAProxy không làm người khác phải chờ; `X-Forwarded-For` từ nơi chưa khai không đổi địa chỉ được đếm.
- `TestE2E_AnyAPIInstance`: đăng nhập ở `api-1`, trang kế tiếp và huỷ tìm kiếm ở `api-2` đều được.
- `drill-udp-move`: thay bản `ingest` giữ địa chỉ UDP, mất 0 gói; giết nó, ghi số gói mất; cắt riêng Kafka của nó, địa chỉ chuyển đi.
- `drill-lb-kill`: giết `lb-1`; HTTP có gửi lại 0 mất.

**Bài học Go:** tự bọc `net.Listener` và `net.Conn`, giống middleware nhưng nằm dưới cả HTTP lẫn TLS. `Accept` trả về ngay, việc chậm để lần `Read` đầu tiên làm.

**Xong khi:** `make lab-multi-up` rồi `curl` địa chỉ ảo chín lần thì số đo của ba `ingest` đều tăng; các test `_T30` xanh.

### 3C.2 Hạn mức theo nguồn và trần byte của tiến trình

**Việc:** Với HTTP, mỗi `ingest` cho nguồn S đúng `hạn mức của S / N`, N là số `ingest` đang sống; với syslog (TCP, TLS, UDP) thì trọn hạn mức ([ADR-0068](../adr/0068-han-muc-va-dia-chi-udp.md)). Mọi nguồn có sẵn 2 MB/giây; lần đầu chạm thì mở sự cố. Trần byte 64 MiB của cả tiến trình đã có cho HTTP từ 1.3; ở đây nó thành **một** trần chung cho mọi cửa, gồm cả syslog và phần giải nén, và được đo với bộ nhớ thật.

`ingest` không được import `pgx` (INV-15, F-20), vậy N từ đâu ra:

```text
ingest-1 (gói app nối dây)
  mỗi 5 giây, gói source:  UPSERT dòng của mình vào siem.instances
                           đếm dòng có last_seen trong 15 giây, giờ của PostgreSQL  → 3
  gói ingest:              chỉ thấy một hàm Live() int                              → 3
```

**Chỗ chạm:** mới `internal/ingest/quota`; sửa `internal/source` (nhịp sống, đếm), `internal/snapshot` (phép kiểm riêng cho từng loại), `internal/app` (nối dây), `internal/ingest`, một migration PostgreSQL.

**Hợp đồng:**

```sql
CREATE TABLE siem.instances (
  instance_id uuid PRIMARY KEY,            -- sinh lúc khởi động; -target=all cần một dòng mỗi target, LLD 15 chốt khoá
  target      text NOT NULL,               -- ingest, normalizer, jobs…; hạn mức chỉ đếm ingest
  last_seen   timestamptz NOT NULL         -- now() của PostgreSQL
);
-- cột mới ở siem.sources: byte mỗi giây sau giải nén; nguồn đã có cũng nhận mặc định
ALTER TABLE siem.sources ADD COLUMN max_bytes_per_second bigint NOT NULL DEFAULT 2000000;
```

Hai chỗ khác dùng cùng con số N:

- **Mức đầy hàng đợi (TD-37):** khi mất số đo, mỗi `ingest` nhân phần mình ghi với N (ADR-0042). `normalizer` và `jobs` cùng ghi `events.norm` nên dùng số bản đang sống của hai target đó, đếm theo cột `target`.
- **Trần kết nối syslog (TD-33):** mỗi nguồn tối đa một phần tư trần của một cửa, 256 trên 1.024. Thu hồi chứng chỉ thì đóng luôn các kết nối đang im của nó, không đợi bản ghi kế tiếp.

`siemctl source limit <id> <byte mỗi giây>` đổi hạn mức; có hiệu lực ở mọi `ingest` trong 10 giây, như thu token.

Số máy khác mọi bản chụp trước nó ở hai chỗ. Nó đổi liên tục nên không đi qua `config_versions`. Và từ 3 còn 1 là chuyện có thật, không phải bảng hỏng, nên luật "mất quá nửa thì từ chối" không áp dụng. Thay vào đó là bảng này, để PostgreSQL hỏng không biến thành hạn mức sai:

| Chuyện gì | N đổi thế nào | Vì sao |
|---|---|---|
| Thêm một máy | Tăng ngay | Cho ít hơn một lát là an toàn |
| Một máy tắt êm | Nó tự xoá dòng, N giảm trong 5 giây | Hai máy kia nhận việc ngay |
| Một máy bị giết | N giảm sau 15–20 giây | Chờ hết hạn nhịp sống |
| PostgreSQL chết | Giữ N cũ | Không có số mới thì không đoán |
| PostgreSQL vừa sống lại | Chỉ cho giảm sau 15 giây đọc được liên tục | Lúc đó mọi nhịp sống đều cũ; tin ngay thì ai cũng tưởng chỉ còn mình |
| Khởi động khi PostgreSQL chết | Đọc N từ `state_dir`; chưa có thì N = 1 | INV-15; nhận dư tạm thời còn hơn chặn oan |

Bộ đếm hạn mức là **thùng token**: thùng đầy dần theo thời gian, mỗi byte nhận vào lấy bớt ra. Cho phép âm: còn dương thì nhận cả lô rồi mới trừ byte sau giải nén, nên không phải đọc thân mới biết từ chối.

| Kênh | Vượt hạn mức | Chạm trần tiến trình |
|---|---|---|
| HTTP | 429, `Retry-After` là lúc thùng dương lại; chưa đọc thân | 503 ngay, không xếp hàng |
| Syslog TCP, TLS | Ngừng đọc; người gửi tự chậm lại | Ngừng đọc |
| Syslog UDP | Bỏ gói, đếm theo nguồn | Bỏ gói, đếm |

ADR-0029 bảo tính trần **trước khi giải nén**, còn T-23 (bom nén) cần trần **sau** giải nén. Cửa nào nhận thân nén (3A.7) sẽ làm cả hai: giữ chỗ theo `Content-Length` lúc vào, xin thêm từng khúc khi giải nén; xin không được thì dừng và trả 503.

**Khi hỏng:** ở bảng trên. `ingest` không hạ `/readyz` vì bất kỳ dòng nào trong đó.

**Test:**

- `TestQuota_RedistributesWhenInstanceDies` (`testing/synctest`): N từ 3 xuống 2, tốc độ cho phép từ 1 lên 1,5 MB/giây.
- `TestLiveCount_PostgresOutageKeepsLast` và `TestLiveCount_NoDropRightAfterRecovery`: PostgreSQL nghỉ 60 giây rồi lại, N không lúc nào xuống 1.
- `TestE2E_RestartIngestPostgresDown_INV15`: PostgreSQL dừng 10 phút, khởi động lại một `ingest`, vẫn nhận log và vẫn có hạn mức.
- `TestIngest_NoisySourceThreeIngest_T03`: một nguồn gửi gấp 20 lần hạn mức, nguồn khác không nhận 429 hay 503 nào.
- `TestIngest_BombReleasesReservation_T23`: bom nén bị dừng, số byte đang giữ về 0.
- `depguard` trong `make lint-go` (đang có) tiếp tục giữ F-20: `ingest` import `pgx` là đỏ.

**Bài học Go:** `runtime/metrics` để so byte mình đếm với bộ nhớ thật và với `GOMEMLIMIT`. Trong Node, tương đương gần nhất là `process.memoryUsage()`, nhưng ở đây đọc được từng loại.

**Xong khi:** `loggen` gửi 6 MB/giây với hạn mức 3; tổng nhận đo được là 3 MB/giây, sai số 10%, trước và sau khi giết một `ingest` 30 giây.

### 3C.3 Tắt có thứ tự, đóng êm syslog

**Việc:** Làm đúng năm bước tắt của ADR-0029, và đóng kết nối syslog sao cho dòng đang bay ít mất nhất.

```text
giây  0       SIGTERM: /readyz 503, xoá dòng ở siem.instances
giây  0 – 8   VẪN nhận; mỗi trả lời kèm "Connection: close"
giây  8       đóng cổng nghe; http.Server.Shutdown
giây  8 – 20  chờ yêu cầu đang chạy; mỗi yêu cầu chờ Kafka tối đa 10 giây
              syslog: báo "tôi thôi gửi", đọc tiếp tới khi bên kia đóng hoặc 5 giây
giây 20 – 25  đẩy hết producer
giây 25 – 28  đóng Kafka, PostgreSQL; thoát
```

**Chỗ chạm:** sửa `internal/app` (chờ nằm giữa `ShuttingDown()` và `cancel()`), `internal/ingest` (`gateway.go`, `conn.go`, máy chủ HTTP), `internal/api` (SSE).

**Hợp đồng:** khoá `shutdown.drain_delay`: `0s` ở kiểu `single`, `8s` ở `lab` và `cluster`. Chỉ áp cho `ingest` và `api`; tiến trình đọc Kafka không ai gửi việc tới nên không chờ. Trong compose phải đặt `stop_grace_period: 35s`: [mặc định 10 giây](https://github.com/compose-spec/compose-spec/blob/main/spec.md#stop_grace_period) là bị SIGKILL giữa chừng.

Ba chỗ dễ sai:

- `Shutdown` **không** đóng SSE. Phần này đã có từ 3A (`StopStreams` gắn vào `RegisterOnShutdown`); ở đây chỉ thêm bài thử trình duyệt nối lại vào `api` kia.
- Người gửi thân rất chậm giữ yêu cầu mãi. Dùng `http.ResponseController` đặt hạn đọc cho riêng yêu cầu đó.
- Chờ 8 giây lúc bấm Ctrl+C khi viết mã thì khó chịu, nên kiểu `single` là 0.

**Syslog sống lâu:** mỗi kết nối sẽ bị đóng êm sau 48–72 phút, ngẫu nhiên, để `ingest` mới nhận được việc (G3C-10), và tắt được theo nguồn. "Đóng êm" là đóng chiều gửi, đọc tiếp chiều nhận tối đa 30 giây. Syslog không có trả lời "đã nhận", nên dù đóng êm vẫn có thể mất vài dòng. Lời hứa "0 mất" chỉ áp cho HTTP; phần syslog **đo và công bố**.

**Khi hỏng:** Kafka nghẽn đúng lúc tắt thì yêu cầu đang chờ nhận 503 sau tối đa 10 giây, không nhận 200. Quá 30 giây thì thoát với mã lỗi và ghi còn bao nhiêu lô chưa xong.

**Test:**

- `TestRun_DrainDelayKeepsAccepting` (`testing/synctest`): giây thứ 5 sau SIGTERM vẫn 200, giây thứ 9 thì cổng đã đóng.
- `TestRun_StreamDoesNotHoldShutdown`: một luồng SSE đang mở, tiến trình vẫn thoát dưới 30 giây.
- `TestConn_HalfCloseReadsPendingLines`: dòng tới trong 5 giây sau khi báo đóng vẫn vào Kafka.
- `TestIngest_ShutdownWhileKafkaStalled_INV01`: tắt lúc Kafka nghẽn, không yêu cầu nào nhận 200.
- `drill-rolling-ingest`: thay lần lượt ba `ingest` ở 1.000 EPS; `loggen` **không** tự gửi lại, vẫn 0 lỗi.

**Bài học Go:** `http.Server.Shutdown`, `http.ResponseController`. NestJS có `enableShutdownHooks()` và `onApplicationShutdown`; ở đây bạn sẽ thấy phần nó giấu đi.

**Xong khi:** `drill-rolling-ingest` in "yêu cầu lỗi 0" ba lần liên tiếp.

### 3C.4 Hai jobs, hai matcher

**Việc:** Chạy hai bản mỗi loại và chứng minh ba ca: chết, dừng hình, lệch giờ. Phần lớn mã và `TestRule_FrozenWorker_INV14` đã có từ 1.8; khối này tìm chỗ sai khi có bản thứ hai thật đang chạy cạnh.

**Chỗ chạm:** sửa `internal/lease`, `internal/detect`, `internal/platform/pgdb`; mới các bài thử trong `test/`.

**Hợp đồng:**

```go
// pgdb đặt cho mọi kết nối. Tiến trình dừng hình giữa giao dịch vẫn giữ khoá dòng,
// và SKIP LOCKED sẽ bỏ qua luật đó mãi. PostgreSQL phải tự cắt giao dịch bị bỏ quên.
params["idle_in_transaction_session_timeout"] = "10s"
params["transaction_timeout"] = "30s"
```

Cả hai [mặc định là tắt](https://www.postgresql.org/docs/18/runtime-config-client.html). ADR-0027 chưa nói tới chỗ này: quyền chạy hết hạn sau 30 giây không giúp gì nếu bản mới không chạm được vào dòng. Việc nào cần giao dịch dài hơn thì tự nâng cho riêng nó.

Dừng hình `jobs-1` 60 giây:

```text
10:25:00  jobs-1 giữ luật R, epoch 7, đang hỏi ClickHouse
10:25:02  SIGSTOP jobs-1
10:25:30  quyền chạy hết hạn
10:25:33  jobs-2 nhận R                        → epoch 8; tính lại, 1 cảnh báo, mốc 10:25
10:26:02  SIGCONT; jobs-1 tỉnh dậy
          chốt 1: tự thấy đã quá hạn           → huỷ context, bỏ kết quả
          chốt 2: nếu vẫn kịp ghi:
          UPDATE … WHERE lease_epoch = 7       → 0 dòng, ROLLBACK; siem_lease_fenced_total +1
                                               → chốt nào chạy thì cũng vẫn 1 cảnh báo
```

Chốt nào chạy trước là ngẫu nhiên. Vì vậy cần hai bài thử: một bài với tiến trình thật, một bài tắt chốt 1 để ép lần ghi muộn xảy ra. Chỉ có bài đầu thì chốt 2 có thể hỏng mà test vẫn xanh.

Với `matcher`, Kafka làm việc đó: quá 45 giây không có nhịp thì bản kia nhận partition. Bản cũ tỉnh dậy, commit bị từ chối, bỏ kết quả và vào lại nhóm. Nó có thể đã ghi `alert` hai lần; hai bản ghi cùng `alert_id` nên PostgreSQL giữ một.

**Khi hỏng:**

- `jobs` chết: luật chạy lại ở bản kia trong 35 giây. `matcher` bị giết: trễ khoảng 45 giây; tắt êm thì chuyển ngay, miễn là không đặt khoá `instance` (có tên thì lúc tắt nó không báo rời nhóm).
- Giữ 45 giây, không hạ: hạ xuống thì một lần dọn rác hay một đợt CPU bận cũng gây chia lại.
- ClickHouse chết: hai `event-sink` cùng dừng đọc, không bản nào bị loại khỏi nhóm vì chờ.
- Một `ingest` dừng hình: HAProxy loại sau 6 giây; yêu cầu đang ở đó hết hạn 15 giây, người gửi gửi lại. Kết nối syslog ở đó đứng tới khi nó tỉnh.

**Test:**

- `TestJobs_FrozenProcess_INV14`: kịch bản trên, tiến trình thật và SIGSTOP. Bài thử chờ thấy truy vấn trong `system.processes` của ClickHouse rồi mới dừng hình, để chắc là đang giữa một lần chạy.
- `TestJobs_LateWriteRejected_INV14`: tắt chốt 1, ép ghi bằng epoch 7 sau khi epoch đã là 8; 0 dòng, mốc và cảnh báo của `jobs-2` giữ nguyên.
- `TestJobs_FrozenInsideTransaction`: dừng hình giữa giao dịch; `jobs-2` vẫn nhận luật trong 45 giây.
- `TestJobs_ClockSkew_INV14`: đồng hồ của một `jobs` lệch ±10 phút; không ai cướp quyền sớm, mốc không nhảy.
- `TestJobs_BothWork`: 20 luật, hai bản, mỗi bản chạy ít nhất 5.
- `TestMatcher_FrozenThenRejoins_INV05`: dừng hình 60 giây; số cảnh báo đúng bằng khi chạy một bản.
- `TestSink_ClickHouseDownTwoInstances`: ClickHouse dừng 2 phút; nhóm đọc không chia lại lần nào, chạy tiếp thì đủ dòng.
- `make chaos LAB=multi POINTS=130 SEED=3`: bộ giết của 1.10, mỗi tiến trình trong 13 bị giết 10 lần khi có tải; 0 mất, 0 trùng.

Về lệch giờ: container dùng chung đồng hồ với máy ([time namespace](https://man7.org/linux/man-pages/man7/time_namespaces.7.html) không tách giờ thực), và [libfaketime](https://github.com/wolfcw/libfaketime) không chặn được chương trình Go biên dịch tĩnh. Vì vậy sẽ cộng độ lệch vào đồng hồ của siem-go bằng một build tag chỉ có trong bài thử. Thêm số đo lệch giờ so với PostgreSQL, báo động khi quá 5 giây.

**Bài học Go:** `FOR UPDATE SKIP LOCKED` khi có hai người tranh thật: PostgreSQL thành hàng đợi việc, thay cho Redis và BullMQ. Tín hiệu `SIGSTOP`, và vì sao `time.Timer` trong Go nổ ngay khi tiến trình tỉnh dậy.

**Xong khi:** hai bài `TestJobs_…_INV14` ở trên và lượt `make chaos` kia xanh. Lúc đó đặt tag `v0.3.0-rc.1` để 3C.5 có bản cũ (câu G3C-4).

### 3C.5 Chạy lẫn hai phiên bản, nâng rồi lùi

**Việc:** F-17: dựng bản cũ từ tag, áp lược đồ mới, thay từng tiến trình, rồi lùi lại, trong lúc có tải.

**Thứ tự nâng:**

```text
1. siemctl migrate up (bản mới)       chỉ THÊM; mọi tiến trình cũ vẫn chạy
2. event-sink, jobs, matcher          ai đọc thì lên trước
3. normalizer
4. ingest, api
lùi: thứ tự ngược lại; KHÔNG lùi lược đồ
```

**Chỗ chạm:** mới `scripts/rolling.sh`, `scripts/migration-check.sh`; sửa `internal/platform` (kiểm phiên bản lược đồ lúc khởi động), gói `snapshot` (số phiên bản của tệp trên đĩa), `.github/workflows/ci.yml`.

**Hợp đồng:** luật tương thích của [ADR-0069](../adr/0069-hai-phien-ban-chay-lan.md), viết thêm vào [quy-tac-code.md](../quy-tac-code.md). `siemctl upgrade` từ chối nhảy quá một bậc; bậc là số nguyên trong mã, không suy từ tên tag.

| Thứ | Phiên bản M được làm gì | Phiên bản M+1 |
|---|---|---|
| Bảng PostgreSQL, ClickHouse | Thêm bảng, thêm cột có mặc định | Xoá, đổi tên cái M đã thôi dùng |
| Protobuf trong Kafka | **Đọc** được trường mới | Mới bắt đầu **ghi** trường đó |
| Tệp bản chụp trên đĩa | Thêm trường; số phiên bản lạ thì bỏ tệp, đọc lại từ PostgreSQL | Như M |
| REST `/v1` | Thêm trường | Không bao giờ xoá trong `/v1` |
| Khoá cấu hình | Thêm khoá có mặc định | Xoá khoá M đã báo "sắp bỏ" |

Chương trình thấy lược đồ **mới hơn** mình thì vẫn chạy; thấy **cũ hơn** mức tối thiểu thì không khởi động và nói phải chạy `siemctl migrate up`.

**Khi hỏng:** migration chờ khoá thì mọi truy vấn sau nó cũng xếp hàng. Đặt `lock_timeout` 5 giây cho mọi migration; quá hạn thì thất bại sạch, chạy lại được. Bản mới không lên nổi `/readyz` 200 thì `rolling.sh` dừng ở tiến trình đó và in lệnh lùi.

**Test:**

- `drill-rolling` (F-17, NFR-26): 0 yêu cầu lỗi; số dòng đã nhận 200 bằng số `event_id` trong kho; mỗi kịch bản một cảnh báo.
- `TestMigrations_UpOnlyAdds` đã có từ 3B.10 và bắt `DROP`, `RENAME`, đổi kiểu. Thêm vào nó: `NOT NULL` không mặc định, và đường cho phép xoá khi migration ghi rõ phiên bản nào đã thôi dùng.
- `TestRolling_CatchesBreakingMigration_F17`: cố ý cho một migration xoá cột bản cũ còn dùng; `drill-rolling` **phải đỏ**. Bài thử chưa từng đỏ thì chưa biết nó có bắt được gì không.
- `TestSnapshot_FutureFileIgnored`, `TestNormalizer_FutureRecordAccepted`: tệp mẫu và bản ghi mẫu từ "phiên bản tương lai".

**Bài học Go:** nhúng phiên bản vào binary bằng `runtime/debug.ReadBuildInfo`. Giống luật "expand rồi contract" khi đổi cột với TypeORM mà nhiều bản NestJS đang chạy.

**Xong khi:** việc `rolling` trong CI xanh, và đỏ với migration cài lỗi.

## 6. Trần

| Trần | Giá trị | Chạm thì sao | Số từ đâu |
|---|---|---|---|
| Số `ingest` sống được đếm | Nhịp 5 giây, hết hạn 15 giây | N giảm | Cùng nhịp bản chụp (ADR-0023); 15 là đoán |
| Byte đang giữ của một `ingest` | 64 MiB | 503 | Từ 1.3; đo lại ở đây với `GOMEMLIMIT` 256 MB |
| Phần của một nguồn trong đó | 8 MiB | 429 | Từ 1.3 |
| Thùng hạn mức | 10 giây của phần được chia, ít nhất 4 MiB | 429 | Đoán; phải lớn hơn một lô |
| Một `ingest` phải gánh | Một nửa tổng tải | Hai máy còn lại không đủ | ADR-0029; đo ở mục 7 |
| Header PROXY | 4 KiB, 5 giây | Đóng | Đặc tả bắt chờ ít nhất 3 giây |
| Tắt | Chờ 8 giây, tổng 30; Docker cho 35 | Thoát với mã lỗi | ADR-0029; 8 là 3 lần hỏi cách 2 giây, cộng 2 |
| Quyền chạy, nhóm Kafka | 30 giây; 45 giây | Bản kia nhận | ADR-0027; mặc định của Kafka |
| Kết nối syslog | 48–72 phút | Đóng êm | ADR-0029: khoảng 1 giờ |
| Địa chỉ ảo đổi máy | Khoảng 3,6 giây; đo được 3,0–3,7 | `ingest` giữ địa chỉ UDP bị giết thì mất khoảng 3 × EPS gói; tắt có chủ ý thì 0 | RFC 5798, số đo 02/01/2027 |
| Hạn mức có sẵn của một nguồn | 2 MB/giây | 429, ngừng đọc, hay bỏ gói; mở sự cố | ADR-0068 |
| Trần tín hiệu của luật tức thời | 2.000 mỗi luật mỗi phút, tính trên từng `matcher` | Hai bản thì tới 4.000 | TD-87, giữ như vậy |
| RAM lab nhiều bản | Cộng các trần khoảng 14 GB, dự kiến dùng 9–11 | Tắt Jaeger, Grafana | Cộng tay, chưa đo; máy trống khoảng 19 GB |
| Đĩa lab | 2 GB mỗi broker, 5 GB ClickHouse | Dừng nhận theo mức 90% | ADR-0030; dọn đĩa trước khi dựng |

RAM cộng như sau: tiến trình Go khoảng 6 GB (`GOMEMLIMIT`: `ingest` và `normalizer` 256 MB, `event-sink` 768, còn lại 512), Kafka 3, ClickHouse 4, phần khác 1.

## 7. Bài thử để thoát giai đoạn

Chạy trên lab nhiều bản, 1.000 EPS, trừ khi ghi khác. Ba dòng đầu là "Thoát khi" của kế hoạch cho 3C; các dòng "Thoát khi" còn lại của giai đoạn 3 thuộc 3A và 3B.

| # | Bài thử | Cách chạy | Đạt khi | Mã |
|---|---|---|---|---|
| 1 | Giết từng tiến trình Go khi đang có tải | `make chaos LAB=multi POINTS=130` | 0 mất, 0 cảnh báo trùng, yêu cầu HTTP có gửi lại đều thành công | INV-01, INV-05, F-15 |
| 2 | Thay lần lượt mọi tiến trình sang bản mới rồi lùi lại, đang có tải | `make drill-rolling` | 0 yêu cầu lỗi, **không** tính gửi lại; đối soát đủ | NFR-26, F-17 |
| 3 | Dừng hình một `jobs` 60 giây | `TestJobs_FrozenProcess_INV14`, `TestJobs_LateWriteRejected_INV14` | Lần ghi muộn bị từ chối, đúng một cảnh báo | INV-14 |
| 4 | Dừng hình một `matcher` 60 giây | `TestMatcher_FrozenThenRejoins_INV05` | Số cảnh báo như khi chạy một bản | INV-05 |
| 5 | Kafka nghẽn 60 giây | `TestE2E_KafkaStalled60s` | `/readyz` cả ba 200; yêu cầu nhận 503; không yêu cầu nào treo | ADR-0029 |
| 6 | Giết `lb-1` | `make drill-lb-kill` | HTTP có gửi lại 0 mất; UDP không qua `lb-1` nên không mất gói nào | F-19 rút gọn |
| 7 | PROXY header, `X-Forwarded-For` từ nơi lạ | Các test `_T30` | Bị đóng; bị bỏ qua | T-30 |
| 8 | Thu token | `TestE2E_RevokeAcrossThreeIngest_INV09` | Cả ba trả 401 trong 10 giây | INV-09, T-31 |
| 9 | PostgreSQL dừng 10 phút, khởi động lại một `ingest` | `TestE2E_RestartIngestPostgresDown_INV15` | Vẫn nhận log | INV-15 |
| 10 | Chỉ còn một `ingest` nhận 3.000 EPS trong 10 phút | `make drill-one-ingest` | Không 503; ghi CPU và RAM | ADR-0029 |
| 11 | Thay rồi giết `ingest` đang giữ địa chỉ UDP | `make drill-udp-move` | Thay: mất 0 gói; giết: số gói mất được ghi vào báo cáo | ADR-0068 |

Bài 6 rút gọn vì một máy không thử được: bảng ARP của switch thật, mất mạng vật lý, mất điện, đám mây chặn VRRP. Những thứ đó ở giai đoạn 7.

## 8. Rủi ro, và việc phải thử trước khi viết LLD

| # | Câu hỏi | Cách thử | Kết quả nào đổi thiết kế |
|---|---|---|---|
| 1 | keepalived có đổi địa chỉ ảo được trên mạng cầu nối của Docker không? | **Đã thử:** được, gián đoạn 3,0–3,7 giây ([số đo 02/01/2027](../nghien-cuu/2027-01-02-do-truoc-giai-doan-3c.md)) | Giữ thiết kế |
| 2 | IPVS có chạy trong container không? | **Không thử:** ddevtk chọn không nạp module nhân (02/01/2027) | Câu G3C-9 bỏ phương án IPVS |
| 3 | Khi `ingest` đóng chiều gửi, HAProxy có báo cho người gửi mà vẫn chuyển nốt dữ liệu không? | **Đã thử** với rsyslog: có, 0 mất trên 25.000 dòng; đóng thẳng mất 3 | Giữ cách đóng êm |
| 4 | Thiết bị thật phản ứng thế nào khi bị đóng mỗi giờ? | Chỉ thử được rsyslog, syslog-ng; thiết bị mạng thì chưa kiểm | Người vận hành tắt việc đóng cho nguồn đó |
| 5 | RAM thật của lab nhiều bản | Dựng, chạy 1.000 EPS 30 phút, `docker stats` | Quá 17 GB: hạ ClickHouse, tắt Grafana và Jaeger |
| 6 | F-17 có vừa máy CI miễn phí không? [4 CPU, 16 GB RAM, 14 GB đĩa](https://docs.github.com/en/actions/reference/runners/github-hosted-runners) | Chạy bản gọn: không Prometheus, Grafana, Jaeger; 200 EPS | Quá 15 phút hay chập chờn hơn hai lần một tuần: chuyển sang chạy đêm (G3C-12) |

Rủi ro khác:

- **Kết nối TCP dài qua HAProxy bị cắt oan.** Ở chế độ `tcp`, HAProxy đóng kết nối im quá `timeout tunnel`. Phải đặt dài hơn tuổi kết nối, đề nghị 2 giờ.
- **Khối trước chưa làm đúng điều 3C cần:** quyền chạy **nhả ra sau mỗi lần chạy** (1.8) và khoá ký con trỏ dùng chung giữa các `api` (3A.1). Thiếu điều đầu thì `jobs` nào lên trước giữ hết luật, bản kia ngồi không. Phải nêu lại khi viết LLD của hai khối đó.

## 9. Câu cần chốt khi grill

### Vòng 1

Chốt ngày 02/01/2027; ddevtk chọn theo cả bảy đề nghị. G3C-13 là câu mới khi soát lại. Ba câu có chỗ **yếu hơn** và đã nói riêng: G3C-1 (bảo mật), G3C-2 (HA của kiểu một máy), G3C-10 (có thể mất vài dòng syslog).

| Câu | Chốt | Đã loại | Cái mất |
|---|---|---|---|
| **G3C-1.** HTTP chia ở tầng nào | L7: HAProxy giải TLS, chia từng yêu cầu, mã hoá lại | L4: 100 lô của một kết nối vào một máy; HAProxy không thấy 503; "0 yêu cầu lỗi" phụ thuộc người gửi | Ai chiếm được máy cân bằng tải thì đọc được token và log. Nguồn cần chặt hơn phải dùng syslog TLS, vẫn L4: cửa HTTP có mTLS chưa có (sửa 02/01/2027, TD-142) |
| **G3C-2.** Kiểu `single` nâng cấp có gián đoạn không | Có; giữ `siemctl upgrade` như 3B.10 | Hai tiến trình sau HAProxy: thêm một thành phần và 1–2 GB RAM cho mọi người. `SO_REUSEPORT`: hai bản `all` cùng chạy, kết nối đang chờ có thể rớt | Mỗi lần nâng cấp ngừng nhận vài giây, UDP lúc đó mất. Câu ở mục 10 không dùng được cho tới khi có lệnh cài nhiều máy (5.2) |
| **G3C-3.** Ai biết có bao nhiêu bản đang sống | Mỗi tiến trình ghi nhịp vào PostgreSQL mỗi 5 giây, hết hạn sau 15 | Nhóm Kafka giả: số đếm đứng yên khi chia lại. Khai trong cấu hình: chết một máy thì nguồn mất một phần ba hạn mức | PostgreSQL và một `ingest` chết cùng lúc thì nguồn bị nhận chậm hơn hạn mức |
| **G3C-4.** "Bản cũ" của bài nâng rồi lùi | Tag `v0.3.0-rc.1` khi xong 3C.4, kèm một migration cài lỗi | `v0.2.0`: chưa có tag đó, và chắc chắn đỏ ở phần tắt. Commit ngay trước: luôn xanh | Hai bản khác nhau ít; bước nhảy lớn đầu tiên tới giai đoạn 4 mới thử |
| **G3C-5.** Đơn vị của hạn mức | Byte mỗi giây, sau giải nén; web hiện thêm EPS ước chừng | EPS: dòng 60 KB tính như dòng 200 byte, và phải tách dòng mới đếm được | Nguồn gửi rất nhiều dòng rất ngắn vẫn tốn CPU mà chưa chạm hạn mức |
| **G3C-10.** Đóng êm syslog mỗi giờ | Mọi kết nối, sau 48–72 phút ngẫu nhiên, có công tắc tắt theo nguồn | Chỉ đóng khi số `ingest` tăng: tải lệch vì lý do khác thì lệch mãi, và khác ADR-0029 | Thiết bị xử lý kém lúc bị đóng có thể mất vài dòng; mới thử rsyslog |
| **G3C-13.** Viết 3C khi bài thoát của 2, 3A, 3B còn chờ | Viết ngay; chỉ gắn `v0.3.0` khi các bài thoát đó đạt | Dừng chờ: mã đứng yên trong lúc ddevtk chưa ngồi máy | Lỗi 3A, 3B tìm ra muộn phải sửa trên nhiều mã hơn |

### Vòng 2

Chốt ngày 02/01/2027; ddevtk chọn theo cả bảy đề nghị. G3C-14 là câu mới. Ba câu có chỗ **yếu hơn** và đã nói riêng: G3C-6, G3C-7 và G3C-9.

| Câu | Chốt | Đã loại | Cái mất |
|---|---|---|---|
| **G3C-6.** Hạn mức có sẵn | 2 MB/giây cho mọi nguồn, kể cả nguồn đang có; sự cố ngay lần đầu chạm | Không giới hạn tới khi khai: Kafka đầy 90% thì mọi nguồn nhận 503 | Nguồn UDP chạm mức là mất log thật. Không cứu được Kafka của bản cài khai tải nhỏ khi bên đọc đang dừng |
| **G3C-7.** Hạn mức của syslog | Trọn số ở mỗi `ingest`; HTTP chia đều. [ADR-0068](../adr/0068-han-muc-va-dia-chi-udp.md) | Chia đều, tự nhân ba: số trên web sai nghĩa. Chia theo số kết nối: ghi PostgreSQL liên tục | Trần thật của nguồn syslog tới ba lần số khai, thêm một lần nữa nếu nó cũng gửi HTTP |
| **G3C-8.** Một `ingest` mất Kafka | HAProxy tạm loại sau 10 lỗi 5xx liên tiếp; còn dưới hai máy thì dùng lại cả ba | Không làm gì: một phần ba yêu cầu nhận 503 | Không giúp syslog TCP và TLS: kết nối ở máy đó đứng chờ |
| **G3C-9.** Đường của UDP | Một địa chỉ ảo riêng, ở một `ingest` đang dùng được. [ADR-0068](../adr/0068-han-muc-va-dia-chi-udp.md) | IPVS: phải nạp module nhân. Vào thẳng `ingest-1`: nó chết là mất UDP | Một `ingest` gánh hết UDP; thiết bị khai địa chỉ khác; bị giết thì mất khoảng 3 giây gói |
| **G3C-11.** Chạy lẫn mấy phiên bản | Hai phiên bản liền nhau; `siemctl upgrade` từ chối nhảy cóc. [ADR-0069](../adr/0069-hai-phien-ban-chay-lan.md) | Mọi phiên bản cùng số đầu: không xoá được gì tới 2.0 | Lâu không nâng cấp thì đi từng bước; chỉ lùi được một bước |
| **G3C-12.** F-17 chạy lúc nào | Bản gọn ở mỗi push có đổi mã, bản đủ tải trước khi gắn tag | Mỗi đêm: biết trễ tới một ngày | Thêm một chỗ có thể đỏ chập chờn; quá hai lần một tuần thì chuyển sang chạy đêm |
| **G3C-14.** Chia đợt | Hai đợt: 3C.1–3C.3, rồi 3C.4–3C.5 | | Lỗi của đợt 1 trên log thật chỉ lộ khi cả ba lát đã xong |

Bốn việc làm theo mặc định, ddevtk đã xem: trần tín hiệu giữ theo từng `matcher` (TD-87); bộ chặn dò mật khẩu theo địa chỉ đếm riêng ở từng `api`; mỗi nguồn syslog tối đa 256 kết nối một cửa; khoảng chờ 8 giây lúc tắt chỉ áp cho kiểu nhiều bản.

## 10. Được phép nói

Theo [ADR-0069](../adr/0069-hai-phien-ban-chay-lan.md), 3C **không** thêm câu nào vào README. Trong tài liệu kỹ thuật được nói "đã thử trong lab nhiều bản, ngày D, bản C".

- Câu **"Nâng cấp phần ứng dụng khi đang chạy, không mất log gửi qua HTTP, ở bản cài chạy nhiều bản."** chờ tới 5.2, khi có lệnh cài nhiều bản.
- Chưa được nói: "HA", "chịu được mất máy"; "chạy tiếp khi một tiến trình của bất kỳ hệ nào chết" là câu của giai đoạn 4.
