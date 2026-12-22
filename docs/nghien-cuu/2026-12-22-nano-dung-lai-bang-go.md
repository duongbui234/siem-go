# Dựng lại nano bằng Go: nano hiện ra sao, nên làm gì trước, giữ gì của mini-siem

Ngày 22/12/2026. Đã đọc `github.com/nano-rs/nano` ở commit `02edf52` (21/12/2026), workspace version `2.7.0`, bản mở, và mã Go của mini-siem ở `main` `0f4132a`. Báo cáo này thay phần mô tả kiến trúc của `2026-12-12-nano-kien-truc-va-y-tuong.md` (nano `11c1200`, 30/11/2026); phần ý tưởng về lập lịch, gói nội dung và sandbox trong báo cáo cũ vẫn dùng được.

**Quy ước.** **Sự thật** là điều thấy trong mã, có đường dẫn. **Suy luận** là kết luận của người viết. **Đề xuất** là việc nên làm cho mini-siem. Đoạn không ghi nhãn trong mục 1–3 là Sự thật.

**Cách đọc nano.** Phần lớn kết luận dựa vào comment đầu module, comment của kiểu và hàm công khai, cộng một số thân hàm chọn lọc. Chưa build, chưa chạy, chưa đo gì. Các con số thông lượng và tỉ lệ nén trong README của nano là lời nhà phát triển, không được kiểm chứng và không nhắc lại ở đây. Phần chưa đọc nằm ở mục 7.

**Giấy phép.** nano là AGPL-3.0, mini-siem là MIT. Báo cáo chỉ mô tả hành vi và lý do bằng lời riêng, không có mã, DDL, cấu hình hay biểu thức chính quy của nano. Các ngưỡng số được nêu làm bằng chứng cho lý do thiết kế; mini-siem nên tự đo và tự chọn số của mình. Người viết mã Go chỉ đọc báo cáo này, không mở mã nano.

**Viết tắt đường dẫn nano:** `spool/` = `nano-spool/src/`, `core/` = `nanosiem-core/src/`, `search/` = `nanosiem-search/src/`, `api/` = `nanosiem-api/src/`, `etch/` = `ocsf-forge/src/`.

## Tóm tắt

1. **nano đã đổi kiến trúc kho.** Ở `11c1200`, luồng là Vector → ClickHouse. Nay hướng chính là `nano/spool`: một tiến trình tự nhận log, tự parse, tự ghi kho cột của riêng nó. ClickHouse và Vector vẫn được hỗ trợ, nhưng thành lựa chọn cho bản cài cũ. Quyết định "ghi thẳng ClickHouse như nano" vì vậy đang mô tả nano của tháng trước.
2. **Bất biến quan trọng nhất của nano mới:** chỉ trả 200 khi lô log đã nằm bền trên đĩa (WAL đã fsync). Luật tức thời chỉ phát tín hiệu sau mốc đó. Mọi thứ khác xây trên bất biến này.
3. **nano rất lớn:** khoảng 1,34 triệu dòng Rust và 295 nghìn dòng TypeScript. "Sát nano" chỉ khả thi ở mức hành vi và bất biến, không phải ở mức tính năng.
4. **Đề xuất kho:** ghi thẳng ClickHouse trước, sau một interface nhỏ; rồi viết WAL; rồi viết một "spool thu nhỏ" bằng Go thay ClickHouse. Cách này cho lát cắt đầu chạy sớm, và để phần dạy Go nhiều nhất (WAL, segment, gộp nền) lại cho lúc đã có bộ test và ngôn ngữ truy vấn để kiểm nó.
5. **Lát cắt đầu:** loggen → HTTP NDJSON có token gắn nguồn → parser sshd → ClickHouse → truy vấn `lọc | stats | where` → một luật theo lịch → cảnh báo trong PostgreSQL → API liệt kê, nhận, đóng.
6. **Mã mini-siem hiện có:** trong 11.029 dòng Go không tính test, khoảng 3.620 dòng (33%) giữ nguyên, 5.754 dòng (52%) sửa, 1.655 dòng (15%) bỏ. Phần bỏ gần như toàn bộ là Kafka và tenant.

## 1. nano hiện nay

### 1.1 Tiến trình

Bộ triển khai dùng spool (`deploy/compose/docker-compose.nanostore.yml`):

| Tiến trình | Việc | Trạng thái giữ |
|---|---|---|
| `nano-spool` | Cửa nhận log, parser, làm giàu, WAL, kho cột, luật tức thời | Ổ dữ liệu của nó; chỉ nó được ghi |
| `nanosiem-search` | Chạy nPL, việc tìm kiếm nền | Mount ổ của spool **chỉ đọc** |
| `nanosiem-api` | REST, người dùng, luật, nguồn, parser, nội dung | PostgreSQL |
| `nanosiem-jobs` | Luật theo lịch, xử lý tín hiệu tức thời, tác vụ chỉ một bản chạy | Mount ổ của spool **chỉ đọc**, PostgreSQL |
| `connector-runner` | Kéo log từ API nhà cung cấp | Mốc kéo trong PostgreSQL |
| `nanosiem-web` + nginx | Giao diện React, cân bằng tải | Không |
| PostgreSQL 17, Redis | Trạng thái điều khiển; cache | |
| Bộ migrate chạy một lần | Áp lược đồ | |

**Suy luận.** Vì `search` và `jobs` đọc tệp segment chứ không đọc WAL, một sự kiện chỉ tìm được sau lần flush kế tiếp (tối đa khoảng 5 giây), dù đã được báo nhận từ trước.

### 1.2 Crate

| Crate | Vai trò | Có ở `11c1200`? |
|---|---|---|
| `nanosiem-core` | nPL, phát hiện, auth, kiểm toán, nguồn, nội dung | Có |
| `nanosiem-api`, `nanosiem-api-lib` | REST và bộ lập lịch | Có |
| `nanosiem-search` | Thực thi truy vấn, cầu nối tới spool | Có |
| `nano-connector` | Engine connector khai báo | Có |
| `nano-spool` | Kho cột OCSF và cửa nhận log | **Mới** |
| `ocsf-forge` (`nano/etch`) | Sinh và tự sửa parser | **Mới** |
| `nano-budget` | Chia RAM, CPU theo cgroup | **Mới** |
| `nano-agent-worker` | Chạy agent AI | **Mới** |
| `tools/*`, `nanosiem-test-db` | Sinh log, tiện ích test | Có |

### 1.3 Một sự kiện đi từ nguồn tới cảnh báo

Ví dụ: máy `bastion-1` gửi `Failed password for root from 45.9.1.2 port 51234 ssh2` qua HTTP, kèm token của nguồn `ssh-prod`.

```text
1. Cửa nhận     kiểm sức chứa kho trước khi đọc thân        → còn chỗ, đi tiếp (hết chỗ: 429)
2. Token        băm token, tra bảng token                   → nguồn = ssh-prod, bất kể thân tự khai gì
3. Parse        parser của ssh-prod sinh OCSF               → class_uid 3002, status_id 2, user.name root
                (không khớp dạng nào: Base Event, class_uid 0, giữ bản gốc, lấy mẫu vào kho cách ly)
4. Làm giàu     tra GeoIP, IOC cho 45.9.1.2                 → thêm trường mới, không đè trường của nguồn
5. WAL          ghi lô, gom nhiều lô vào một fsync          → bền trên đĩa
6. Luật tức thời so sự kiện với luật một-sự-kiện            → tín hiệu vào vòng đệm RAM, chỉ sau bước 5
7. Trả lời      200 cho người gửi
8. Flush        65.536 dòng hoặc 5 giây                     → segment L0, từ đây tìm kiếm thấy
9. Theo lịch    "≥ 10 lần sai trong 5 phút, theo IP"        → jobs quét segment, nhóm theo src_endpoint.ip
10. Cảnh báo    băm (luật, thực thể, cửa sổ)                → một dòng PostgreSQL; chạy lại không sinh dòng thứ hai
11. Finding     ghi ngược một sự kiện lớp 2004 vào cửa nhận → tra cứu được như log; luật không bao giờ xét lớp 2004
```

Thứ tự 5 → 6 → 7 thấy trực tiếp ở `spool/ingest/server.rs:14088-14130`: ghi kho lỗi thì trả 503 và không phát tín hiệu nào. Luật có thể được *tính* trước khi ghi để khỏi sao chép lô, nhưng kết quả chỉ được *phát* sau khi ghi xong.

### 1.4 ClickHouse còn vai trò gì

- Vẫn chạy được trọn bộ cũ (`docker-compose.opensource.yml`): Vector nhận và parse, ClickHouse lưu. Mã chọn nhánh theo một thiết lập thư mục dữ liệu của spool; không đặt thì dùng ClickHouse (`search/nano_ocsf/mod.rs`).
- Trong `core`, `api` và `search` còn 368 tệp nhắc tới ClickHouse, 159 tệp nhắc tới spool. Hai đường sống song song, nên nhiều tính năng có hai bản cài đặt.
- Chuyển từ ClickHouse sang spool có bước kiểm trước chỉ đọc, chép dữ liệu cũ từ mới về cũ, và lệnh quay lui (README; `api/storage_migration/drainer.rs`).

**Suy luận.** Đường ClickHouse là đường tương thích. Tính năng mới (flush theo bucket, tự sửa parser, luật tức thời trên đường nhận) được viết cho spool trước.

### 1.5 Thay đổi so với `11c1200`

8 commit từ 14 tới 21/12/2026, 2.961 tệp, khoảng +1,22 triệu/−20 nghìn dòng.

| Chủ đề | `11c1200` | `02edf52` |
|---|---|---|
| Nhận và parse | Vector (tiến trình ngoài) | Trong `nano-spool`; Vector là tuỳ chọn |
| Kho | ClickHouse | Kho cột riêng; ClickHouse là tuỳ chọn |
| Bền vững khi nhận | Disk buffer của Vector | WAL của spool, fsync trước 200 |
| Luật tức thời | Materialized view + một watermark chung | Trên spool: khớp ngay trên đường nhận, phát sau WAL. Trên ClickHouse: vẫn là materialized view |
| Log tới muộn | Tìm theo từ khoá không thấy cơ chế chạy lại cửa sổ cũ cho luật | Đối chiếu lùi 72 giờ theo segment mới |
| Parser | Viết tay VRL | Etch sinh, kiểm và sửa parser; VRL vẫn là đích |
| OCSF | 1.8 và 1.9 | 1.10.0 |
| Vụ việc (case) | Trả phí | Vẫn trả phí |

Thay đổi ở luật tức thời đáng chú ý nhất với mini-siem: ở đường spool, nano bỏ đúng cơ chế mà ADR-0006 đã tránh và đi tới cùng kết luận là khớp luật trong tiến trình. Khác biệt là nano khớp trên đường nhận, còn ADR-0006 đọc Kafka.

## 2. Từng phân hệ: hành vi, bất biến, bài học

### 2.1 Nhận log và token nguồn

**Cửa nhận** (`spool/ingest/`): HTTP JSON và NDJSON; Splunk HEC (`/services/collector/event`, `/raw`); OTLP qua HTTP; OCSF dựng sẵn; syslog UDP, TCP, TLS (RFC 5424 và 3164, tách theo dòng hoặc theo độ dài, có danh sách CIDR, tắt mặc định); Vector gRPC bắt buộc mTLS.

**Mã trả lời là hợp đồng:**

| Tình huống | Trả lời | Vì sao |
|---|---|---|
| Kho gần đầy hoặc WAL chạm trần | 429 kèm thời gian chờ, **trước khi đọc thân** | Không tốn RAM cho thứ sẽ từ chối |
| Ghi WAL lỗi | 503 | Người gửi giữ lại và gửi lại |
| Vài dòng NDJSON/HEC hỏng | 200, báo số dòng bị cách ly | Một dòng hỏng không chặn cả lô, cũng không mất im lặng |
| Cùng khoá idempotency, cùng thân | Trả lại kết quả cũ | Gửi lại không nhân đôi |
| Cùng khoá, thân khác, hoặc lần trước chưa xong | 409 | Lỗi của người gửi, phải thấy được |
| Đang nạp, đang xả, tạm dừng, đĩa đầy | `/readyz` 503 | Cân bằng tải rút nút ra |

Khoá idempotency chỉ được ghi nhận sau khi lô đã bền, sống 15 phút và có trần số khoá.

**Token** (`core/ingest_tokens/`, `spool/types.rs`):

- Một token gắn đúng một nguồn. Loại nguồn do người gửi khai chỉ được giữ làm trường tham khảo.
- Lưu băm SHA-256, so sánh thời gian không đổi, chỉ hiện một lần lúc tạo.
- API là nơi tạo; nút nhận giữ bản sao trên đĩa với quyền 0600. Lý do: nút nhận khởi động lại khi API đang chết vẫn phải nhận log, không được trả 401 cho token hợp lệ.
- API nói thật khi token chưa tới được nút nhận, thay vì báo "sẵn sàng".
- Tên nguồn nội bộ (`audit`, `findings`) bị cấm với người gửi ngoài; ai khai sẽ bị đổi thành một nhãn giả mạo (`core/auth/reserved_source_types.rs`). Không có luật này, kẻ có một token bất kỳ viết được nhật ký kiểm toán giả.

**Giới hạn đầu vào:** sự kiện tối đa 1 MiB; bản gốc cắt ở 256 KiB; thời gian sự kiện bị kẹp quanh hiện tại (tới +15 phút, lùi tới 365 ngày). Thân protobuf được quét cấu trúc trước khi giải mã để chặn thân nhỏ nở thành bộ nhớ lớn (`proto_prescan.rs`).

**Định danh sự kiện:** UUID phiên bản 8 mang thời gian sự kiện và lớp OCSF, nên tra một sự kiện theo ID biết ngay phải mở nhóm segment nào.

### 2.2 Parser và etch

**Hành vi chung.** Parser là tệp YAML chứa mã VRL; repo có khoảng 60 parser. Bản ghi không parser nào nhận thành Base Event (lớp 0), giữ nguyên bản gốc, và tối đa 50 mẫu mỗi dạng vào kho cách ly. Không bản ghi nào bị bỏ vì không hiểu.

**Etch làm gì** (`etch/`):

1. Bóc vỏ (syslog, JSON bọc JSON), nhận dạng định dạng, lập hồ sơ từng trường.
2. Gom mẫu thành các loại sự kiện con, chọn lớp OCSF cho từng loại.
3. Sinh một biểu diễn trung gian có kiểu: "trường nguồn này → trường OCSF kia, đổi kiểu thế nào". Từ đó biên dịch **tất định** ra VRL.
4. Chạy năm cổng kiểm. Hỏng thì lấy phản ví dụ, sửa biểu diễn trung gian, thử lại (`etch/cegis.rs`).

| Cổng (`etch/verifier.rs`) | Kiểm gì |
|---|---|
| 1 | Biên dịch được, chỉ dùng hàm trong danh sách an toàn |
| 2 | Chạy trên mẫu chưa dùng khi sinh; tiêm rác vào phải rơi về Base Event, không được sinh sự kiện giả |
| 3 | Đúng hợp đồng OCSF của lớp: trường bắt buộc, kiểu, giá trị liệt kê |
| 4 | Sáu luật ngữ nghĩa an ninh, ví dụ: `user.name` của đăng nhập phải là người đăng nhập, tiến trình cha và con không bị đảo, không gán tên miền ngoài cho máy nội bộ |
| 5 | Độ phủ: đủ tỉ lệ thực thể được trích, không dồn quá nhiều vào phần không ánh xạ, và không được "đạt" bằng cách biến mọi thứ thành Base Event |

**Tự sửa khi nguồn đổi định dạng** (`api/handlers/parsers_forge_auto_heal.rs`): kích hoạt khi tỉ lệ rơi về Base Event hoặc tỉ lệ khoá lạ vượt ngưỡng trên đủ số sự kiện. Bản mới phải cho kết quả giống bản cũ trên các mẫu vàng và giữ ít nhất 90% trường cũ, rồi mới được kích hoạt.

**Bất biến và bài học:**

- PostgreSQL là nguồn sự thật của phiên bản parser; nút nhận từ chối bản cũ hơn bản đang chạy và nhớ lệnh xoá. Lý do: hai bản API từng đẩy đồng thời và bản cũ thắng (`spool/ingest/forge_control.rs`).
- Sau khi parser mới chạy, 20 phút log gần nhất được parse lại ngay, tối đa 50.000 dòng; phần cũ hơn đi một làn chậm. Parse lại giữ nguyên ID sự kiện.
- Backend mặc định là tất định và chạy offline. AI là tuỳ chọn; nếu đã cấu hình khoá AI thì tự sửa mặc định có dùng nó (CHANGELOG).

### 2.3 Kho và spool

**Mô hình** (`spool/storage/`): WAL → bộ nhớ đệm → segment L0 → gộp thành L1, L2. Segment bất biến. Danh sách segment sống nằm trong manifest.

**WAL:**

- Mỗi khung có dấu nhận dạng, độ dài và checksum. Lô được nén rồi fsync trước khi trả 200.
- Gom fsync: chờ khoảng 3 ms hoặc tới khi đủ 64 lô / 4 MiB, rồi fsync một lần cho tất cả.
- Khi mở lại: đuôi rách là bình thường (tiến trình chết giữa lần ghi) và bị cắt; hỏng ở **giữa** tệp thì tệp bị cách ly, không bị xoá.
- Mỗi lô có mã riêng, được ghi vào manifest **cùng lúc** với segment chứa nó. Nhờ vậy đọc lại WAL không nhân đôi và không bỏ sót lô mới flush được một nửa. Tệp WAL chỉ bị xoá khi mọi phần của nó đã nằm trong manifest.
- WAL có trần dung lượng. Chạm trần thì từ chối nhận, không ghi đè.

**Flush và phân nhóm:**

- Nhóm theo (tenant, lớp OCSF, phiên bản OCSF, **ngày của sự kiện**). Log tới muộn vào đúng ngày của nó, nên truy vấn theo ngày chỉ mở đúng tệp.
- Từng đặt flush 2 giây và tạo ra quá nhiều segment nhỏ cùng bão fsync; 5 giây là số sau khi sửa.

**Manifest:** ghi tệp tạm → fsync → đổi tên → fsync thư mục. Mỗi lần flush chỉ nối một bản ghi thay đổi; lâu lâu mới viết lại toàn bộ, vì viết lại mỗi lần làm chi phí tăng theo bình phương số segment. Khoá tệp của hệ điều hành chặn hai tiến trình cùng ghi.

**Gộp nền:** 8 segment L0 thành một L1, 4 L1 thành một L2. Cần dư đĩa gấp ba phần định gộp. Segment cũ còn giữ 30 giây sau khi bị thay; test của nano với 0 giây cho ra hàng chục lỗi đọc, vì truy vấn đang mở tệp vừa bị xoá.

**Đọc:** truy vấn lấy một ảnh chụp bất biến của danh sách segment, đổi nguyên khối khi có thay đổi. Số tệp mở đồng thời có trần, sau một lần hết file descriptor làm treo tiến trình.

**Định dạng segment:** dải 8.192 dòng, sắp theo (nguồn, thời gian, id); mỗi cột nén độc lập; bộ lọc xác suất cho từ và chuỗi ba ký tự để bỏ qua dải không thể khớp; khoá không ánh xạ hay gặp được tách thành cột, phần còn lại nằm trong một cột JSON. Sự kiện gốc dựng lại từ các cột, không lưu bản sao thứ hai. Checksum được kiểm trước khi giải mã, số lượng đọc từ tệp có trần cứng.

**Hết chỗ:** cảnh báo ở 80% đĩa, ngừng nhận ở 90%. Không tự xoá dữ liệu chưa hết hạn để lấy chỗ, trừ khi người vận hành bật.

**Tenant:** spool vẫn mang `tenant_id` trong mọi bản ghi và phạm vi quyền, cho nhà cung cấp dịch vụ và chế độ nhiều máy. Bản mở là một tổ chức. mini-siem không cần phần này.

### 2.4 Ngôn ngữ truy vấn nPL

nPL là chuỗi lệnh nối bằng `|`: phần lọc đứng đầu, mỗi lệnh sau nhận bảng của lệnh trước. `core/query/ast/commands.rs` có 48 lệnh.

**Quy tắc ngữ nghĩa, là phần đáng giữ sát nhất:**

| Quy tắc | Hệ quả |
|---|---|
| Trường thiếu bằng chuỗi rỗng | Không có NULL ba giá trị; `NOT x=5` khớp cả dòng thiếu `x` |
| So chữ không phân biệt hoa thường, kể cả regex | Người điều tra không phải đoán `Root` hay `root` |
| Hai vế là số thì so theo số | `9 < 10` đúng, không so theo chữ |
| Trường danh sách khớp khi **một** phần tử khớp | Nhiều điều kiện trên một danh sách phải cùng khớp trên cùng phần tử |
| `OR` gắn chặt hơn `AND` ngầm | `a b OR c` là `a AND (b OR c)` |

Ba nơi chạy bộ lọc (luật tức thời, bộ quét gốc, DuckDB) dùng **một** định nghĩa ngữ nghĩa (`spool/query/filter_eval.rs`). Lý do: khi mỗi nơi tự diễn giải, một luật cho kết quả khác với chính truy vấn đó trên màn hình tìm kiếm.

**Thực thi** (`search/nano_ocsf/`, `spool/query/`): AST → kế hoạch (đẩy điều kiện và danh sách cột xuống kho) → trả lời chỉ từ phần đầu segment nếu đủ, hoặc quét gốc bằng Rust, hoặc DuckDB nhúng cho lệnh nặng. Đường ClickHouse sinh SQL từ cùng AST.

**Bảo vệ:**

- Ngân sách độ phức tạp được kiểm ngay sau khi parse, không đệ quy, dùng chung cho tìm kiếm, giải thích và biên dịch luật (`core/query/complexity.rs`). Hai mối lo: biểu thức lồng sâu làm tràn stack cả tiến trình, và `eval` nối nhau phình theo cấp số nhân khi thay thế.
- Danh sách cột mỗi lệnh sinh ra nằm ở **một** chỗ (`command_outputs.rs`). Trước đó bộ kiểm trường và bộ sinh SQL giữ hai danh sách và lệch nhau.
- SQL sinh ra được soi lại theo token để bắt lỗi thoát chuỗi, hiện chỉ ghi log.
- Ba làn thực thi: làn dành riêng cho luật, làn tương tác, làn nền. Người gọi HTTP không tự nâng làn được (`lanes.rs`).
- Hai truy vấn giống nhau đang chạy dùng chung một lần chạy; khoá gộp có cả phạm vi quyền, nên người quyền hẹp không nhận kết quả của người quyền rộng (`inflight.rs`).
- Việc chưa có kết quả trả 409, không trả trang rỗng với mã 200.

### 2.5 Lập lịch luật và vòng đời luật

**Hai tầng:**

| | Tức thời (tầng 0) | Theo lịch (tầng 1) |
|---|---|---|
| Luật nào | Chỉ xét một sự kiện, không gộp | Gộp, đếm, chuỗi, cửa sổ |
| Chạy ở đâu | Trên đường nhận, trong spool | `jobs`, quét kho |
| Log tới muộn | Không thể sót: xét lúc tới | Đối chiếu lùi 72 giờ |

**Tầng tức thời** (`spool/detection.rs`, `search/nano_ocsf/signals.rs`): luật chia theo lớp OCSF, có bộ lọc sơ bộ theo giá trị chính xác; bộ luật đổi nguyên khối; một luật hỏng bị cô lập, không làm hỏng bộ luật. Tín hiệu vào vòng đệm RAM có trần, `jobs` lấy ra rồi ghi PostgreSQL. Vòng đệm tràn, luật bị hãm, hoặc tiến trình chết đột ngột thì để lại **dấu hở** ghi khoảng thời gian bị mất, và một lượt quét an toàn mỗi 15 phút chạy lại luật đó trên kho. Một luật quá 600 tín hiệu mỗi phút bị hãm, có tín hiệu báo rõ.

**Tầng theo lịch** (`core/detection/`, `search/nano_ocsf/detections.rs`, `api/state/schedulers.rs`):

- Mỗi 5 giây, mọi bản `jobs` tranh nhận luật tới hạn bằng khoá hàng PostgreSQL có bỏ qua hàng đã khoá. Không cần bầu trưởng cho luật. Luật lệch pha nhau để không dồn vào đầu phút.
- Cửa sổ của lần chạy kế bắt đầu từ mốc chạy thành công trước, lùi 5 giây, và luôn phủ ít nhất khoảng nhìn lùi của luật. Chạy bù tối đa 24 giờ; phần cũ hơn được báo là **khoảng hở**, không bị bỏ im lặng.
- Có segment mới chứa sự kiện cũ thì chỉ chạy lại các cửa sổ bị ảnh hưởng, trong một tác vụ tách khỏi lịch chính, tối đa 64 cửa sổ mỗi nhịp.
- Khoá chống trùng là băm của (luật, tenant, thực thể, đầu cửa sổ), có tiền tố độ dài cho từng phần.

**Cầu dao và giới hạn:**

| Cơ chế | Ngưỡng của nano | Bài học |
|---|---|---|
| Trần số dòng mỗi lần chạy | Theo RAM | Một luật khớp ~700 nghìn dòng từng làm `jobs` hết RAM. Nay giữ sự kiện mới nhất của **mỗi** thực thể và ghi trạng thái "một phần" |
| Nghỉ mềm | 5 lần lỗi hoặc 3 lần bão → nghỉ 15 phút → thử một lần | Luật hỏng không chiếm chỗ mãi, cũng không bị tắt hẳn |
| Trần finding | 500 mỗi lần, 5.000 mỗi giờ, kèm một finding tóm tắt | |

Lỗi hạ tầng giữ mốc đứng yên không thời hạn; dữ liệu hỏng được bỏ qua có dấu vết. Phân loại theo **kiểu** lỗi, không theo thông điệp (`signal_failure.rs`).

**Vòng đời** (`core/models/detection_rule.rs`): Staging (không chạy) → Live (chạy, chỉ ghi khớp) → Alerting (sinh cảnh báo); thêm Paused, quay lại đúng trạng thái trước. Mỗi lần gọi đi một bước. Yêu cầu phải nêu trạng thái đang thấy; lệch thì 409. Sửa luật khiến nó bắt đầu chạy cần quyền thăng luật. Xoá là lưu trữ, giữ lịch sử khớp. Khoá chống trùng tách Live với Alerting, để khớp lúc chạy thử không nuốt cảnh báo thật đầu tiên.

**Trường của một luật:** tên, mô tả, truy vấn, mức độ, chiến thuật và kỹ thuật MITRE, lịch cron, trạng thái, kiểu chạy (tức thời/theo lịch), kiểu cảnh báo (gộp/từng sự kiện), khoảng nhìn lùi, thời gian nguội, trường thực thể, nhãn, thư mục, nguồn gốc (repo, tệp), và số lỗi liên tiếp cùng lỗi gần nhất.

### 2.6 Cảnh báo và vụ việc

- Trạng thái cảnh báo: mới, đã nhận, đã đóng. Đóng phải có kết luận: đúng, sai, hoặc vô hại. Có người được giao, thao tác hàng loạt, lật trang bằng con trỏ (`core/models/alert.rs`).
- Kiểu gộp: một cảnh báo cho mỗi tập kết quả. Kiểu từng sự kiện: một cảnh báo cho mỗi sự kiện, khoá chống trùng theo ID sự kiện.
- Một luật sinh quá 20 vụ việc trong 15 phút thì phần còn lại dồn vào một vụ.
- Thông báo ra ngoài: webhook có HMAC, Slack, Teams, PagerDuty, email. Địa chỉ được phân giải một lần, kiểm không phải mạng nội bộ, rồi ghim đúng IP đó để gọi (`core/webhooks/`).
- **Vụ việc, sổ tay điều tra, sự cố là bản trả phí**, dù bảng của chúng có trong migration công khai.

### 2.7 Xác thực và phân quyền

`core/auth/`:

- bcrypt, JWT ngắn hạn kèm refresh token xoay vòng, phiên, khoá API, TOTP. Người dùng → nhóm → vai trò → quyền.
- Mỗi người dùng có một số thế hệ; cache quyền kiểm số này ở mỗi lần dùng. Thu quyền có hiệu lực ngay ở yêu cầu kế tiếp, trên mọi bản sao.
- Chống dò mật khẩu: khoá theo cặp (tài khoản, IP) để kẻ tấn công không khoá được người thật; trễ tăng dần theo tài khoản; trần theo IP. Email không tồn tại cư xử y hệt email có thật.
- Quản trị đầu tiên: cần token cài đặt hoặc gọi thẳng từ chính máy đó; tạo trong một giao dịch dưới khoá, nên hai yêu cầu đồng thời không tạo ra hai quản trị.
- Quyền theo nguồn: người dùng có tập nguồn bị cấm. Điều kiện này nằm **trong** câu ghi (`core/detection/match_scope.rs`), không phải bước kiểm riêng trước đó. Tra quyền lỗi thì coi như bị cấm hết.
- Một test quét mã nguồn và thất bại khi có handler không thể hiện quyết định phân quyền (`search/handlers/authz_guard.rs`).

### 2.8 Gói nội dung

`core/content_bundle/`: tar.gz tất định, mô tả ký Ed25519, danh sách kênh và khoá biên dịch sẵn trong binary, cài trong một giao dịch, không tải từ GitHub lúc chạy. Báo cáo cũ mục 6 đã mô tả đủ; chưa thấy thay đổi về nguyên tắc.

### 2.9 Connector

`nano-connector/`:

- Đặc tả YAML mô tả cách gọi API, lật trang, lấy mốc. Mọi lời gọi ra ngoài đi qua một nơi duy nhất, nơi đó phân giải, kiểm và ghim địa chỉ. Chỉ plugin xác thực được chạm bí mật.
- **Mốc kéo chỉ tiến sau khi cửa nhận đã báo bền.** Với hàng đợi (SQS, Pub/Sub), thông điệp chỉ được xoá ở nguồn sau mốc đó.
- Mỗi nguồn một lease trong PostgreSQL, để hai bản không kéo trùng.
- Mới so với báo cáo cũ: S3/SQS, Pub/Sub, Kafka/Event Hubs và CrowdStrike FDR gốc.

### 2.10 Giao diện web

React, react-query, Radix, CodeMirror, recharts; khoảng 295 nghìn dòng. Các trang lõi: tìm kiếm, luật và trình sửa luật, khớp thử, cảnh báo, nguồn log, parser, dashboard, bảng tra, độ phủ MITRE, sức khoẻ, thiết lập, cài đặt ban đầu, đăng nhập. Phần trả phí được thay bằng gói rỗng `enterprise-stubs`.

### 2.11 Kiểm toán

`core/audit/`: sự kiện kiểm toán là một sự kiện OCSF tìm kiếm được như log, gửi vào cửa nhận bằng token nội bộ. Việc quan trọng về an ninh ghi PostgreSQL trước (outbox) rồi mới chuyển sang kho; việc thường ngày thì không, để kẻ tấn công không làm phình PostgreSQL bằng cách gọi API liên tục. Sửa đổi ghi cả giá trị cũ và mới. Có test cho tình huống cửa nhận chết giữa lúc ghi: không mất, không trùng (`emitter_nano_outage_tests.rs`).

### 2.12 Sức khoẻ hệ thống

- `core/siem_health/`: 12 giờ một lần, xét việc nhận, parse và phát hiện. Phần phân tích tất định là bản mở; lời diễn giải bằng AI là trả phí.
- `core/system_health/`: sự kiện sức khoẻ có khoá chống trùng; ngưỡng dung lượng 75, 85, 95%.
- Một lần tải feed trả về 0 dòng không bao giờ ghi đè dữ liệu tốt đang có.
- Nguồn từng gửi rồi im lặng là vấn đề; nguồn đã bị xoá có chủ đích thì không. Phân biệt bằng dấu xoá.
- Chỉ luật **đang** hỏng mới bị coi là nghiêm trọng.
- Sự cố phụ thuộc: cảnh báo mỗi lần thử lại, một dòng lỗi khi kéo dài. `errclass.OutageTracker` của mini-siem đã làm đúng ý này.

### 2.13 Bất biến nên mang sang mini-siem

Mã trong cột đầu chỉ dùng trong báo cáo này.

| | Bất biến | Test nên có |
|---|---|---|
| B1 | Trả 200 nghĩa là đã bền | `kill -9` ngay sau 200, khởi động lại, đếm đủ |
| B2 | Tín hiệu và cảnh báo chỉ sinh từ sự kiện đã bền | Kho lỗi thì không có tín hiệu nào |
| B3 | Token quyết định nguồn, nội dung log thì không | Gửi thân tự khai nguồn khác |
| B4 | Không hiểu thì giữ, không bỏ | Dòng rác thành Base Event có bản gốc |
| B5 | Chạy lại luật không sinh cảnh báo thứ hai | Chạy cùng cửa sổ hai lần |
| B6 | Mất độ phủ thì phải thấy được | Dừng bộ lập lịch lâu hơn hạn chạy bù |
| B7 | Lỗi hạ tầng giữ mốc; lỗi dữ liệu bỏ qua có dấu vết | Tắt PostgreSQL giữa lần chạy |
| B8 | Một định nghĩa ngữ nghĩa lọc cho mọi nơi | Cùng truy vấn, cùng dữ liệu, so mọi bộ chạy |
| B9 | Thu quyền có hiệu lực ở yêu cầu kế tiếp | Thu quyền giữa hai yêu cầu |
| B10 | Cái gì cũng có trần, chạm trần thì báo | Mỗi hàng đợi, cache, truy vấn |

## 3. Độ lớn, bản mở và phần phụ thuộc AI

### 3.1 Số dòng

Dòng không trống. Test Rust nằm trong tệp nguồn được tính vào cột "mã", nên cột này cao hơn mã thật; chưa tách được bao nhiêu.

| Thành phần | Mã | Test riêng |
|---|---:|---:|
| `nanosiem-core` | 403.477 | 154.351 |
| `nano-spool` | 397.575 | 30.201 |
| `nanosiem-search` | 214.265 | 6.962 |
| `nanosiem-api` | 172.240 | 10.189 |
| `ocsf-forge` (etch) | 80.050 | 4.995 |
| `nano-connector` | 36.538 | 10.885 |
| `nano-agent-worker` | 15.757 | 5.621 |
| Công cụ, api-lib, budget | 20.144 | 1.736 |
| **Tổng Rust** | **1.340.046** | **224.940** |
| Web TypeScript | 295.475 (gồm 50.551 dòng test) | e2e: 40.962 |
| Migration PostgreSQL | 433 tệp, ~36.400 dòng | |
| Migration ClickHouse | 127 tệp, ~15.000 dòng | |

Theo phân hệ (tính mọi dòng, chỉ phần đã đo):

| Phân hệ | Dòng | Ở đâu |
|---|---:|---|
| Truy vấn: ngôn ngữ và sinh SQL | ~69.700 | `core/query` |
| Truy vấn: thực thi tìm kiếm | ~86.300 | `core/search` |
| Truy vấn: bộ chạy trong spool | ~91.200 | `gear1`, `gear2`, `npl` |
| Kho: ghi, đọc, định dạng | ~62.800 | `live_store`, `writer`, `reader`, `seg_v3` |
| Kho: nhiều máy, tầng lạnh, catalog | ~87.500 | `multivm`, `object_store`, `cold`, `catalog` |
| Cửa nhận và syslog | ~27.800 | `ingest/server`, `syslog` |
| Parser | ~56.100, cộng etch ~80.000 | `core/parsers`, `ocsf-forge` |
| Phát hiện | ~40.300 | `core/detection`, `spool/detection.rs` |
| Auth | ~18.600 | `core/auth` |
| Sức khoẻ | ~25.500 | `siem_health`, `system_health`, `health` |
| Kiểm toán | ~9.200 | `core/audit` |
| Webhook | ~6.200 | `core/webhooks` |
| Gói nội dung | ~4.300 | `core/content_bundle` |
| Token nhận log | ~3.800 | `core/ingest_tokens` |

Để so: mini-siem ở `0f4132a` có 11.029 dòng Go, 10.393 dòng test và 2.373 dòng sinh từ protobuf.

### 3.2 Mở, trả phí, AI

Theo README và tệp đánh dấu bản phát hành:

| Bản mở | Trả phí | Dùng AI |
|---|---|---|
| spool một máy; mọi cửa nhận; nPL; dashboard, báo cáo | Vụ việc, sổ tay, sự cố; SOAR | Trợ lý, săn tìm bằng AI (trả phí) |
| Luật, cảnh báo, đối chiếu lùi, MITRE | Điểm rủi ro, danh sách theo dõi; tự chỉnh luật | Lời diễn giải của SIEM Health (trả phí) |
| etch offline, kho parser và luật qua Git | Feed khối lượng lớn, IOC và làm giàu tuỳ biến | Backend AI của etch (mở, cần khoá) |
| Người dùng cục bộ, MFA, vai trò, quyền theo nguồn | SSO, SCIM; HA, Kubernetes; tầng object store | `nano-agent-worker` |
| Kiểm toán, SIEM Health, sao lưu | Gói bằng chứng; cài đặt không có mạng | |

**Suy luận.** Ranh giới bản mở là phạm vi tối đa hợp lý cho mini-siem. Mã nhiều máy, tầng lạnh và phần trả phí chiếm một phần lớn của spool và API, nên con số dòng mã phóng đại phần cần học.

## 4. Đề xuất bản Go rút gọn

### 4.1 Quyết định lớn nhất: kho

Quyết định 22/12 ghi "ghi thẳng ClickHouse". nano hiện tại đã rời mô hình đó. Có ba cách:

| Cách | Được | Mất |
|---|---|---|
| A. Chỉ ClickHouse | Nhanh có sản phẩm; dùng lại `chquery` và `writer` | Bỏ phần dạy Go nhiều nhất của nano mới; học SQL nhiều hơn học Go |
| B. Viết spool ngay | Sát nano nhất | Rất lâu mới có thứ chạy được từ đầu tới cuối; chưa có truy vấn và luật để biết kho sai hay đúng |
| **C. ClickHouse trước, spool thu nhỏ sau** | Có sản phẩm sớm; khi viết kho đã có bộ test đối chiếu là chính ClickHouse | Phải giữ interface kho đủ hẹp; có lúc duy trì hai bản |

**Đề xuất C.** Điểm mạnh nhất của C là phép kiểm: chạy cùng truy vấn trên cùng dữ liệu ở hai kho rồi so kết quả (bất biến B8). Kho tự viết mà không có thứ để so thì rất khó biết nó sai.

Interface nên hẹp, và nằm ở phía người dùng nó:

```go
// Store là kho sự kiện nhìn từ cửa nhận và bộ chạy truy vấn.
type Store interface {
    // Append trả nil chỉ khi mọi sự kiện đã bền.
    Append(ctx context.Context, batchID string, evs []ocsf.Event) error
    // Scan đẩy điều kiện và danh sách cột của plan xuống kho; kho được trả thừa dòng, không được trả thiếu.
    Scan(ctx context.Context, p query.ScanPlan) iter.Seq2[query.Row, error]
}
```

Vì kho được phép trả thừa, bộ chạy truy vấn luôn lọc lại bằng một định nghĩa ngữ nghĩa duy nhất. ClickHouse chỉ là bộ lọc sơ bộ nhanh.

### 4.2 Các phân hệ, thứ tự và khái niệm Go

Cột dòng mã là **ước lượng thô** (Suy luận), dựa vào mật độ mã hiện có của mini-siem, chưa tính test.

| Bước | Phân hệ | Phụ thuộc | Khái niệm Go chính | ~Dòng |
|---|---|---|---|---:|
| 0 | Dọn nền: bỏ Kafka, tenant; ADR mới | Không | Đồ thị import, refactor có test giữ | (giảm) |
| 1 | **Lát cắt mỏng** (mục 4.4) | 0 | `net/http`, `context`, `encoding/json`, interface nhỏ | 2.000 |
| 2 | Ngôn ngữ truy vấn đầy đủ hơn và API tìm kiếm | 1 | Lexer, parser đệ quy, type switch trên AST, fuzzing, `iter.Seq2`, semaphore, `singleflight` | 4.000 |
| 3 | Vòng đời luật và bộ lập lịch | 2 | `testing/synctest`, giao dịch pgx, `errgroup`, máy trạng thái | 2.000 |
| 4 | WAL và luật tức thời | 1, 3 | fsync, `encoding/binary`, `hash/crc32`, gom lô bằng channel, `atomic.Pointer`, test giết tiến trình | 2.000 |
| 5 | Người dùng, quyền, kiểm toán | 1 | Middleware, `crypto/*`, `context` value, `go/ast` để viết test quét handler | 2.500 |
| 6 | Web | 2, 3, 5 | `html/template`, `embed`, SSE; hoặc React như nano | 2.000 |
| 7 | Parser khai báo, kho cách ly, năm cổng kiểm | 1 | Biên dịch cấu hình thành closure, golden test, generics, thuật toán gom cụm | 3.000 |
| 8 | **Spool thu nhỏ** thay ClickHouse | 2, 4 | `io.ReaderAt`, mã hoá cột, `container/heap`, `sync.Pool`, pprof, benchmark | 5.000 |
| 9 | Gói nội dung | 3, 7 | `archive/tar`, `crypto/ed25519`, `io/fs`, build tất định | 1.000 |
| 10 | Connector | 4 | `net.Dialer.Control` chống SSRF, plugin qua interface, `iter`, lease | 2.500 |
| 11 | Sức khoẻ hệ thống | 3, 4 | Prometheus collector, outbox | 800 |

Syslog TLS không có dòng riêng vì đã viết xong; nối lại nó ở bước 1 hoặc 4.

```mermaid
flowchart LR
  A[1 Lát cắt mỏng] --> B[2 Truy vấn]
  B --> C[3 Lập lịch luật]
  C --> D[4 WAL và luật tức thời]
  A --> E[5 Quyền và kiểm toán]
  A --> G[7 Parser khai báo]
  B --> F[6 Web]
  C --> F
  E --> F
  B --> H[8 Spool thu nhỏ]
  D --> H
  C --> I[9 Gói nội dung]
  G --> I
  D --> J[10 Connector]
  D --> K[11 Sức khoẻ]
```

**Dạy Go nhiều nhất**, theo thứ tự: spool thu nhỏ (8), WAL (4), ngôn ngữ truy vấn (2), bộ lập lịch (3). Bốn phần này cũng là phần lõi thật của nano. Web, connector và sức khoẻ dạy ít khái niệm mới hơn trên mỗi dòng mã.

**Bộ lệnh truy vấn nên làm:** lọc, `where`, `stats`, `table`, `sort`, `head`, `timechart`, `eval`, `dedup`, `top`, `rare`, `rex` ở bước 2; `lookup`, `eventstats`, `streamstats`, `sequence` khi bộ lập lịch cần tới. Khoảng 16 trên 48 lệnh của nano.

### 4.3 Nên bỏ

| Bỏ | Vì sao |
|---|---|
| Nhiều máy, object store, tầng lạnh Parquet, catalog PostgreSQL | Bài toán hệ phân tán riêng; phần lớn phục vụ bản trả phí |
| DuckDB nhúng | Cần cgo, làm hỏng build tĩnh đơn giản; viết toán tử bằng Go mới là phần đáng học |
| VRL | Ngôn ngữ của hệ sinh thái Rust; đưa vào Go phải qua cgo, WASM hoặc tự viết lại. Thay bằng YAML ánh xạ cộng hàm Go |
| Trace, metric OTLP; các lệnh `trace`, `service`, `metric` | Là observability, không phải SIEM |
| Agent AI, trợ lý, tự chỉnh luật, SOAR, điểm rủi ro | Trả phí hoặc phụ thuộc AI |
| Vụ việc, sổ tay | Trả phí trong nano; mini-siem chưa có gì để giữ |
| Lược đồ UDM cũ, dịch SQL sang nPL, chuyển kho từ ClickHouse | Nợ lịch sử của nano |
| Xoá theo GDPR, SSO, SCIM, MSSP | Không có người dùng thật |
| Vector gRPC | HTTP và syslog đủ dùng |

### 4.4 Lát cắt mỏng đầu tiên

Mục tiêu: `ssh-bruteforce` của loggen sinh **đúng một** cảnh báo, đi hết đường ống.

```text
loggen ──HTTP NDJSON + token──▶ ingest ──▶ ClickHouse ◀── bộ chạy truy vấn ◀── bộ lập lịch
                                                                                   │
                                     curl / siemctl ◀── API cảnh báo ◀── PostgreSQL ◀┘
```

| Phần | Gồm | Chưa gồm |
|---|---|---|
| Tiến trình | Một binary `mini-siem -target=all`: `ingest`, `jobs`, `api` | Tách máy |
| Nhận | `POST /ingest` NDJSON, thân có trần, token băm trong PostgreSQL gắn một nguồn | HEC, OTLP, idempotency |
| Bền | Gom các yêu cầu vào một INSERT rồi mới trả 200; ClickHouse chết thì 503 | WAL |
| Parser | sshd và syslog đang có | YAML |
| Truy vấn | Lọc `trường=giá trị`, `stats count() by`, `where` | Các lệnh khác |
| Luật | Một luật đọc từ tệp, chạy mỗi phút | Vòng đời, CRUD |
| Cảnh báo | Tạo, liệt kê, nhận, đóng kèm kết luận | Giao người, webhook |
| Quyền | Một token API tĩnh như hiện tại | Người dùng |

Luật ví dụ, viết theo cú pháp đề xuất cho mini-siem:

```text
class_uid=3002 status_id=2          -- 34 dòng đăng nhập hỏng trong cửa sổ 09:00–09:05
| stats count() as lan by src_endpoint.ip
                                    -- 45.9.1.2 → 31 ; 10.0.1.5 → 2 ; 10.0.1.9 → 1
| where lan >= 10                   -- còn 45.9.1.2 → 31
```

Kết quả: cảnh báo có khoá (luật, `45.9.1.2`, `09:00`). Phút sau luật chạy lại trên cùng cửa sổ, ra cùng khoá, nên chỉ cập nhật số đếm.

**Đề xuất cách chọn cửa sổ.** Mỗi nhịp, hỏi kho: "từ mốc trước tới nay, dòng mới vào thuộc những cửa sổ thời gian sự kiện nào?", rồi chỉ tính lại các cửa sổ đó, có trần. Log đúng giờ và log tới muộn đi cùng một đường, tức là có sẵn đối chiếu lùi của nano mà không cần tác vụ riêng. mini-siem đã có hai mảnh cần thiết: cột `ingest_time` kèm chỉ mục (`migrations/clickhouse/0001_events.up.sql:57,89,111`) và bộ theo dõi lô đang ghi (`internal/sink/watermark/watermark.go:16-71`).

**Tiêu chí xong:**

1. Phát một kịch bản `ssh-bruteforce` có thời điểm bắt đầu cố định, nằm gọn trong một cửa sổ: có đúng một cảnh báo, đúng IP tấn công. Tệp đáp án hiện chỉ ghi thời gian, máy đích và kịch bản (`internal/loggen/stream.go:40-46`), nên cần thêm IP nguồn.
2. Giết tiến trình ngay sau 200, bật lại: đủ dòng (B1).
3. Dừng ClickHouse: người gửi nhận 503, không có 200 giả; bật lại thì chạy tiếp.
4. Token sai: 401, không dòng nào vào kho. Thân tự khai nguồn khác: nguồn vẫn theo token (B3).
5. Dòng rác thành Base Event còn bản gốc (B4).
6. Chạy lại cùng cửa sổ: không có cảnh báo thứ hai (B5).

**Giới hạn đã biết của lát cắt**, nên ghi vào sổ nợ:

- Gửi lại sau khi mất kết nối có thể nhân đôi sự kiện, vì chưa có khoá idempotency.
- Đợt tấn công vắt qua ranh giới cửa sổ có thể thành hai cảnh báo, hoặc không cảnh báo nào nếu mỗi nửa dưới ngưỡng. Thời gian nguội theo thực thể và cửa sổ gối nhau ở bước 3 xử lý việc này. Kịch bản của loggen kéo dài 20–40 lần thử, cách nhau 0,3–1 giây (`internal/loggen/scenario.go:53-69`), nên chạy tự do vẫn có lúc gặp.

### 4.5 WAL nối vào mã hiện có thế nào

Suy luận, nhưng là điểm tiết kiệm nhiều công nhất: Event Sink hiện tại đã giải bài toán "ghi lại sau khi chết mà không trùng" cho Kafka. WAL có số thứ tự tăng dần giống offset, nên lời giải chuyển gần như nguyên vẹn.

| Trong Event Sink | Trong bản có WAL |
|---|---|
| Partition và offset | Tệp WAL và số thứ tự bản ghi |
| Dải offset → token khử trùng (`internal/sink/batch/range.go:16-31`) | Dải số thứ tự → token khử trùng |
| Khai báo dải ở Kafka trước INSERT (`internal/sink/service.go:283-296`) | Ghi ranh giới lô vào tệp mốc, fsync, rồi INSERT |
| Commit offset sau INSERT | Tiến mốc; xoá tệp WAL khi mọi lô của nó xong |
| Chia đôi lô khi có dòng hỏng (`internal/sink/writer/writer.go:155-179`) | Như cũ |

Bất biến phải giữ: ranh giới lô được ghi bền **trước** INSERT. Nếu không, lần chạy sau cắt lô khác đi, token đổi, và ClickHouse nhận trùng.

## 5. Mã Go hiện có: giữ, sửa, bỏ

Mọi đường dẫn tính từ gốc repo ở `0f4132a`. Chỉ đọc, chưa chạy test. Tổng 11.029 dòng không tính test; mỗi tệp được xếp vào một nhóm theo phần lớn nội dung của nó.

### 5.1 Giữ nguyên (~3.620 dòng)

| Tệp | Vì sao |
|---|---|
| `internal/ingest/framing/framing.go:48-167` | Tách khung thuần tuý trên `io.Reader`, không biết mạng hay tenant |
| `internal/normalize/parsers/parsers.go:21-35` | Interface `Parser` đúng ý B3: parser không có chỗ nào để ghi vào trường hệ thống |
| `internal/normalize/parsers/sshd/sshd.go`, `parsers/syslog/*` | Đã sinh OCSF 3002 và Base Event kèm phần đọc được |
| `internal/storage/chquery/insert.go:52-102`, `insert_errors.go:20-123` | Ghi theo cột, token bắt buộc, lỗi phân loại theo mã và không lộ nội dung log |
| `internal/storage/chquery/chmigrate/*`, `internal/storage/chquery/internal/chconn/chconn.go` | Không dính Kafka hay tenant |
| `internal/platform/health`, `logging`, `pgdb`, `errclass/outage.go` | Nền chung; `RawLine` và `Secret` (`logging.go:60-100`) chặn lộ dữ liệu |
| `internal/platform/testkit/pki.go` | Chứng chỉ cho test TLS |
| `internal/app/app.go:101-344` | Vòng đời, tắt êm, `/readyz`. Mô hình một binary nhiều target khớp với các tiến trình của nano |
| `internal/loggen`, trừ `encode.go` | Kịch bản tấn công và tệp đáp án (`scenario.go:53`, `stream.go:40-55`) là bộ kiểm của lát cắt. Trường `Tenant` (`record.go:78`) đọc lại thành "tên cụm máy" |

### 5.2 Sửa (~5.754 dòng)

| Tệp | Giữ gì | Sửa gì |
|---|---|---|
| `internal/ingest/gateway.go` | Cấu hình TLS `:121-149`, vòng Accept và tắt êm `:165-207` | Bỏ producer và kiểm Kafka `:73-75,93-101,209-232`; thêm listener HTTP |
| `internal/ingest/conn.go` | Hạn bắt tay `:49-57`, ngắt đọc khi tắt `:85` | Bỏ gợi ý tenant `:106-108`; `PublishWait` `:109` thành lời gọi vào bộ gom lô |
| `internal/ingest/publish/publish.go` | Hàng đợi giới hạn theo byte `:128-187`: đúng là kiểm soát sức chứa mà cửa HTTP cần. Bộ đếm đã nhận `:197-252` | Bỏ Kafka `:98-126`; khoá theo nguồn thay cho tenant |
| `internal/ingest/identity/*` | Ý "danh tính → nguồn" và interface `Resolver` `identity.go:50-79` | Trả về nguồn; nguồn và token nằm trong PostgreSQL thay cho tệp YAML |
| `internal/normalize/normalize.go` | Chặn panic của parser `:183-202`; Base Event giữ phần đọc được `:172-178`; xoá khoá dành riêng `:221-230` | `Process` nhận bản ghi trong bộ nhớ, bỏ khoá Kafka và envelope `:137-153`; DeadLetter `:328-342` thành kho cách ly |
| `internal/normalize/catalog/catalog.go`, `retention/retention.go` | Nạp múi giờ vào binary `catalog.go:14-16`; cờ thời gian đáng ngờ `retention.go:34-37` | Đọc từ bảng nguồn; một chính sách lưu trữ thay cho lớp theo tenant |
| `internal/normalize/ocsf/ocsf.go` | Kiểu sự kiện, thứ tự khoá tất định | Bỏ `TenantUID` `:80`, `TenantID` `:92`; thêm lớp khi cần |
| `internal/sink/row/row.go` | Kiểm miền giá trị `:45-50,112-133`, xếp cột `:135-136` | Nhận `ocsf.Event` thay cho protobuf và khoá Kafka `:70-110` |
| `internal/sink/writer/writer.go` | Chia đôi lô `:155-179`, thử lại `:220-246`, tách khỏi huỷ khi tắt `:259-268` | Bỏ kiểu bản ghi Kafka và DLQ `:52-55,201-216,281-298`; bỏ cổng watermark `:189` |
| `internal/sink/batch/*` | Ngưỡng gom lô, `Token`, `Halves` | Bỏ partition `buffer.go:48-139` và khai báo ở Kafka `range.go:38-69` |
| `internal/sink/watermark/watermark.go` | `Tracker` `:14-71`, bộ lập lịch gọi thẳng | Bỏ `Publisher` `:73-204` |
| `internal/storage/chquery/chquery.go` | Tham số phía máy chủ `:47-49,78-88`: nền tốt cho bộ sinh SQL | `scope` `:94-113` đổi từ tenant bắt buộc sang phạm vi nguồn được xem |
| `internal/alertcase/store/store.go` | Ghi idempotent trong một giao dịch `:133-171`; con trỏ `:187-219` | Bỏ tenant; thêm trạng thái, kết luận, người nhận. Xem lưu ý bên dưới |
| `internal/alertcase/api/*` | So token thời gian không đổi `api.go:87-108`, lỗi RFC 9457, con trỏ có chữ ký `cursor.go:36-76` | Định tuyến bằng `ServeMux`; tách xác thực thành middleware |
| `internal/alertcase/service.go` | Vòng đời HTTP `:162-214` | Bỏ consumer Kafka |
| `internal/platform/errclass/errclass.go` | Ba nhóm lỗi, phân loại theo kiểu | Bỏ nhánh Kafka `:16-17,89-93,115-116` |
| `internal/platform/pgdb/pgmigrate`, `config`, `testkit`, `internal/siemctl`, `internal/app/targets.go` | Cơ chế | Một schema, một role thay cho mỗi dịch vụ một bộ (`pgmigrate.go:31`); bỏ khoá Kafka; bảng target mới |
| `internal/ids/ids.go` | Từ chối thành phần chứa ký tự phân cách `:78-86` | Bỏ tenant khỏi công thức, tăng tiền tố phiên bản |
| `internal/loggen/encode.go`, `cmd/loggen/main.go` | Bộ mã hoá syslog | Bỏ tenant tự khai `encode.go:105-114`; thêm đích HTTP có token (`main.go:199-253`) |
| `migrations/clickhouse/*` | Chỉ mục, nén, `ingest_time`, cửa sổ khử trùng `0001:106` | Một bảng `MergeTree`: bỏ `tenant_id`, lớp lưu trữ, bảng Null kèm view `:8-47,108-119`, bảng `Distributed` `:122-123`, row policy `0002:13-18`; phân vùng theo ngày sự kiện |

**Lưu ý ở kho cảnh báo.** `Record` bỏ qua hoàn toàn lần phát có `signal_id` đã thấy (`store.go:143-150`), mà `signal_id` của luật gộp chỉ gồm đầu cửa sổ (`internal/ids/ids.go:54-57`). Nếu tính lại một cửa sổ khi có thêm log, số đếm của cảnh báo sẽ đứng yên ở lần đầu. Khi bỏ Kafka, nên bỏ bảng `alert_signals` và để câu upsert (`store.go:107-125`) lấy giá trị lớn hơn, hoặc đưa mốc chạy vào `signal_id`.

### 5.3 Bỏ (~1.655 dòng)

| Tệp | Vì sao |
|---|---|
| `internal/platform/kafkax/*` (392) | Không còn Kafka |
| `internal/normalize/service.go` (207) | Vòng đọc và ghi Kafka; parser chạy ngay trong đường nhận |
| `internal/sink/service.go` (427) | Vòng consumer, commit, vào lại nhóm. Đọc lại `:283-345` khi viết WAL |
| `internal/alertcase/consume/*` (355) | Bộ lập lịch gọi thẳng kho cảnh báo. Mang vòng thử lại `consume.go:196-235` theo |
| `internal/ingest/envelope/envelope.go` (157) | Envelope và gợi ý tenant |
| `internal/tenant/*` (117) | Một tổ chức. Chuyển phần kiểm chuỗi chứng chỉ `tenant.go:60-70` sang `identity` trước khi xoá |

Ngoài ra bỏ `gen/siem/*` và `api/proto/*` (2.373 dòng sinh), ba broker Kafka trong `deploy/lab/compose.yaml`, và các luật depguard theo container (`.golangci.yml:111` trở đi), cần viết lại theo gói mới.

**Đề xuất.** `sink` có phần khó nhất và được test kỹ nhất (2.185 dòng test). Đừng xoá trước khi WAL có test tương đương; chuyển ca test sang rồi mới xoá.

### 5.4 Tài liệu bị ảnh hưởng

| Tài liệu | Việc |
|---|---|
| ADR-0003 (tenant từ danh tính kết nối) | ADR mới: **nguồn** từ danh tính kết nối. Ý chính giữ nguyên |
| ADR-0004 (Kafka và PostgreSQL) | ADR mới: bỏ Kafka, PostgreSQL giữ nguyên |
| ADR-0006 (bộ khớp Go đọc Kafka) | ADR mới: bộ khớp chạy trên đường nhận, phát sau khi bền |
| ADR-0010 (mỗi dịch vụ một schema) | ADR mới: một schema |
| ADR-0001 (ClickHouse là kho duy nhất) | Chỉ thay khi tới bước 8 |
| ADR-0007 (tín hiệu và rủi ro) | Tạm hoãn; điểm rủi ro là phần trả phí của nano |
| ADR-0002, 0005, 0008 | Còn đúng |
| `CLAUDE.md`, `docs/plan.md`, HLD | Còn mô tả sản phẩm đa tenant; viết lại phạm vi và phase |

## 6. Điều cần ddevtk quyết

1. **Kho.** Đề xuất: ClickHouse trước, spool thu nhỏ ở bước 8 (cách C). Chọn A nếu muốn dừng ở ClickHouse, B nếu muốn viết kho ngay. Quyết định này đổi thứ tự của mọi bước sau bước 3.
2. **Web.** Đề xuất: `html/template` và `embed`, vì mục đích là học Go. Chọn React thì sát nano hơn, nhưng phần lớn công sức là TypeScript.
3. **Vụ việc (case).** Đề xuất: bỏ, chỉ giữ cảnh báo có trạng thái và kết luận. Nếu giữ thì đó là phần mini-siem tự thiết kế, vì mã vụ việc của nano không nằm trong bản mở.
4. **Mức tương thích của ngôn ngữ truy vấn.** Đề xuất: giữ năm quy tắc ngữ nghĩa ở mục 2.4 và khoảng 16 lệnh, đặt tên riêng, không hứa chạy được truy vấn viết cho nano.

Các điểm khác (YAML thay VRL, bỏ DuckDB, 200 sau INSERT rồi mới tới WAL) là lựa chọn kỹ thuật có thể ghi thẳng vào ADR hoặc LLD.

## 7. Chưa đọc và chưa kiểm

- Phần lớn thân hàm của mọi crate; nhận định dựa vào comment có thể lệch với mã.
- Mã web ngoài danh sách trang và thư viện; nội dung migration SQL.
- Phần lớn `core/search`, `db`, `log_sources`, `source_configs`, `enrichment`, `lookup`, `reports`, `marketplace`.
- Tài liệu trên `nano.rs/docs`, hai repo riêng của spool và etch, repo parser và luật, mã trả phí.
- Chưa build hay chạy nano; chưa đo hiệu năng.
- Chưa chạy test của mini-siem; các nhận xét ở mục 5 là từ đọc mã.
- Trong repo nano có thư mục `skills/` chứa hướng dẫn cho agent; không làm theo tệp nào trong đó.
