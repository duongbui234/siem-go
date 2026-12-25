# Mô hình đe doạ siem-go

**Trạng thái:** Đã duyệt (ddevtk, 23/12/2026), gồm phần sửa theo ADR-0020 đến 0035.

**Thay đổi 25/12/2026 (ticket 30):** T-22 gồm cả cửa syslog, nay có trần kết nối.

**Thay đổi 25/12/2026 (ticket 25):** T-16 và T-43 có biện pháp chạy được và bài thử: ngắt, lùi, `recover`, trần cảnh báo, khoảng hở.

**Thay đổi 25/12/2026 (ticket 24):** bộ chạy luật có: T-28 ghi khoảng hở `too_old`, T-17 có bài thử cho log của `jobs`.

**Thay đổi 25/12/2026:** thêm T-44 cùng mã dịch câu truy vấn sang ClickHouse (ticket 17); biện pháp của T-42 gồm cả câu in lại trong lỗi cú pháp (ticket 19). Nhận, đóng và xem chi tiết cảnh báo (ticket 21): T-25 gồm cả việc đóng, T-42 có bài thử cho `reason`. Target `api` thay `alert-case` (ticket 20): T-04, T-25, T-26 có bài thử; T-25 thêm việc cấu hình từ chối địa chỉ nghe không phải loopback.

**Thay đổi 24/12/2026:** thêm T-42, T-43 theo [LLD 04](thiet-ke/04-truy-van-canh-bao-luat.md), duyệt ngày 25/12/2026.

Đây là nguồn duy nhất cho mã `T-xx`. Mã giữ nguyên từ bản trước vì test trong mã đang dùng chúng; mã đã bỏ không dùng lại. Ticket nào chạm một biên dưới đây thì cập nhật tài liệu này trong cùng commit.

## 1. Biên tin cậy

| Mã | Biên | Không tin gì |
|---|---|---|
| B1 | Nguồn log → `ingest` | Mọi byte của thân yêu cầu, độ dài khai báo, header. Chỉ tin nguồn mà token, chứng chỉ, hoặc cổng và địa chỉ đã khai chỉ ra |
| B2 | Người dùng, và agent AI qua MCP → `api` và web | Tham số, thân yêu cầu, ý định của mô hình. Chỉ tin danh tính của phiên hoặc token, và đúng quyền của nó |
| B3 | siem-go ↔ Kafka, ClickHouse, PostgreSQL | Mạng giữa chúng; dữ liệu đọc lên vẫn là nội dung log, tức vẫn không tin |
| B4 | Nội dung → siem-go: luật, parser, dashboard, bảng tra, tệp GeoIP | Nội dung đi kèm tin theo chữ ký của bản phát hành. Tệp người dùng nhập và dữ liệu tải từ ngoài thì không tin: có trần, có kiểm, không chạy mã tuỳ ý |
| B6 | siem-go → bên ngoài: webhook, email, nhà cung cấp OIDC, danh sách IP xấu, connector | Địa chỉ và phản hồi |
| B7 | Cân bằng tải → siem-go | Địa chỉ người gửi mà nó khai hộ, trừ khi nó nằm trong danh sách đã khai. Không bao giờ tin nó về **danh tính** |
| B8 | siem-go → kho đối tượng, nơi sao lưu | Nội dung tệp đọc về, cho tới khi khớp băm |

B5 (collector quản lý từ xa) đã bỏ.

## 2. Danh sách

STRIDE: **S** giả danh, **T** sửa đổi, **R** chối bỏ, **I** lộ thông tin, **D** từ chối dịch vụ, **E** leo quyền.

| Mã | STRIDE | Biên | Mối đe doạ | Biện pháp | Test | Có từ |
|---|---|---|---|---|---|---|
| T-01 | S | B1 | Log tự khai nguồn khác | Nguồn chỉ từ danh tính kết nối (ADR-0023) | `TestIngest_SourceFromConnectionNotLog_T01`, `TestCertSum_T01`, `TestIngest_BodyClaimsOtherSource_INV03_T01` | Có sẵn, cả hai cửa |
| T-03 | D | B1 | Một nguồn gửi lũ log làm nguồn khác nghẽn | Giữ chỗ theo byte: 8 MiB mỗi nguồn, 64 MiB cả tiến trình; tám nguồn cùng ồn thì mọi nguồn phải chờ. Hạn mức sự kiện mỗi giây theo nguồn, chia theo số máy sống (ADR-0029), thêm sau | `TestIngest_NoisySourceDoesNotBlockOthers_INV10`, `TestIngest_OneNoisySource_T03`; Kafka đứng 60 giây thì bộ nhớ vẫn trong trần: `TestIngest_KafkaStalled60s_INV10` | Có sẵn; hạn mức giai đoạn 3 |
| T-04 | T, E | B1 → B2 | Mã độc trong log chạy trên trình duyệt | `html/template`, CSP (ADR-0019); API trả JSON kèm `nosniff` | `TestAPI_EvilStrings_T04` (API); bộ chuỗi độc (web) | API giai đoạn 1; web giai đoạn 3 |
| T-05 | S | B1 | Lộ token của nguồn | 256 bit ngẫu nhiên, lưu băm, hiện một lần, gắn một nguồn, thu hồi có hiệu lực trong 10 giây (T-31); cửa HTTP tra lại sau khi đọc xong thân, nên gửi thân thật chậm không kéo dài được token đã thu hồi. Role của tiến trình chỉ đọc bảng nguồn và danh tính, nên chiếm được tiến trình cũng không tự cấp hay khôi phục được token | `TestIngest_Unauthorized_T05`, `TestIngest_RevokedWhileReading_INV09`, `TestSnapshot_RevokeWithin10s_INV09` (ba tiến trình); `TestAppRole_CannotIssueToken_T05`, `TestTokenCreate_OnlyHashStored_T05` | Giai đoạn 1 |
| T-07 | T, R | B3 | Sửa hoặc xoá dấu vết kiểm toán | Bảng chỉ thêm, role ứng dụng không có `UPDATE`, `DELETE`; chuỗi băm; đẩy bản sao ra ngoài | Test quyền; sửa một dòng thì chuỗi băm gãy | Giai đoạn 3 |
| T-08 | D | B2, B4 | Truy vấn hoặc luật làm cạn tài nguyên | Trần độ dài, độ sâu, số dòng, số nhóm, thời gian | Mỗi trần một ca | Giai đoạn 1 |
| T-09 | D | B1 | Dòng log làm treo parser | `regexp` là RE2; trần kích thước dòng; `recover` từng dòng | Fuzz parser; `_T09` | Có sẵn |
| T-10 | T | Build | Chuỗi cung ứng | Khoá phiên bản, `govulncheck`, action CI ghim SHA, image ghim digest | `make check` | Có sẵn |
| T-11 | I | Vận hành | Lộ bí mật vận hành | Kiểu `logging.Secret`, gitleaks, bí mật chỉ vào qua biến môi trường hoặc tệp | gitleaks; `_T17` | Có sẵn |
| T-12 | I, E | B3 | Truy cập thẳng vào ClickHouse hoặc PostgreSQL | Lab chỉ nghe 127.0.0.1; tài khoản ghi không đọc được, tài khoản đọc không ghi được, role ứng dụng không đổi được lược đồ | Test quyền ở migration | Có sẵn; giai đoạn 0 |
| T-13 | T, E | B4 | Gói nội dung giả hoặc bị sửa | 1.0: nội dung nằm trong binary đã ký; nhập từ thư mục cần quyền quản trị và có dòng kiểm toán. Sau 1.0: gói ký Ed25519, chống quay lui (ADR-0008) | Binary sửa một byte thì sai chữ ký; người không có quyền nhập bị từ chối | Giai đoạn 3, 6; gói rời sau 1.0 |
| T-16 | D | Nội bộ | Luật hỏng làm dừng phần khác | Mỗi luật chạy riêng, lỗi của nó chỉ giữ mốc của nó; câu hết giờ hay hết bộ nhớ 3 lần liền thì luật bị ngắt và **có báo động** (`siem_detect_rule_disabled`, log ERROR), vì luật bị ngắt là một điểm mù. Panic được `recover` ở đầu goroutine chạy luật; tiến trình chết giữa lần chạy thì luật bị nghi chạy một mình và lùi dần (ADR-0041). Cái còn lại: một lỗi giết tiến trình vẫn làm các luật khác dừng tới khi nó khởi động lại | `TestRule_BrokenRuleBesideGood_T16`, `TestRule_CrashBackoff_Nano14_T16`, `TestRule_InnocentNotDelayed`, `TestStateStore_Failures_T16` | Giai đoạn 1, 3 |
| T-17 | I | Vận hành | Nội dung log lọt ra log hay metric của siem-go | Kiểu `RawLine`, `Secret` tự che; lỗi của kho không mang giá trị dòng; bộ chạy luật log mã, loại và giờ, không log giá trị thực thể | F-11; `TestIngest_LogsOneLinePerBatch_T24` (token, thân và header `Authorization` không vào log); `TestRule_ClickHouseDown` (địa chỉ và tên đăng nhập trong sự kiện không vào log của `jobs`) | Có sẵn; F-11 đầy đủ ở giai đoạn 1 |
| T-19 | S, T | B1 | Log hoặc parser ghi đè trường hệ thống | Trường hệ thống ghi sau parser; khoá `siem.*` trong `unmapped` bị xoá | `TestProcess_SystemFields…_T19` | Có sẵn |
| T-21 | T, I | B1, B2 | Nghe lén hoặc lấy token trên đường truyền | Khai chứng chỉ thì cổng 8444 chạy TLS 1.2 trở lên, cùng bộ mã với cửa syslog. Không khai thì chỉ được nghe trên loopback: địa chỉ khác làm tiến trình không khởi động, mã 2, trước khi mở cổng nào. Khai thiếu một trong hai tệp cũng không khởi động. Client gửi HTTP thường vào cổng TLS thì token đã lộ trên đường đó rồi: phải thu hồi | `TestIngest_PlainNonLoopbackRefused_T21`, `TestIngest_TLSNonLoopback_T21`, `TestLoad_HTTPLoopbackOnly_T21` | Giai đoạn 1 |
| T-22 | D | B1, B2 | Cạn tài nguyên trước khi xác thực: header chậm, thân chậm | Hạn đọc header 5 s, header ≤ 16 KiB, cả yêu cầu 30 s, trả lời 45 s, rảnh 60 s; mỗi cửa tối đa 1.024 kết nối, tính cả kết nối đang bắt tay, quá thì chờ ở hàng đợi của hệ điều hành; bắt tay syslog hạn 10 s. Còn lại: kẻ mở lại liên tục kết nối không bắt tay làm nguồn mới phải chờ (kết nối đang mở không bị đụng), và một nguồn có chứng chỉ hợp lệ giữ được cả 1.024 chỗ (TD-33); xác thực trước khi đọc thân; chỗ trong bộ nhớ giữ trước khi đọc và trả khi yêu cầu chết; 401 đóng kết nối | `TestIngest_SlowBody_T22`, `TestLimitListener_T22`, `TestSyslog_HalfHandshakeAndStop_T22`, `TestSyslog_ConnectionLimit_T22` | Giai đoạn 1 |
| T-23 | D | B1 | Thân quá lớn, quá nhiều dòng, bom nén | Thân ≤ 4 MiB (kể cả khi không khai độ dài), ≤ 10.000 dòng có nội dung hay phần tử mảng (dừng đọc ngay khi quá), mảng JSON lồng tối đa 10.000 mức, không nhận `Content-Encoding`; khi nào nhận thì trần tính trên cỡ **sau** giải nén | `TestIngest_Limits_T23`, `FuzzSplitLines`, `TestIngest_JSONArray_INV01`, `FuzzSplitArray` | Giai đoạn 1 |
| T-24 | R | B1 | Không truy được sự kiện về yêu cầu đã gửi | `event_id` tính từ (nguồn, mã lô, số dòng, băm dòng); mã lô có trong phản hồi và trong một dòng log INFO cho mỗi lô, kèm nguồn, địa chỉ gửi, số dòng và mã trả lời. Nguồn không gửi mã lô thì siem-go sinh và đếm ở `siem_ingest_batches_without_key_total` | `TestIngest_LogsOneLinePerBatch_T24`; tính lại được `event_id` | Giai đoạn 0, 1 |
| T-25 | S, I | B2 | Lấy được token API tĩnh | ≥ 32 ký tự, so băm trong thời gian không đổi, chỉ loopback (cấu hình từ chối địa chỉ khác vì chưa có TLS), `siem_app` không xoá được cảnh báo. Cái còn lại: ai có token cũng đóng được cảnh báo và không ghi lại ai đóng. Thay bằng người dùng ở giai đoạn 3 (TD-04) | `TestUnauthenticated_T25`; test cấu hình "REST nghe mọi địa chỉ" | Giai đoạn 1 |
| T-26 | T, D | B1 → B3 | Giá trị trong log mà PostgreSQL từ chối (NUL, UTF-8 hỏng) làm cảnh báo về chính kẻ tấn công không lưu được | Thay NUL và byte hỏng bằng U+FFFD trước khi ghi; khoá tính trên giá trị gốc | `TestAlert_NulInEntity_Nano9_T26` | Giai đoạn 1 |
| T-27 | T, D | B1 → nội bộ | Giá trị chứa ký tự phân cách của khoá làm việc tính khoá cảnh báo lỗi, nên luật bỏ sót đúng kẻ tấn công. Hôm nay `ids` từ chối mọi giá trị có dấu gạch đứng | Ghép thành phần theo tiền tố độ dài, mọi giá trị đều băm được | Tên đăng nhập có dấu gạch đứng vẫn ra cảnh báo | Giai đoạn 0 |
| T-28 | D, T | B1 | Nguồn ghi thời gian sai (đồng hồ hỏng, hoặc cố ý) để sự kiện rơi ra ngoài cửa sổ được xét | Lệch quá +15 phút hoặc −365 ngày thì dùng `received_at`, gắn cờ `time_suspect`, giữ giờ gốc ở `metadata.original_time`. Giờ không có năm lấy năm gần lúc nhận nhất, nên máy chạy nhanh vài ngày bị thấy chứ không thành dòng của năm ngoái. Vỏ JSON của bộ chuyển không đặt được giờ. Cửa sổ cũ hơn 96 giờ không được tính mà thành khoảng hở `too_old` trong `rule_gaps`, có metric và log. Cái còn lại: giờ sai trong khoảng cho phép thì được tin | `TestNormalize_WrongClock_T28`, `TestParse_GuessesNearestYear_T28`, `TestRule_Evaluate_INV07` | Giai đoạn 1 |
| T-29 | S, T, I | B3 | Ai vào được mạng nội bộ thì đọc log gốc 72 giờ trong Kafka, hoặc ghi sự kiện giả thẳng vào `events.norm`, bỏ qua mọi kiểm tra ở cửa nhận | mTLS giữa mọi phần; mỗi target một danh tính, chỉ ghi và đọc đúng topic của nó; đĩa broker mã hoá. Trước giai đoạn 5: chỉ nghe loopback hoặc mạng riêng của Compose. `install_id` trong bản ghi chỉ chặn nhầm cấu hình, không chặn kẻ cố ý: đọc được topic là chép được mã | Danh tính của `normalizer` ghi `ingest.raw` bị từ chối | Giai đoạn 5 |
| T-30 | S | B7 | Giả làm cân bằng tải để khai hộ địa chỉ hay danh tính | PROXY header chỉ đọc từ địa chỉ đã khai; chứng chỉ do `ingest` tự kiểm, không nhận qua header (ADR-0029) | `_T30` | Giai đoạn 3 |
| T-31 | S | B1 | Dùng token hay chứng chỉ đã thu hồi trong khoảng trễ của bản chụp | Tối đa 10 giây khi PostgreSQL sống; kết nối syslog đang mở bị kiểm ở mỗi bản ghi. PostgreSQL chết thì `block --local` trên từng máy, hiệu lực trong 5 giây, và tệp chặn hỏng không bao giờ bỏ chặn. Bản chụp quá 15 phút thì báo động (ADR-0023). Người ghi được vào `state_dir` thì bỏ chặn được: thư mục đó chỉ của tài khoản chạy tiến trình | `TestSyslog_RevokedCertClosesOpenConn_INV09`, `TestSnapshot_LocalBlock_T31`, `TestBlocklist_BadFileKeepsBlocks_T31` | Đã có cho cả hai cửa |
| T-32 | T, R | B1 | Người có token gửi lại mã lô cũ với nội dung khác, để hai sự kiện bị coi là một và một cái biến khỏi mọi phép đếm | Băm nội dung dòng nằm trong `event_id` (ADR-0024) | `TestIngest_SameKeyOtherContent_T32` | Giai đoạn 0 |
| T-33 | D | Nội bộ | Bảng nguồn hoặc luật rỗng, hỏng được đẩy đi khắp nơi: mọi log bị từ chối, hoặc mọi luật biến mất | Từ chối bản chụp rỗng, vượt trần hoặc mất quá nửa (mất quá nửa thì `siemctl source confirm` mới nhận); giữ bản cũ và báo động; tệp trên đĩa hỏng thì bỏ qua | `TestSnapshot_EmptyTable_T33`, `_ShrinkNeedsConfirm_T33`, `_ConfirmAcceptsShrunk_T33`, `_CorruptFile_T33` | Giai đoạn 1 |
| T-34 | T, D | B8 | Kẻ vào được cụm xoá hoặc sửa bản lưu và bản sao lưu | Bucket và khoá riêng, siem-go chỉ có quyền thêm; băm SHA-256 trong bản kê; chống xoá ở kho đối tượng khi đã thử được | Khoá của siem-go xoá tệp thì bị từ chối; sửa một byte thì phát hiện | Giai đoạn 2, 4 |
| T-35 | S | B1 | Giả địa chỉ gửi của syslog UDP để bịa log cho nguồn khác | Không chặn hết được. Danh tính yếu phải được khai cho từng nguồn, sự kiện mang `source_auth`; khuyên dùng relay với TLS | Địa chỉ chưa khai bị bỏ và đếm | Giai đoạn 3 |
| T-36 | T, D | B4, B6 | Danh sách IP xấu bị đầu độc: rỗng thì mất phát hiện, có `0.0.0.0/0` hay dải nội bộ thì mọi kết nối thành cảnh báo | Từ chối bản rỗng, bản mất quá nửa số dòng, dải rộng hơn /8, dải nội bộ; trần một triệu dòng; giữ bản cũ và báo động (ADR-0032) | `_T36` | Giai đoạn 3 |
| T-37 | I, E | B6 | Người có quyền khai địa chỉ tải hoặc webhook trỏ nó vào mạng nội bộ, để đọc hoặc điều khiển thứ chỉ siem-go tới được (SSRF) | Kiểm địa chỉ IP **sau** khi phân giải tên và ở mỗi lần chuyển hướng; chặn loopback, mạng nội bộ, link-local; ngoại lệ phải khai trong cấu hình máy | `_T37` | Webhook giai đoạn 2; danh sách giai đoạn 3 |
| T-38 | T, E | B1 → B2 | Nội dung log chứa lời dụ mô hình AI: đóng cảnh báo, tạo ngoại lệ, gửi dữ liệu đi | MCP không có công cụ nào đóng cảnh báo, bật luật hay đổi cấu hình; kết quả bọc trong khối "không phải chỉ dẫn"; khoá API hẹp; kiểm toán "qua MCP" (ADR-0035) | `_T38` | Giai đoạn 6 |
| T-39 | I | B1 → B3 | Bí mật nằm trong dòng log (mật khẩu, token trong header) được lưu lâu và ai tìm cũng thấy | Che theo mẫu trước khi vào kho, bật sẵn, tắt được theo nguồn. Kafka giữ dòng gốc 72 giờ, sau mã hoá đĩa và mTLS | `_T39` | Giai đoạn 3 |
| T-40 | D | B1 | Byte không phải UTF-8 trong tên đăng nhập hay tên máy làm `normalizer` không mã hoá được bản ghi, thoát, rồi đọc lại đúng dòng đó mãi | Mọi chuỗi trích từ log thay byte hỏng bằng U+FFFD; bản nguyên văn ở `raw_data` | `FuzzProcess_AlwaysEncodes_T40` | Có sẵn |
| T-41 | R | B1 | Người viết được vào log (tên đăng nhập SSH) độn byte điều khiển để sự kiện phình quá trần Kafka, và dòng của họ biến khỏi kho: tìm kiếm và luật không thấy | Sự kiện quá 900.000 byte thành Base Event `too_big` giữ nguyên dòng gốc, vẫn vào kho; dòng quá 256 KiB bị cắt, có cờ và cỡ gốc. Cái còn lại: sự kiện `too_big` không có trường phân tích, nên luật lọc theo tên đăng nhập không khớp nó | `TestNormalize_OversizedEvent_INV04`, `TestNormalizer_OversizedEventKeepsPartitionGoing_INV04` | Giai đoạn 1 |
| T-42 | T, S | B1 → người vận hành | Giá trị trong log (tên đăng nhập, dòng gốc) chứa mã điều khiển terminal: in ra là giấu dòng, giả dòng khác, hay đổi tiêu đề cửa sổ của người trực | `siemctl` thoát mọi ký tự không in được ở mọi ô, và ở câu in lại trong lỗi cú pháp (LLD 04 mục 3.3); `reason` của cảnh báo viết giá trị chữ bằng `strconv.Quote`. Cái còn lại: JSON của API giữ nguyên giá trị, gồm ký tự C1, cho client xử lý | `TestSiemctlQuery_ControlChars_T42`, `TestReason_T42` | Giai đoạn 1 |
| T-43 | R, D | B1 | Ngập log để một luật vượt trần (hơn 2.000 cảnh báo, hơn 100.000 nhóm, câu quá 30 giây), rồi nấp trong phần bị bỏ hay làm luật bị ngắt | Phần bị bỏ thành khoảng hở ghi trong bảng, có metric; giữ nhóm đếm lớn nhất; quá hạn thì giữ mốc trước khi ngắt, và luật bị ngắt là một metric báo động. Cái còn lại: kẻ tấn công ít sự kiện có thể bị đẩy khỏi 2.000 nhóm lớn nhất; khoảng hở nói có chuyện đó, không nói ai | `TestRule_TooManyResults_T43`, `TestRule_Evaluate_Limits_INV10` | Giai đoạn 1 |
| T-44 | T, I, E | B2, B4 → B3 | Hằng trong câu truy vấn hay trong tệp luật đổi câu SQL gửi ClickHouse (tiêm SQL), hay đổi nghĩa của nó mà không lỗi | Mọi hằng là tham số phía máy chủ, chỉ đặt được qua `chquery.Params` và đã thoát; tên cột lấy từ bảng cố định, không bao giờ từ chữ của câu; tài khoản đọc `readonly=2` | `TestFilter_ParamEscaping_INV08`, `TestCondition_INV08` | Giai đoạn 1 |

Đã bỏ cùng phạm vi cũ: T-02, T-14, T-15, T-18, T-20 (đều về nhiều tenant hoặc collector từ xa), T-06 (xuất dữ liệu; xem lại ở giai đoạn 3).

T-27 là lỗi có thật trong `internal/ids` hiện tại: tên đăng nhập nằm trong log do kẻ tấn công chọn, và `ErrComponent` làm mất cảnh báo. Sửa ở giai đoạn 0. Số T-29 đến T-35 đến từ kiến trúc HA, T-36, T-37 và T-39 từ nội dung đi kèm, T-38 từ MCP.

## 3. Rủi ro chấp nhận

- Ai đọc được bộ nhớ hay biến môi trường của tiến trình thì có token API và mật khẩu kho.
- Người cầm token của một nguồn có thể bịa log cho nguồn đó. Hệ thống chỉ bảo đảm họ không bịa được cho nguồn khác.
- Token đã thu hồi còn bịa được log cho đúng nguồn của nó trong khoảng trễ của bản chụp. Đổi lại, PostgreSQL chết không làm mất log của mọi nguồn khác.
- Syslog UDP và TCP không mã hoá: nghe lén và giả địa chỉ được. Dùng khi thiết bị không có lựa chọn khác.
- Người bật một danh sách IP xấu là tin bên phát hành danh sách đó. Một IP bị thêm oan vẫn ra cảnh báo; cảnh báo ghi rõ nó đến từ danh sách nào.
- Cảnh báo đã đóng không tự mở lại khi có thêm log; số đếm vẫn tăng và `updated_at` mới hơn `closed_at`.
