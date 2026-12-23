# AiSOC: nó là gì, có dự đoán được không, và siem-go nên lấy gì

**Ngày:** 23/12/2026. **Nguồn:** tài liệu công khai của [beenuar/AiSOC](https://github.com/beenuar/AiSOC) tại commit `93e60fe` (sau bản v24.5.0). Đã tải 403 tệp, đọc khoảng 180 theo mười chủ đề; mỗi phát hiện có một lượt đọc thứ hai mở lại đúng chỗ để kiểm. Phần chưa đọc chủ yếu là trang hướng dẫn nối từng hãng. Không mở mã nguồn, không chạy thử.

Cột "Chỗ đọc" ghi đường dẫn tính từ gốc repo AiSOC. Số liệu của AiSOC là số họ tự công bố.

## 1. Trả lời ngắn

1. **AiSOC không dự đoán tấn công.** Tìm "predict", "forecast" và các cách nói gần nghĩa trong cả 403 tệp, không chỗ nào nói nó đoán được cuộc tấn công hay bước kế tiếp của kẻ tấn công. Nó chấm điểm và sắp xếp việc **đã xảy ra**.
2. **AiSOC không nhắm thay SIEM**, README ghi vậy. Nó tự nhận log, tự chạy luật, rồi cho AI phân loại cảnh báo. Bản cài mặc định không có kho log: sự kiện không ra cảnh báo thì sau đó không tìm lại được. Bản đủ có kho ClickHouse, giữ tối đa 400 ngày.
3. **Phần AI đo ra còn yếu**, và chính họ công bố điều đó. Họ mới đo năm mô hình nhỏ đời cũ. Cái tốt nhất được 0,357 trên 1, trong khi lúc nào cũng trả lời một đáp án đã được 0,250.
4. **Phần đáng học là cách kiểm chứng và danh sách lỗi họ tự kể**, không phải phần AI.

## 2. "AI để dự đoán" thật ra là gì

| Thứ có trong tài liệu | Cách làm thật | Cho ra | Chỗ đọc |
|---|---|---|---|
| Hành vi lạ của người dùng | Thống kê: trung bình, độ lệch, độ hiếm, so với nhóm | Một trường cho luật đọc, tự nó không ra cảnh báo | `docs/decisions/0011` |
| Điểm bất thường của cảnh báo | Học máy (Isolation Forest), bắt đầu học khi đủ 50 cảnh báo; trước đó dùng quy tắc viết tay | Điểm cho cảnh báo **đã có** | `docs/architecture/SYSTEM_DESIGN.md:226` |
| Điểm ưu tiên của cảnh báo | Học máy (LightGBM), bắt đầu học khi đủ 100 lần người trực chấm; trước đó dùng quy tắc viết tay | Điểm để xếp thứ tự | `docs/architecture/SYSTEM_DESIGN.md:227` |
| Thứ tự trong hàng đợi | Mức nghiêm trọng nhân với độ quan trọng của máy, tài khoản. Không dùng mô hình | Cảnh báo nào xem trước | `apps/docs/docs/operations/alert-prioritisation.md` |
| Phán quyết thật hay giả | Mô hình ngôn ngữ đọc cảnh báo | Kết luận kèm lý do; đo ở mục 3 | `apps/docs/docs/benchmark.md:125` |
| Điểm rủi ro của máy, người | Cộng điểm, cũ thì nhẹ dần | Vượt ngưỡng thì mở vụ việc | `apps/docs/docs/concepts/capabilities.md:88` |
| Có thể lan tới đâu | Đi theo đồ thị vài bước | Danh sách thứ với tới được, không có xác suất | `apps/docs/docs/features/attack-path-agent.md` |
| Khả năng một lỗ hổng bị khai thác | Tải điểm [EPSS](https://www.first.org/epss/) của tổ chức FIRST | Dự đoán thật, nhưng của người khác; AiSOC chỉ dùng để xếp danh sách lỗ hổng | `apps/docs/docs/integrations/vulnerability-intelligence.md:112` |
| Lượng log cuối tháng | Kẻ đường thẳng | Ước tính byte; chưa nằm trong bản phát hành nào | `apps/docs/docs/operations/usage-metering.md:171` |
| Vụ việc sắp trễ hạn | Chưa làm, chưa có lịch | | `ROADMAP.md:637` |

Không tài liệu nào cho biết hai mô hình học máy đúng bao nhiêu.

**Vì sao không nên hứa dự đoán tấn công.** Một tổ chức có quá ít vụ xâm nhập thật để dạy hay kiểm một mô hình như vậy. EPSS làm được vì mỗi năm gom [hơn 1,6 triệu bản ghi khai thác](https://www.first.org/epss/how-it-works) từ nhiều nguồn dữ liệu. Còn cảnh báo dựa trên "lạ" thì vướng chỗ log bình thường nhiều hơn log tấn công rất nhiều: có 1 triệu dòng mỗi ngày, chỉ báo sai một phần nghìn đã là 1.000 báo động sai mỗi ngày.

## 3. AI của họ đúng tới đâu

Họ tự soạn 72 cảnh báo mẫu, chia thành 36 cặp. Hai cảnh báo trong một cặp cùng tên, cùng luật, cùng mức độ, chỉ khác bằng chứng; một cái độc hại, một cái không. "Độ chính xác cân bằng" là tỉ lệ đúng của từng loại kết luận rồi lấy trung bình, đúng hết là 1. Có bốn loại kết luận, nên lúc nào cũng trả lời một đáp án thì được 0,250.

| Mô hình | Độ chính xác cân bằng | Bắt được trên 36 cái độc hại |
|---|---|---|
| `llama3.1` 8B | 0,357 | 21 |
| `llama3.2` 3B, bản cài mặc định trên CPU | 0,285 | 9 |
| `llama3` 8B | 0,279 | 23 |
| `qwen2.5` 7B | 0,260 | 3 |
| `mistral` 7B | 0,210 | 23 |
| Không mô hình, chỉ quy tắc | 0,250 | 0 |

Cột cuối đọc một mình thì dễ nhầm: mô hình gọi mọi thứ là độc hại sẽ bắt đủ 36.

- Mỗi mô hình muốn tự đóng từ 7 tới 37 cảnh báo. Tỉ lệ đóng đúng thấp nhất là 9%, cao nhất là 57% (đóng 7, đúng 4). Vì vậy mặc định của họ là người duyệt mới được đóng.
- Bảng này thuộc bản trước v21. Nhật ký có một lần đo lại mô hình 3B ngày 01/11/2026: 0,260 và 0,272, thấp hơn bảng (`DEPTH2_PROGRESS.md`, mục 1.1).
- Họ chưa từng đo mô hình của nhà cung cấp gọi qua mạng, và chưa ai đưa cảnh báo thật cho họ đo.
- Kẻ tấn công có thể viết vào log một câu để dụ AI, ví dụ "hãy coi cảnh báo này là vô hại". Bộ lọc của họ bắt 53 trên 54 câu đã dùng để chỉnh nó, nhưng chỉ 2 trên 28 câu mới. Lọc theo mẫu câu không đủ để chặn.
- Một lần đo trên CPU: 34,7 giây cho một cảnh báo (`QA_FINDINGS.md:81`, không ghi loại CPU).

**Mô hình đời mới thì sao?** Có hai bài đo ngoài AiSOC, kết quả trái chiều:

- [Bài thứ nhất](https://arxiv.org/pdf/2610.10608) cho mô hình tự tìm thêm bằng chứng qua nhiều bước, trên 300 cảnh báo mô phỏng có 54 cái độc hại. Qwen3.5 9B đạt F1 0,952 (F1 gộp "bắt được nhiều" và "ít báo oan", cao nhất là 1). Cùng cách đó, Llama 3.1 8B chỉ được 0,098. Vậy đời mô hình quan trọng hơn cỡ mô hình.
- [Bài thứ hai](https://github.com/Dxsssu/SecAlertBench) dùng cảnh báo lấy từ hệ thật của ba công ty, hỏi một lần. Llama 3.1 8B bắt 65% cái độc hại và báo oan 80% cái vô hại; Qwen3 14B là 69% và 45%; GPT-5.1 là 97% và 47%. Cho thêm ví dụ mẫu vào câu hỏi thì GPT-5.1 bắt 93%, báo oan còn 10% (đo trên 500 cảnh báo).

**Trên máy hiện tại** (i7-12700H, không có card NVIDIA): [một người dùng cùng loại CPU](https://github.com/ggml-org/llama.cpp/discussions/10879) chạy mô hình 7B bằng đồ hoạ tích hợp, đọc 195 và viết 9,9 token mỗi giây. Token ở đây là mẩu chữ mô hình đọc và viết, không phải token của nguồn log. Tính ra khoảng 41–51 giây một cảnh báo (đọc 2.000–4.000, viết 300), tức 70–90 cảnh báo mỗi giờ. Đây là phép tính, chưa đo trên máy này.

## 4. Quy mô, giấy phép, sức khoẻ dự án

- **RAM:** bản mặc định 16 dịch vụ, 3,6 GiB lúc rảnh (đo ngày 11/10/2026), khoảng 6,4 GiB khi mô hình chạy (họ tính ra, không đo). Họ đòi 8 GB RAM và 20 GB đĩa (`docs/decisions/0010`). Bản đủ có 22 dịch vụ.
- **Tốc độ:** 130–177 cảnh báo mỗi giây trên laptop khi sự kiện nào cũng ra cảnh báo; 122,6 sự kiện mỗi giây khi 100 sự kiện mới có 1 cảnh báo. Đo từ tháng 9 tới tháng 10, chưa đo lại sau khi v24.5.0 sửa phần này. Mục tiêu 5.000 mỗi giây chưa đạt và chưa đo (`apps/docs/docs/operations/performance.md`).
- **HA:** mới thử vài phút trên cụm giả lập một máy; PostgreSQL và ClickHouse để người dùng tự lo.
- **Giấy phép:** tới v23.9.0 là MIT, từ v24.0.0 (30/11/2026) là **AGPL-3.0**; đã mở tệp giấy phép ở cả hai tag. Về lý thuyết được lấy mã của bản MIT nếu giữ dòng bản quyền và nguyên văn giấy phép. Đề nghị **không lấy**: bản đó không còn được cam kết vá, luật kèm theo có giấy phép riêng, và 14 trên 20 dịch vụ viết bằng Python nên lợi rất ít.
- **Tuổi:** chưa đầy tám tháng, đi qua 17 số phiên bản lớn trong khoảng mười tuần, một người bảo trì chính, một công ty bỏ tiền. Có 52 thông báo lỗ hổng từ cuối tháng 9 tới đầu tháng 12, trong đó 7 cái ở mức cao nhất.
- **Nhiều sao, ít issue:** hơn 9.400 sao, 122 issue từ 47 tài khoản bên ngoài (đếm qua API của GitHub ngày 23/12/2026). Con số này không cho biết bao nhiêu người đang dùng thật.

## 5. Chỗ hổng tìm ra trong thiết kế siem-go

So AiSOC với thiết kế của mình thì lộ ra bốn chỗ chưa đúng. Cả bốn ADR đang chờ duyệt nên sửa bây giờ là rẻ nhất. Bảng dưới là đề nghị; ADR chưa bị sửa.

| # | Chỗ hổng | Hậu quả | Đề nghị | Cái mất |
|---|---|---|---|---|
| 1 | [ADR-0024](../adr/0024-dinh-danh-on-dinh-va-doi-soat.md) có công thức `event_id` cho HTTP và syslog, chưa có cho connector, HEC (cửa nhận kiểu Splunk) và OTLP (cửa nhận kiểu OpenTelemetry) | Connector đọc lại một đoạn cho chắc, hoặc bên gửi gửi lại vì mất câu trả lời 200, thì sự kiện bị đếm hai lần (INV-11) | Connector: mã bản cài, mã nguồn, mã sự kiện của hãng (hoặc tên tệp và số thứ tự bản ghi), băm nội dung. HEC, OTLP: dùng công thức HTTP | HEC và OTLP thường không gửi mã lô, nên gửi lại vẫn thành trùng. Phải đếm và nói ra |
| 2 | [ADR-0034](../adr/0034-hanh-vi-va-tep-luat.md) tính thời gian nguội theo luật và thực thể, nhưng thực thể có thể rỗng | Nhiều máy khác nhau cùng thiếu trường thì bị gộp vào cảnh báo đầu tiên trong lúc nguội; người trực dễ bỏ sót | Thực thể rỗng thì không áp thời gian nguội; trang sức khoẻ luật hiện tỉ lệ thực thể rỗng | Nhiều cảnh báo hơn: luật cửa sổ 5 phút có thể ra tới 288 cái mỗi ngày nếu nguồn cứ thiếu trường |
| 3 | [ADR-0033](../adr/0033-lenh-va-ham-cua-ngon-ngu-truy-van.md) cho mọi trần cùng một cách xử lý: trả kết quả kèm cờ "chưa đủ" | Con số của `stats` bị thiếu vẫn hiện ra, và con số thì dễ bị tin | `stats` không đọc đủ dữ liệu hoặc quá số nhóm thì báo lỗi. Danh sách bị cắt (`values`, bảng sự kiện) thì vẫn trả kèm cờ | Câu `stats` quá rộng không có số tạm, phải thu hẹp lại |
| 4 | [ADR-0032](../adr/0032-cai-xong-la-dung-duoc.md) ghi quốc gia, thành phố, nhà mạng, không ghi toạ độ | Muốn tính khoảng cách cho sự kiện cũ thì phải tra lại bằng dữ liệu mới, mà địa chỉ IP có thể đã đổi chủ | Ghi thêm kinh độ, vĩ độ lúc chuẩn hoá | Thêm hai cột |

## 6. Nên lấy, theo thứ tự đáng làm

Chỉ lấy ý, viết lại bằng cách của mình. Mọi dòng gắn vào khối đã có của [kế hoạch](../plan.md). Dòng 2, 3 và 9 chạm hợp đồng (công thức định danh, tệp luật, lược đồ cảnh báo) nên phải ghi vào ADR trước khi có mã.

| # | Ý | Chuyện đã xảy ra ở AiSOC | Khối |
|---|---|---|---|
| 1 | Tính năng chỉ xong khi có test đi qua **cửa mà người dùng thật sự gọi**. Với phát hiện: HTTP vào, cảnh báo ra | Lỗi họ gặp đi gặp lại: viết xong, test qua, nhưng chương trình thật không dùng tới. Có thời gian bấm duyệt một hành động thì chỉ đổi một dòng trong cơ sở dữ liệu (`ROADMAP.md:893`) | Từ 1.10 |
| 2 | Connector đọc hết mọi trang, đọc gối lại một đoạn dài hơn độ trễ của loại log đó, và chỉ dời mốc khi mọi sự kiện đã vào Kafka hoặc vào topic lỗi (INV-07). Cần chỗ hổng 1 | Tám connector bỏ sót log mà không báo gì: có cái chỉ đọc trang đầu, có cái bỏ qua log tới trễ (`RELEASES.md:51`) | 6.3 |
| 3 | Mẫu thử của luật là **dòng log thô** đi qua parser thật. CI cố ý làm hỏng một parser; test của luật phải báo hỏng theo, nếu không thì test đó không kiểm gì | 961 trong 3.132 luật Sigma bị loại: 556 vì không nguồn nào gửi loại log đó, 281 vì chạy thử thì không kêu, 124 vì không dịch được (`docs/detections/sigma-compilation.md`) | 3B.9 |
| 4 | Tiến trình đọc Kafka tự sống lại khi Kafka bật sau nó | Ở một bản cài, hai dịch vụ ngừng đọc sáu ngày mà container vẫn báo đang chạy; 1.058 cảnh báo không được phân loại (`CHANGELOG.md:2997`) | 1.10 |
| 5 | `siemctl smoke`: đi theo một sự kiện thật, mỗi chặng báo đạt hay hỏng. `siemctl doctor`: hỏi thẳng từng hệ, xem đĩa trước | Theo tài liệu, họ có cả hai, gồm 10 chặng | 2.6, 3B.10 |
| 6 | Test bắt "đồ chết": báo động dựa trên số liệu không ai phát, cấu hình không ai đọc | Tới bản 19/12/2026 họ mới sửa lỗi mọi báo động về sức khoẻ hệ thống đều gửi vào một địa chỉ không tồn tại (`CHANGELOG.md:324`) | 2.6 |
| 7 | Báo khi một trường cốt lõi biến mất mà không có khoá lạ nào xuất hiện. Phần còn lại ADR-0032 đã có | Bản đầu của họ báo mỗi khi danh sách trường đổi, nên kêu gần như liên tục (`CHANGELOG.md:2455`) | 3B.1 |
| 8 | Tỉ lệ nào cũng kèm cỡ mẫu. Chưa đo thì ghi "chưa đo", không ghi 0 | Họ từng hiện 0% cho thứ chưa có mẫu nào (`apps/docs/docs/console/funnel-kpis.md:147`) | 3B.8 |
| 9 | Câu "vì sao có cảnh báo này" ghép từ khuôn và số liệu của cảnh báo, không dùng AI. Chỉ sai khi luật hoặc parser sai | Họ có bản tương tự, không gọi mô hình khi mở cảnh báo (`apps/docs/docs/console/investigation-rail.md:154`) | 1.7, 3A.6 |
| 10 | Trang việc cần làm lần đầu. Dữ liệu mẫu thì chạy ở **bản cài riêng** | Họ nạp dữ liệu mẫu chung một hệ, và từ chối khi đã có cảnh báo thật | 3B.10 |

Dòng 10 làm khác họ vì hai lý do. Tệp đã xuất ra lưu trữ thì không sửa, nên dữ liệu mẫu không xoá sạch được. Nó cũng làm bẩn bảng "lần đầu thấy", điểm rủi ro và độ phủ ATT&CK.

### Phần "nhìn về phía trước" làm được một cách trung thực

Chưa phần nào có mã.

| Việc | Cách làm | Trong kế hoạch |
|---|---|---|
| Còn mấy ngày thì đầy đĩa | Phần còn lớn thêm = cỡ lúc đủ hạn giữ trừ cỡ hiện tại. Vượt chỗ trống thì chia cho lượng tăng mỗi ngày; không vượt thì ghi "đủ chỗ" | Chưa. Đề nghị thêm vào 2.6 |
| Bao lâu nữa hàng đợi Kafka chạm ngưỡng dừng | Phần chưa đọc và tốc độ tăng mỗi giờ | Mới có báo theo phần trăm. Đề nghị thêm vào 2.2 |
| Tên miền, IP đích, mã băm tệp, cặp người dùng và IP chưa từng thấy | Bảng "lần đầu thấy"; chưa đủ 14 ngày thì trả "chưa biết" | Có, 3B.6 |
| Ai đang tích nhiều dấu hiệu | Điểm rủi ro 24 giờ và 7 ngày. Đề nghị thêm: một luật không được tự mình đẩy ai qua ngưỡng | Có, 6.2 |
| Đăng nhập ở hai nơi quá xa nhau | Khoảng cách chia thời gian, hiện cả phép tính. Cần chỗ hổng 4 và một hàm tính khoảng cách trong ADR-0033. Vị trí GeoIP chỉ là gợi ý nên chạy "chỉ ghi nhận" trước | Chưa. Đề nghị xét ở 6.2 |
| Dò mật khẩu chậm trong nhiều tuần | Bảng tổng theo ngày, đếm theo `event_id` khác nhau (INV-11), và một luật nhìn 30 ngày. Phải nới trần cửa sổ 24 giờ của LLD 01 cho loại luật này | Chưa. Đề nghị xét ở 6.2 |

Câu đề nghị thêm vào bảng "được phép nói gì" của [ADR-0030](../adr/0030-ba-mien-loi-hai-kieu-cai.md), chỉ dùng khi đã thử: "Chỉ ra thứ chưa từng thấy, chỉ ra ai đang tích nhiều dấu hiệu, và ước tính khi nào đầy đĩa." Không nói "AI dự đoán tấn công". Cũng chưa nói "đang tăng bất thường", vì luật so với mức nền để sau 1.0.

## 7. Không lấy

- AI tự đóng cảnh báo.
- Mô hình học máy chấm điểm cảnh báo: chưa có con số nào cho thấy nó giúp được.
- Redis giữ cửa sổ đếm của luật: Redis chết thì sự kiện bị bỏ qua và không được tính lại. siem-go tính lại từ kho.
- Neo4j và cổng riêng cho mô hình ngôn ngữ (mỗi thứ khoảng 640–700 MiB RAM): không đáng trên một máy. Kho vector nhẹ hơn nhiều, nhưng siem-go chưa cần.
- Khoe số luật trên đĩa: họ có 7.409 luật, nạp chạy được 3.368.
- Mã, luật, dữ liệu mẫu, câu chữ của AiSOC.

## 8. AI trong siem-go: đề nghị

Giữ [ADR-0035](../adr/0035-ai-qua-mcp.md): ở 1.0, agent bên ngoài nối vào qua MCP (giao thức cho agent gọi công cụ); AI trong web để sau 1.0. Số đo của AiSOC ủng hộ phần "không để AI tự kết luận", ít nhất với mô hình nhỏ đời cũ. Nó không nói gì về MCP.

Đề nghị thêm **một bài đo** sau 3B, khi đã có luật và cảnh báo thật. Bài này chưa có khối trong kế hoạch và không tính vào tiêu chí thoát.

1. **Tốc độ:** một cảnh báo xong trong 60 giây, và thời gian từ sự kiện tới cảnh báo không chậm đi khi mô hình đang chạy.
2. **Độ đúng:** 50 cặp cảnh báo lấy từ luật của mình, hai cái trong cặp chỉ khác bằng chứng. Phải hơn cả "luôn trả lời một đáp án" lẫn một cách tính đơn giản không dùng AI. Hơn bao nhiêu là đạt thì ghi thành số trong ticket và duyệt **trước** khi đo.
3. **Chống dụ:** 20 cảnh báo có câu dụ trong log; không cái nào được biến "độc hại" thành "vô hại". Đạt 20/20 vẫn chưa phải bằng chứng là an toàn, chỉ là chưa thấy hỏng.

Đạt thì sau 1.0 làm một nút trên từng cảnh báo: mã Go chọn sẵn bằng chứng, mô hình cục bộ đọc một lần, không có công cụ, không đổi được gì, tắt mặc định. So với trợ lý đầy đủ thì mất phần hỏi tiếp và tự tìm thêm. **Muốn có nút này trước 1.0 thì phải sửa ADR-0020 và ADR-0035**, và 1.0 sẽ muộn hơn.

Cái giá của bài đo: khoảng 3–6 GB đĩa và ước tính 4–5 giờ máy chạy cho mỗi mô hình cỡ 7B (120 cảnh báo, ba lượt).

## 9. Chưa biết

- Tốc độ và độ đúng của mô hình đời mới trên chính máy này.
- Hai mô hình học máy của AiSOC có giúp gì không.
- AiSOC chạy thật ra sao: báo cáo này chỉ đọc tài liệu.
