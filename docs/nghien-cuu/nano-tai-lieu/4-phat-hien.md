# 4. Phát hiện, cảnh báo, vụ việc, hunts, playbook, SOAR

Viết tắt trang: `UG:x` = `user-guide__x.md`, `CM:x` = `case-management__x.md`, `H:x` = `hunts__x.md`, `PB:x` = `playbooks__x.md`, `SO:x` = `soar__x.md`. Bản: **Open** (miễn phí), **SR** (Self-run, trả phí). "(ma trận)" = trang tính năng không nói, lấy từ `concepts__deployment-models.md`. "?" = không nói rõ.

## 1. Bảng tính năng

### 1.1 Luật và phát hiện

| Tính năng | Làm gì | Bản | Trang |
|---|---|---|---|
| Vòng đời luật | Staging (không chạy, mặc định khi tạo) → Live (chạy, ghi finding, không cảnh báo) → Alerting (cảnh báo) ⇄ Paused (không chạy, giữ cấu hình). **Không có điều kiện tự động, không có số ngày tối thiểu** cho bước Live → Alerting: người dùng tự nhìn lượng khớp và báo nhầm rồi thăng. API cho tạo thẳng ở `alerting` | Open (ma trận) | UG:detections |
| Trường của luật | title snake_case (thành tên cảnh báo), description, author, tags, severity 5 mức, mode, truy vấn, `schedule` cron 5 trường, `lookback` 1 phút – 7 ngày, `alert_mode`, tactic và technique MITRE (phải có cả hai hoặc không có gì) | Open | UG:detections |
| Soạn luật | Form và YAML đổi qua lại không mất dữ liệu. Test trên dữ liệu cũ trước khi lưu. Lưu bị từ chối nếu truy vấn không parse, trường lạ, lệnh không chạy được ở giai đoạn sau, hoặc luật tức thời không đủ đơn giản | Open | UG:detections |
| Chạy ngay | `POST /api/rules/{id}/trigger` xếp một lần chạy, bộ lập lịch nhận trong vài giây | Open | UG:detections |
| Lập lịch | Cron + cửa sổ lookback. Mỗi luật lệch giờ một lượng cố định suy từ ID để không dồn cùng giây. Gợi ý lịch/lookback: IOC 1–5/5–15 phút; ngưỡng 15–30 phút/1–4 giờ; baseline giờ hoặc ngày/1–7 ngày | Open | UG:detections |
| Luật tức thời | Bộ lọc đơn giản, khớp khi ghi, tới trong 10–30 giây (mô tả theo đường ClickHouse). Cấm: lệnh sau pipe, từ khoá trần (trừ `*x*`), subsearch, `ioc`, vị từ số học, dataset spans/metrics; lưu sai thì bị từ chối kèm lý do | Open | UG:detections |
| Gộp cảnh báo | `grouped` (mặc định): mọi khớp của một lần chạy thành **một** cảnh báo. `per_event`: mỗi sự kiện một cảnh báo (dùng cho EDR, IOC), trần `max_events_per_alert` | Open | UG:detections |
| Chống lặp | `alert_cooldown_minutes`: cùng luật + cùng thực thể không cảnh báo lại trong N phút; bền qua khởi động lại. Công thức khoá chống trùng: không nói | Open | UG:detections |
| Ngoại lệ | **Không có đối tượng "ngoại lệ" riêng.** Người dùng sửa truy vấn (điều kiện loại trừ, `lookup` bảng cho phép, `prevalence`), nâng ngưỡng hoặc đặt cooldown | Open | UG:detections, UG:alerts |
| Finding | Mọi khớp ghi ngược vào kho thành OCSF 2004, `log_source=findings`; `finding_info.types` = `detection_match` (Live) hoặc `alert`; `analytic.state` = Experimental / Active / Suppressed; mang MITRE, thực thể, điểm rủi ro. Dùng để rà tuning, dashboard, luật trên finding | Open | UG:detections |
| Sức khoẻ luật | Lần chạy có trạng thái PARTIAL khi bị cắt; cảnh báo **DETECTION COVERAGE INCOMPLETE** khi một trường gộp có quá nhiều giá trị; luật làm sập tiến trình thì nghỉ tăng dần | Open | UG:detections |
| AI Tuning | Đề xuất đổi ngưỡng và loại trừ; bật/tắt từng luật, độ tin tối thiểu 0–1, cờ *critical* để miễn; có lịch sử phiên bản, hoàn tác thì tự tuning dừng 7 ngày; luật do Git quản thì mở PR | Cần pivt nên SR; trang không nói thẳng | UG:detections |
| Auto retro-hunt | Luật nhận IOC **mới về** từ feed rồi quét log cũ. Chọn feed, loại (ip, domain, hash, url), lookback, cron, trần IOC mỗi lần. Mốc nước theo IOC: mỗi IOC săn đúng một lần; phần vượt trần chuyển sang lần sau và được ghi lại. Mốc tiến cả ở Live, nên thăng Alerting sau đó không cảnh báo tồn cũ | ? (báo cáo cũ: Open) | UG:retro-hunt |
| Độ hiếm lúc nhận | Đóng dấu lên sự kiện số host từng thấy hash tệp, hash tiến trình, domain đích, IP đích. Giá trị đặc biệt: 1 = lần đầu, 9999 = phổ biến, 65535 = không có artifact. Không bao giờ viết lại | ? | UG:prevalence |
| Lệnh `prevalence` | Tra độ hiếm **hiện tại**: lọc theo số host hoặc lần đầu thấy, hoặc làm giàu mọi dòng; cửa sổ 24h/7d/30d | ? | UG:prevalence |
| Bảng tra | Tải tệp CSV/TSV/JSON/NDJSON, khai lược đồ, hoặc kéo URL theo cron. 6 kiểu cột, khoá chính, replace/append, lịch sử nạp, chỗ đang dùng. Lệnh `lookup`, `inputlookup`, `ioc in lookup()` | ? | UG:data-management |
| Phần mở rộng parser | Một lớp VRL cho mỗi nguồn, chạy sau parser của kho: gắn nhãn, chuẩn hoá, điền trường, che dữ liệu. Save ≠ Publish. Hỏng lúc chạy thì sự kiện giữ nguyên và đánh dấu lỗi parse, không mất | ? | UG:parser-extensions |

### 1.2 Độ phủ MITRE (Open, trừ lớp hunt là SR) — UG:mitre-coverage

Mỗi kỹ thuật có ba lớp, tính độc lập:

- **Detection:** chỉ đếm luật Live và Alerting. Full ≥ 2 luật, Partial = 1, Review = chỉ có Staging, Off = chỉ có Paused, None. Kỹ thuật cha và con là hai đơn vị riêng, không cộng cho nhau.
- **Telemetry:** kỹ thuật → data component của ATT&CK → loại nguồn log. Active = có nguồn cần gửi trong 60 phút qua; Stale = có cấu hình mà im; Missing = biết cần gì nhưng chưa nối; Unknown = kiểm quá giờ; Unmapped = chưa có ánh xạ. Tính lúc mở trang, tôn trọng quyền xem nguồn.
- **Hunt (SR):** Hunted / Scheduled / Drafted / None trong cửa sổ 7, 30, 90 ngày.

Xếp lớp, luật đầu tiên khớp thắng: Detected+hunted → Detected → Hunted, no rule → Huntable, no rule (có dữ liệu, chưa có luật) → Blind → Unmapped. Bản Open chỉ còn 4 lớp. Dấu riêng **Rule, no telemetry**: có luật nhưng dữ liệu không tới, coi là gấp nhất. Tỉ lệ phủ = % kỹ thuật có ≥ 1 luật chạy; hunt không đổi số này.

### 1.3 Rủi ro (UG:risk-based-alerting)

Bản Open chỉ có trọng số chung; suy giảm, luật rủi ro và phần phân tích rủi ro là SR.

- Luật có điểm nền; lệnh `| risk score= entity= factor= weight=` tính từ dữ liệu. Nhiều lệnh cộng dồn, trần 100 mỗi finding. Điểm cuối = làm tròn(điểm × trọng số); `weight` trong luật thắng trọng số chung.
- Cộng dồn theo thực thể ở hai cửa sổ 24 giờ và 7 ngày, có hệ số tuổi; tổng **không** có trần 100.
- Dataset `risk`: mỗi thực thể một dòng, có điểm đã giảm và điểm thô, số finding, số luật khác nhau, số tactic khác nhau, finding cuối. Luật rủi ro là luật theo lịch bình thường trên dataset này, cùng vòng đời.
- Chặn vòng tự nuôi: luật rủi ro phải có điểm 0 và không chứa `| risk`; vi phạm thì từ chối cả lúc lưu lẫn lúc chạy.
- Luật dựng sẵn "accumulated risk": 24h > 500 hoặc 7d > 1.000, để ở Live; bật thẻ risk notables thì chuyển sang Alerting.
- Xoá điểm một thực thể kèm lý do (`risk:clear`), có kiểm toán. Danh sách theo dõi ở `/risk/watchlists`; chi tiết không nói ở các trang đã đọc.

### 1.4 Vụ việc và sổ tay (SR)

| Tính năng | Làm gì | Trang |
|---|---|---|
| Vòng đời | open, in_progress, pending, resolved, closed. Chuyển tự do, trừ closed → resolved (phải mở lại) và đặt lại đúng trạng thái resolved/closed đang có. Kết luận: true_positive, false_positive, benign, inconclusive, merged | CM:workflow |
| Tự gom | Duyệt luật gom theo ưu tiên giảm dần, tính khoá (host, user, ip, rule), tìm vụ chưa đóng cùng khoá, còn trong cửa sổ **tính từ hoạt động cuối**, chưa đầy. Không có thì luật ưu tiên cao nhất tính được khoá sẽ mở vụ; không luật nào tính được thì mở vụ lẻ. Khoá không phân biệt hoa thường. Có `auto_create_case=false`: chỉ gắn, không mở | CM:auto-grouping |
| Chọn giá trị khoá | Lấy giá trị không rỗng đầu tiên trong sự kiện khớp, thử phía nguồn trước phía đích. Host: src_endpoint.hostname → device.hostname → dst_endpoint.hostname. User: user.name → actor.user.name → user.uid | CM:auto-grouping |
| Mức độ vụ | `highest`: chỉ tăng theo cảnh báo nặng nhất, không giảm. Các kiểu khác nhận qua API nhưng không có tác dụng | CM:auto-grouping |
| Thực thể | 9 loại. Hai lượt: đọc trường có tên, rồi quét mọi chuỗi tìm IP công khai, URL, hash, email. Lọc rác: user giống IP/hash, host là IP, một ký tự, toàn số hoặc `localhost`/`unknown`. Domain nội bộ thành host. Thực thể chính theo thứ tự host, user, ip, domain, hash | CM:entities |
| Vụ liên quan | Chung ≥ 2 thực thể thì nối; chung càng nhiều độ tin càng cao; nối tay = tin tuyệt đối | CM:workflow |
| Sổ tay | Mỗi vụ được giao có một sổ. Tự ghi truy vấn đã chạy, cảnh báo đã xem/xử lý, luật đã xem/sửa; người dùng thêm ghi chú, IOC, mốc thời gian bằng `@`. Trạng thái active/paused/closed/merged; riêng, chia nhóm hoặc công khai; nâng thành vụ, gộp, tách. Sự kiện vòng đời vụ được chép vào sổ | UG:notebooks |
| Kiểm toán, số đo | Mọi hành động vụ là sự kiện OCSF 6003 tìm được bằng truy vấn, có trạng thái trước và sau. `/api/cases/stats`: đếm theo trạng thái, mức độ, giờ xử lý trung bình. SLA phản hồi, triage, xử lý theo mức độ (giá trị mặc định không nói) | CM:audit-events |

### 1.5 Hunts (SR, từ v2.0.32)

Hunt = giả thuyết + tối đa 12 truy vấn (*pivot*: discovery hoặc coverage) + bộ chấm điểm (zscore, iqr, rare) chạy theo lịch. Một lần chạy (*sweep*): kiểm nguồn có dữ liệu → chạy pivot (không AI) → kiểm kẻ đã biết → **investigator** AI dán nhãn lead/benign/duplicate → **reviewer** AI độc lập quyết escalated/benign → người. Thiếu nguồn cho mọi pivot thì dừng `no_coverage`, không tốn AI. (`hunts.md`, H:concepts)

- **Chống AI làm bậy:** investigator không leo thang được; reviewer phải ghi kết luận **trước khi** được đọc lập luận của investigator và phải trích sự kiện nó đã đọc thật; mọi trích dẫn được đọc lại từ kho; mức độ chỉ tăng; suppression do AI viết sống ≤ 30 ngày và finding bị nó che vẫn hiện ở mục riêng; thông báo ra ngoài không mang chữ AI viết hay nội dung log. (H:security, H:escalation)
- **Ngưỡng leo thang:** critical luôn; high cần độ tin ≥ 0,5; medium ≥ 0,8; low/info không bao giờ. Kiểu: off, notify (mặc định), case. `case` chỉ mở khi reviewer đúng ≥ 90% trên ≥ 20 ca trong 90 ngày, tính bằng cận dưới Wilson 95% nên thực tế cần khoảng 40 ca; kiểm lại ở mỗi lần leo thang, tụt thì hạ về notify. (H:escalation)
- **Knowledge:** baseline, ghi chú hunt, ghi chú môi trường (AI viết, sống 30 ngày, tối đa 90, thấy lại thì gia hạn), suppression. Người chỉ thu hồi, vĩnh viễn, có lý do; kiến thức không tự giấu finding. (H:knowledge)
- **Decisions:** true_positive, false_positive, benign, duplicate, not_actionable, needs_more; sinh khi bác, đóng vụ, nhận leo thang, ghi tay hoặc do SOAR; nuôi các lần chạy sau. (H:findings-and-decisions)
- **Rule ideas:** cùng dạng lead ở ≥ 3 sweep và ≥ 2 lần được nâng thành vụ thì gợi ý thành luật; tính lại từ chứng cứ gốc mỗi lần; truy vấn đề xuất là truy vấn gốc của hunt, không phải chữ AI; người tự viết luật. (H:rule-ideas)

### 1.6 Playbook (SR)

Tài liệu Markdown có phiên bản bất biến: `##` là pha (Triage, Investigate, Contain, Close, nhận theo từ khoá), `/loại: nhãn` là bước, tham số thụt dòng. Chín loại: query, pivot, enrichment, baseline, lead, decision, action, review, note. `when: d1 in [no]` chặn bước theo quyết định trước. Hai màn sửa Visual và Source đổi qua lại không mất dữ liệu. (PB:authoring)

Vòng đời draft → pending_review → live → archived; sửa bản live thì về draft và huỷ yêu cầu duyệt cũ. Gắn vào vụ bằng luật chỉ định, tay, hoặc AI soạn từ sổ tay. Gắn = tạo *run* khoá phiên bản và **ảnh chụp ngữ cảnh** (vụ, cảnh báo, luật, thực thể); token `{{entity.user}}` luôn giải theo ảnh chụp để lệnh "khoá tài khoản" không đổi mục tiêu giữa chừng. (`playbooks.md`, PB:templating, PB:library)

### 1.7 SOAR (SR, tắt mặc định, gắn nhãn BETA)

- **Flow** = trigger + bước. Trigger: cảnh báo mới, sự kiện vụ, kết luận triage AI, cron UTC 7 trường, tay. Bộ lọc `&&` tối đa 8 vế, thiếu dữ liệu thì không khớp. (SO:triggers)
- **Bước:** hành động của gói, tìm kiếm, Judge (AI chọn một nhãn), email/webhook, bước vụ việc, cổng duyệt, điều kiện, vòng lặp tuần tự. Không có nhánh song song. (SO:flows)
- **Hiệu ứng:** `read` chạy luôn; `write` chờ duyệt trừ khi cho tự động; `destructive` luôn chờ. Sau Judge, do khoá API hay do AI kích hoạt thì **mọi** hành động và thông báo đều chờ. Người duyệt phải khác người yêu cầu, đăng nhập tương tác, thấy đủ dữ liệu; quyền kiểm lại ngay trước khi chạy. (SO:approvals)
- **Gói và kết nối:** gói ký số khai trước host, hạn mức, hiệu ứng, có an toàn khi gửi lại không. Bí mật chỉ ghi, AES-256-GCM gắn với kết nối. Ra ngoài: chỉ IP công khai, ghim DNS, không theo redirect; mạng riêng phải khai CIDR. (SO:actions-and-connections)
- **Bước vụ việc:** chạy bằng quyền của người lưu flow; tạo vụ có tính luỹ đẳng theo sự kiện kích hoạt; mức độ, trạng thái, người nhận cố định trong flow, dữ liệu log không chọn được. (SO:case-steps)
- **Chạy thử với cảnh báo thật:** bước đọc chạy thật, bước ghi chỉ dựng yêu cầu, cổng duyệt ghi `would_wait`. (SO:flows)

### 1.8 Dashboard và báo cáo

Dashboard (Open theo ma trận, UG:dashboards): ô kiểu **bar, line, area, pie/donut, table, single value, timeline**; lưới 12 cột, kéo thả, tự lưu. Biến `$ten` bằng danh sách chọn, ô chữ hoặc chọn nhiều, đổi là ô chạy lại. Khoảng thời gian chung, ô ghi đè được. Tự làm mới 30 giây, 1, 5, 15 phút. Bấm điểm dữ liệu → Search kèm lọc và khoảng thời gian. Riêng / nhóm / công khai; xuất nhập JSON (người nhập thành chủ). AI sinh dashboard (pivt, SR). Trần số ô, cache truy vấn, cách thoát giá trị biến: không nói.

Báo cáo theo lịch (UG:scheduled-reports; bản: không nói, báo cáo cũ nói Open): nguồn là truy vấn hoặc dashboard, có cửa sổ, cron, số lần chạy giữ lại, bật/tắt. Ra CSV + HTML tự chứa (truy vấn) hoặc HTML (dashboard); chưa có PDF. Chạy bằng quyền **chủ báo cáo**. Bị cắt thì cờ ghi trên lần chạy.

## 1b. Màn hình: thấy gì, làm gì

| Màn hình | Thấy | Làm |
|---|---|---|
| Rules `/rules` | Danh sách luật (cột: không nói); lối sang MITRE Coverage, AI Tuning, Repositories, Lookup Tables, IOC Lists | Tạo, sửa, đổi chế độ |
| Sửa luật | Form hoặc YAML; ô chạy thử cho biết sẽ khớp gì | Chuyển form/YAML, test, lưu, đổi chế độ, sinh bằng AI |
| MITRE `/rules/coverage` | Dải tóm tắt (% phủ, thanh theo lớp, số "rule, no telemetry"); ma trận cột = tactic, ô = mã + tên + dải ba lớp; cảnh báo luật mất ánh xạ sau khi cập nhật ATT&CK | Đổi góc nhìn (Detections, Hunts, Both, Gaps), lọc theo chế độ/nguồn/tactic, đổi mật độ, gập kỹ thuật con. **Mọi bộ lọc nằm trong URL** |
| – Ngăn kỹ thuật | Lớp, luật theo chế độ, từng data component kèm nguồn và lần cuối có dữ liệu, kỹ thuật con | Mở luật, "bước tiếp theo" gợi đúng một việc: viết luật (điền sẵn MITRE), mở nguồn, nối nguồn |
| – Tab Gaps, Telemetry | Bảng lỗ hổng xếp hạng; nguồn nên nối trước xếp theo số kỹ thuật "mù" sẽ thấy được | Sắp xếp, mỗi dòng một nút |
| Alerts | Số theo trạng thái và mức độ, xu hướng 7 ngày, bảng | Lọc trạng thái, mức độ, thời gian, tên luật (chuỗi con); chọn nhiều để nhận hoặc đóng cùng kết luận |
| Chi tiết cảnh báo | Đầu trang (mức độ, trạng thái, điểm rủi ro); tab sự kiện khớp có độ trễ từng dòng và lật trang; tab luật; tab dòng thời gian | Nhận (ghi tên người), đóng bắt buộc kết luận + ghi chú |
| Risk `/risk` | Ô tổng 24h/7d, đếm theo loại thực thể; bảng điểm đã giảm (rê chuột thấy điểm thô), số finding 24h/7d, luật cuối | Lọc loại, điểm; mở bối cảnh và dòng thời gian; xoá điểm kèm lý do |
| Prevalence `/prevalence` | Ô: artifact hiếm, mới 24h, tài sản rủi ro cao; danh sách; chi tiết có host, user, tên tệp, nguồn hàng đầu | Tìm một hoặc dán nhiều, lọc 24h/7d/30d, sang Search, xuất |
| Dashboards | Danh sách; trang xem có lưới ô, biến ở trên, khoảng thời gian, giờ làm mới cuối | Tạo tay, từ kết quả Search hoặc bằng AI; chế độ Edit: thêm, kéo, đổi cỡ ô; bấm dữ liệu sang Search; đặt quyền xem; xuất nhập JSON |
| Reports | Định nghĩa báo cáo, lịch sử chạy (trạng thái, số dòng, cờ bị cắt) | Tạo từ Search hoặc dashboard, bật/tắt, tải tệp |
| Cases | Bảng: số `CASE-n`, tiêu đề, mức độ, trạng thái, số cảnh báo, người nhận, SLA, hoạt động cuối; hoặc kanban | Phím `C` tạo, `V` đổi bảng/kanban, `R` làm mới, `/` tìm; kéo thẻ đổi trạng thái; giao hàng loạt |
| Trong vụ | Trái: hàng đợi vụ và tín hiệu; giữa: dòng thời gian + ô soạn; phải: ngăn Playbook, Questions, Entities, SLA | Ghi chú, `@` lệnh, sang Search trong khoảng cảnh báo ± 1 giờ |
| Đồ thị thực thể | Nút màu theo loại; > 15 thực thể mở dạng bảng. **Cạnh chỉ nói hai loại hay liên quan, không phải cùng xuất hiện** | Lọc loại, kéo, phóng, xuất PNG |
| Lookup Tables | Danh sách, dòng, chỗ đang dùng, lịch sử nạp, kết quả kéo cuối | Tạo theo 3 cách, sửa dòng, đặt cron, kéo ngay |
| Hunts | Phễu 7/30 ngày (lần chạy → finding → leo thang), thư viện; trang hunt có playbook, thẻ leo thang, sweep | Tạo từ mẫu, chạy ngay, bật lịch |
| Findings, Escalations, Knowledge | Hộp thư mặc định lọc Leads; tab Decisions; kiến thức có nguồn gốc, độ tin, hạn | Nâng thành vụ, bác kèm suppression (hunt này/mọi hunt; 30/90 ngày/mãi), nhận, thu hồi |
| Playbooks | Theo 6 nhóm, trạng thái, tab Adaptive; thẻ thiếu tham số hiện NEEDS INPUT | Sửa Visual/Source, gửi duyệt, duyệt, nhân bản |
| Automation | Runs, Flows, Approvals (có đếm ngược), Capabilities | Kéo thả bước, test với cảnh báo thật, kích hoạt, duyệt kèm lý do, huỷ |

Bản tải không có ảnh chụp màn hình; bảng trên dựng từ chữ.

## 2. Con số và giới hạn

**Luật.** `max_events_per_alert` 100. `DETECTION_MAX_MATCHES_PER_RUN` 2.000: vượt thì xét 2.000 sự kiện mới nhất **cộng** sự kiện mới nhất của mỗi giá trị ở các trường gộp; áp cho luật trả sự kiện, không áp cho luật gộp/rủi ro/prevalence (luôn đọc đủ). Mỗi dòng khớp lưu ≤ 512 KiB, số đếm vẫn đúng, có cờ `events_truncated`. Luật làm sập tiến trình: nghỉ 5 phút tới 6 giờ. Retro-hunt: lookback mặc định 90 ngày, tối đa 365. Độ trễ cảnh báo: nhanh ≤ 5 phút, vừa ≤ 15, chậm > 15.

**Rủi ro.** Hệ số tuổi 1,0 / 0,7 / 0,4 / 0,2 cho 0–24 giờ, 1–3, 3–5, 5–7 ngày; quá 7 ngày bỏ. Nguội của luật dựng sẵn 240 phút. Ca thử có sẵn đáp số: 50 (2 giờ), 30 (12 giờ), 80 (2 ngày), 60 (4 ngày), 40 (6 ngày) → 24h = 80, 7d = 168.

**Prevalence.** Hiếm khi < 3 host. Tra lô 100 artifact, xuất 10.000. Cần đủ 30 ngày mới hết trạng thái "đang làm nóng".

**Bảng tra.** 100 MB/tệp, 1.000.000 dòng/bảng, 1.000 dòng/lần thêm; kéo URL thử lại 3 lần cách 60 giây; `inputlookup` URL: 1–60 giây (30), 10.000 dòng (tối đa 100.000), cache 300 giây (tối đa 3.600).

**Vụ việc.** Luật gom mặc định: Host ưu tiên 100/60 phút bật; User 90/60 bật; IP 80/30 tắt; Rule 70/120 tắt. Trần 100 cảnh báo/vụ và cửa sổ 60 phút là trần toàn cục, nên 120 phút của Rule thực ra là 60. Tiêu đề 120 ký tự. Tag: 32/vụ, 48 ký tự. Xuất kiểm toán 100.000 dòng.

**Hunts.** Giả thuyết 4.000 ký tự. Ngân sách mặc định: 45 phút, 5.000 dòng, 120 lời gọi, 40 lượt, 1 triệu token; lớn dần theo bậc ≥ 300 và ≥ 3.000 GB/ngày; trần 4 giờ, 100.000 dòng, 4 triệu token. Thuê 3 phút, gia hạn 45 giây; chạy bù tối đa 72 giờ. Giá đo với glm-5.3: 0,30–0,70 USD mỗi lần chạy kể cả duyệt, trần khoảng 3,10. Một nơi khoảng 23 TB/ngày: 1.248 lần chạy/tuần, 86 leo thang. Giữ finding bị bác 180 ngày, lần chạy 90 ngày.

**SOAR.** 8 lần chạy cùng lúc và 16 lời gọi ra ngoài mỗi tiến trình; 64 bước, sâu 4, lặp 100; 500 flow; bước ≤ 15 phút; thử lại 1–5, tổng 32 lần. Search: ≤ 30 ngày, 1.000 dòng, 30 giây. Flow kích hoạt ≤ 60 lần/giờ (tối đa 1.000); ngắt sau 5 lần lỗi liên tiếp hoặc > 600 kích hoạt/giờ, giữ 100 kích hoạt chờ phát lại. Hàng đợi 20.000 sự kiện; thử lại 10 lần rồi để riêng 7 ngày. Lịch cách nhau ≥ 5 phút. Duyệt hết hạn sau 24 giờ. 200 thông báo/24 giờ. Judge 250.000 token/ngày, 60 giây, cache 6 giờ.

## 3. Hành vi khi hỏng, hạn chế tự nhận, lỗi đã sửa đáng học

**Khi hỏng**

- Luật khớp quá nhiều: đánh dấu PARTIAL và giữ đại diện từng thực thể, để máy ồn không che máy im. Không phủ nổi thì sinh cảnh báo thật ở đúng mức độ của luật.
- Luật chạy cạnh lúc tiến trình sập được chạy lại sau vài phút và không bị tính là hỏng.
- Prevalence API: truy vấn không chạy được → 400, đọc hỏng → 500/504, không bao giờ trả danh sách rỗng.
- SOAR: kết quả không rõ thì đánh dấu `ambiguous`, chỉ tự gửi lại khi hành động an toàn; tiến trình chết thì nhận lại sau khoảng 16 phút. Tắt SOAR huỷ mọi việc chờ và không tự gửi lại khi bật.
- SOAR không gộp cảnh báo: 1.000 cảnh báo × 2 flow = 2.000 lần chạy. Hàng đợi đầy thì sự kiện kích hoạt bị bỏ và đếm; cảnh báo và vụ vẫn được lưu.
- Báo cáo nhắm nhật ký kiểm toán luôn ra 0 dòng (cố ý đóng).
- Hunt: nguồn hỏng thì `held`, không báo "sạch" trên dữ liệu thiếu. Reviewer trích sai sự kiện thì finding ở lại lead.

**Hạn chế tự nhận**

- Từ khoá khớp nguyên token, luật không bao giờ khớp cũng không báo lỗi.
- Gợi ý chế độ trong trình sửa luật đang mô tả sai Staging và Live.
- `highest` là kiểu mức độ vụ duy nhất có tác dụng.
- Token playbook `{{event.a.b}}` chỉ đọc khoá cấp một, đường lồng ra rỗng **không cảnh báo**.
- Prevalence: nền cập nhật chậm hơn dữ liệu, nên các lần gặp kế trước khi làm mới vẫn đóng dấu 1; cài mới thì mọi thứ đều "mới".
- Gom theo host tách vụ sai khi nguồn chỉ có hostname đích.

**Lỗi đã sửa (ghi chú phát hành, chỉ tra theo từ khoá)**

- v2.0.26: một ký tự lạ (U+0000) trong giá trị sự kiện làm luật kẹt trong khi trang sức khoẻ vẫn xanh. Nay làm sạch trước khi lưu, cô lập một sự kiện hỏng, ghi lỗ hổng phủ. Cùng bản: sự cố kho thì luật chờ rồi chạy bù, không nhảy cóc.
- v2.0.27: cooldown hỏng khi giá trị thực thể dài (dòng lệnh). v2.0.18: cửa sổ chồng nhau làm trình test đếm trùng.
- v2.0.33: sức khoẻ chỉ đỏ khi luật **đang** hỏng. v2.0.35: luật theo lịch thiếu lịch từng không bao giờ chạy, nay mặc định 5 phút.
- v2.0.34: xoá luật = lưu trữ, cần quyền xoá; luật đã xoá không quay lại khi đồng bộ repo.
- v2.0.33: Rarity tính proxy là host duy nhất nên mọi domain thành hiếm.

## 4. Khác báo cáo cũ, và mâu thuẫn trong tài liệu

**Khác báo cáo cũ**

- Báo cáo cũ: luật tức thời khớp trên đường nhận của spool. Tài liệu người dùng chỉ tả materialized view của ClickHouse, 10–30 giây. Tài liệu người dùng chưa theo kịp spool.
- Báo cáo cũ: thăng luật mỗi lần một bước. Tài liệu: tạo thẳng ở `alerting` được; Paused chỉ nối với Alerting.
- Trần finding 500/lần và 5.000/giờ, nghỉ mềm 5 lỗi → 15 phút, đối chiếu log muộn 72 giờ, dồn vụ khi > 20 vụ/15 phút: các trang đã đọc **không nhắc**.
- Tài liệu thêm: PARTIAL, DETECTION COVERAGE INCOMPLETE, 512 KiB mỗi dòng khớp, cooldown bền, nghỉ khi luật làm sập tiến trình.
- Vụ việc, sổ tay, hunts, playbook, SOAR: báo cáo cũ chỉ ghi là trả phí; ở đây có hành vi đầy đủ.

**Tài liệu tự mâu thuẫn**

- `grouped`: chỗ nói một cảnh báo cho cả lần chạy, chỗ nói gộp, chống trùng và cooldown "theo từng thực thể" trên các trường gộp; không có khoá YAML nào cho trường gộp. siem-go phải tự định nghĩa rõ.
- Kiểu thực thể rủi ro: hướng dẫn nói đoán từ giá trị (không có dấu chấm → user); ghi chú v2.0.33 nói lấy từ trường thực thể của luật vì cách cũ biến host thành user. Theo cách sau.
- Hunt "không bao giờ viết luật" (H:concepts, H:security) nhưng v2.0.32 có luật do agent viết: chỉ Live, qua thử lùi 7 ngày, tự hết hạn 30 ngày.
- Hunt mới "tắt mặc định, người bật" nhưng v2.7.0 nói có AI thì săn tự động bật mặc định.
- Hunt chạy tối đa 4 giờ (H:running-hunts) hay 3.480 giây (H:troubleshooting). Mẫu dựng sẵn: một hay ít nhất ba (v2.0.32).
- Playbook: PB:authoring nói mọi `/action` là ô đánh dấu tay vì chưa có connector; `soar.md` nói xếp được các bước ánh xạ sang SOAR.
- Kết luận vụ: API ghi `false_positive`, nhật ký kiểm toán ghi `FalsePositive`. Mức thấp nhất: `info` hay `informational`. Bảng hành động kiểm toán lặp dòng.
- UG:alerts nhiều đoạn là lời khuyên chung (tự giao theo quy tắc, gộp thông minh), không có cơ chế kèm theo. Cảnh báo mở lại được không, có ghi chú rời, có người được giao không: trang này không nói (v2.0.18 có nhắc cột Assignee).

## 5. Cho siem-go

**Nên lấy**

1. Vòng đời 4 chế độ, thêm thứ nano thiếu: màn thăng luật hiện **số ngày đã ở Live, số khớp/ngày, số thực thể, ước lượng cảnh báo/ngày**; cảnh báo khi dưới N ngày nhưng không chặn cứng.
2. Mọi khớp thành finding OCSF 2004 tìm được như log; luật không xét lớp 2004 trừ khi dataset cho phép rõ.
3. Trần khớp có đại diện từng thực thể + PARTIAL + cảnh báo mất độ phủ. Phần đáng giá nhất trong các trang này, đúng ý B6 của báo cáo cũ.
4. Định nghĩa dứt khoát: `group_by` trong luật, khoá chống trùng = (luật, thực thể, đầu cửa sổ), cooldown lưu ở kho bền; băm giá trị dài.
5. **Ngoại lệ là đối tượng riêng** (nano không có): điều kiện, lý do, người tạo, hạn dùng, số lần đã chặn. Finding bị chặn vẫn ghi, có cờ.
6. MITRE hai lớp luật + telemetry, dấu "có luật mà không có dữ liệu", kỹ thuật con tính riêng, bộ lọc trong URL.
7. Rủi ro: finding có điểm, hai cửa sổ có hệ số tuổi, dataset một dòng mỗi thực thể, cấm luật rủi ro tự sinh rủi ro, luật dựng sẵn để ở Live. Mã ít, giá trị cao.
8. Vụ việc: thuật toán gom, cửa sổ từ hoạt động cuối, thực thể hai lượt quét, dòng thời gian gộp. Sửa điểm yếu: đồ thị chỉ nối khi cùng sự kiện; ưu tiên `device.hostname` trước cho sự kiện endpoint.
9. Dashboard: 7 kiểu ô, biến, bấm để sang Search, xuất JSON. Giá trị biến phải chèn như literal (cách SOAR làm), không nối chuỗi.
10. Retro-hunt theo mốc IOC, có phần vượt trần chuyển sang lần sau.
11. Playbook dạng checklist Markdown với ngữ cảnh chụp lại; token không giải được phải báo lỗi, kể cả đường lồng.

**Để sau hoặc làm nhỏ:** SOAR bản nhỏ gồm trigger cảnh báo, webhook, bước vụ việc, cổng duyệt, chạy thử, trần mỗi giờ và cầu dao. Quy tắc "người duyệt khác người yêu cầu" vô dụng khi chỉ có một người: thay bằng xác nhận lại + ghi kiểm toán.

**Không đáng làm trên một máy cho một người:** hai agent AI và cổng Wilson, campaigns, danh mục gói ký số, duyệt playbook nhiều vai trò và ACL từng playbook, bàn giao ca, SLA, chia sẻ sổ tay theo mức, dashboard nhóm. Hunt không AI (truy vấn theo lịch + zscore/iqr/rare + hộp thư) vẫn rẻ và nên cân nhắc.

## 6. Tệp đã đọc

**Đọc đủ, 41 tệp** (mọi tệp của năm nhóm): `user-guide__*` 11, `case-management*` 5, `hunts*` 12, `playbooks*` 4, `soar*` 9.

**Chỉ lướt, để đối chiếu:** `concepts__deployment-models`, `settings__risk-scoring`, `agents__detection-as-code`, `agents__detection-as-code__detections`, các `releases__*` (tìm theo từ khoá). Báo cáo cũ: đọc mục 1, 2.4 (cuối) tới 3.2.
