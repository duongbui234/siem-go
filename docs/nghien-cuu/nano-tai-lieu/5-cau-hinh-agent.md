# 5. Cấu hình, quản trị, AI và agent của nano

Nguồn: `pages/settings*.md`, `pages/agents*.md`. Trang có dấu (+) là trang ngoài hai nhóm này, chỉ mở đoạn cần. "Mở" = bản Open (AGPL), "SR" = Self-run (trả phí), "KN" = trang không nói rõ bản nào. Viết lại bằng lời riêng. Tài liệu trộn hai đời: phần lớn trang settings tả kho ClickHouse (v2.0.x), một số tả `nano/spool` (v2.6).

## 1. Bảng tính năng

### 1.1 Người dùng, quyền, phiên, API key

| Tính năng | Chi tiết đủ để thiết kế lại | Bản | Trang |
|---|---|---|---|
| Mô hình quyền | Người dùng → nhóm → vai trò → quyền; quyền là **hợp** của mọi vai trò. Vai trò gắn vào nhóm, không gắn thẳng vào người. Nhóm `Everyone` có sẵn, không xoá được. Xoá nhóm thì mất vai trò nó cấp, người vẫn còn | Mở | access-control |
| Vai trò có sẵn | `Admin` (mọi quyền), `Editor` (tạo và quản lý luật, parser, dashboard), `ReadOnly`. Vai trò tuỳ biến cần `roles:create` | Mở | access-control |
| Danh sách quyền | Chuỗi `vùng:hành_động`, khoảng 140 mã trong bảng; `GET /api/permissions` trả danh sách thật. Rút gọn ở 1.2 | Mở, một số vùng chỉ có ở SR | access-control |
| Người dùng cục bộ | Admin tạo: email, tên, mật khẩu, nhóm. Trạng thái Active / Locked / Disabled. Mở khoá, tắt, bật, xoá (không hoàn tác) | Mở | access-control |
| Chống tự khoá mình | Không tự tắt, xoá, hay tự bỏ quyền Admin của mình; từ chối thay đổi làm hệ thống không còn admin nào | KN | v2-0-34 (+) |
| MFA | TOTP RFC 6238, 6 số, có mã dự phòng. Tự đăng ký ở hồ sơ; admin reset được; admin bắt buộc được cho **mọi** người. WebAuthn/passkey: không nói | Mở (không ghi hạn chế) | access-control |
| Phiên | Tab liệt kê: người, giờ vào, hoạt động cuối, IP, user agent. Ai cũng thấy phiên của mình; `sessions:admin` thấy và thu hồi mọi phiên | Mở | access-control |
| API key | Mang **danh sách quyền riêng**, không thừa kế vai trò; hiện một lần, chỉ lưu băm và tiền tố; có hạn dùng, màn hình lượt dùng; reset (bí mật mới, cái cũ chết), tắt, bật, xoá. Chỉ cấp được quyền mình đang có. Lúc chạy, key bị **kẹp theo quyền hiện tại của chủ**: chủ mất quyền thì key mất ở yêu cầu kế. Header `X-API-Key` | Mở | access-control, sso/groups |
| Quyền theo nguồn (Source Visibility) | Sổ "nguồn bị hạn chế" + cấp theo nhóm. Sổ rỗng = ai cũng thấy hết. Thêm nguồn vào sổ thì ẩn với tất cả, trừ người có `source_scopes:view_all`, cho tới khi cấp nhóm. Khoá theo `metadata.log_source`, viết thường, cắt khoảng trắng; hạn chế được nguồn **chưa có log**. `manage` không kèm `view_all`: quản được mà không đọc được. Có lý do kèm theo. Không nạp được sổ thì ẩn mọi nguồn bị hạn chế; chưa từng nạp được thì 503 | Mở (không ghi hạn chế) | source-visibility |

### 1.2 Danh sách quyền, gom lại

- **Dữ liệu:** `search:` view/execute/save/share/**sql** (tách riêng); `dashboards:`, `artifacts:`, `notebooks:`, `lookup:`, `prevalence:`, `risk:` (có `clear`, `watchlists`).
- **Phát hiện:** `detections:` view/create/edit/delete/**promote**/export; `alerts:` view/acknowledge/close/assign; `mitre:`; `rule_repositories:`; `detection_code_targets:`.
- **Vụ việc, tự động (SR):** `cases:` 8 quyền; `hunts:` view/manage/run/triage/report/profile_write; `playbooks:`.
- **Đường log:** `parsers:`; `log_sources:` và `source_configs:` (có **deploy**); `upload:`; `enrichments:` (có `code`); `credentials:` có **use** và **rotate** tách khỏi xem, sửa: chạy collector bằng bí mật mà không đọc được nó.
- **AI (SR):** `melod:` chat/query/parser/detection/summarize/dashboard/notebook (`melod` là pivt).
- **Quản trị:** `settings:` view/system/retention/ai/webhooks/ai_providers/agent_models; `users:`, `groups:`, `roles:`, `apikeys:`; `sessions:admin`; `source_scopes:` view/manage/view_all; `audit:view`; `system_health:`; `gdpr:anonymize`.
- Bảng này **thiếu** quyền nhắc ở trang khác: `compliance:export`, `agentlane:manage`, `soar:view/run/approve/manage`.
- Ngoài quyền thường còn "toàn quyền quản trị": phải giữ **mọi** quyền của admin mới được đổi thứ quyết định tin ai (SSO, token SCIM, bật Agent Lane). Không vậy thì ai có `settings:system` cũng tự nâng quyền được qua issuer (suy luận).

### 1.3 SSO và SCIM (SR toàn bộ)

| Tính năng | Chi tiết | Trang |
|---|---|---|
| OIDC | Không có SAML. Authorization Code + PKCE, chỉ nhận RS256, kiểm chữ ký theo JWKS, issuer (khớp từng ký tự), audience, hạn, nonce. Issuer phải ra địa chỉ công khai (chống SSRF). Redirect `/auth/callback/<slug>`; slug không đổi được | sso |
| Vào theo nhóm | Người mới phải thuộc ít nhất một nhóm IdP đã ánh xạ và nhận **đúng** nhóm đó, không tự có Everyone hay ReadOnly. Có chế độ chỉ-người-được-mời | sso/groups |
| Đồng bộ mỗi lần vào | Mỗi tư cách thành viên nhớ **nguồn gốc** (SSO nào hay cấp tay); chỉ gỡ cái SSO tạo. Mất nhóm thì huỷ phiên khác và token cũ. Bỏ ánh xạ có hiệu lực ngay | sso/groups |
| Email đã xác minh | Chỉ tạo hoặc nối tài khoản khi IdP nói email đã xác minh, hoặc miền nằm trong danh sách admin khai (khớp chính xác, cấm miền thư miễn phí). Nối xong thì theo (issuer, subject) | sso |
| Không rõ thì từ chối | Không tra được nhóm (Entra tràn danh sách, Google Directory lỗi) thì từ chối, không đoán | entra, google-workspace |
| Chỉ SSO | Tắt mật khẩu khi có ít nhất một provider bật; không gỡ được provider cuối. Có tài khoản "phá kính" giữ mật khẩu cục bộ | sso, scim |
| SCIM 2.0 | Okta khớp nhóm theo tên, Entra theo object ID (chủ nhóm đổi tên được). Tắt người ở IdP → tắt tài khoản, thu phiên, token, API key trong vài giây. Chỉ bật lại người mà chính SCIM đã tắt. Provider tắt hay hết license **vẫn nhận gỡ quyền** | scim |
| Kiểm toán | `sso_sign_in_denied` kèm mã lý do; người dùng chỉ thấy câu chung | sso |

### 1.4 Kiểm toán, tuân thủ, thông báo

| Tính năng | Chi tiết | Bản | Trang |
|---|---|---|---|
| Nhật ký kiểm toán | Mỗi hành động là một sự kiện OCSF API Activity (6003), `metadata.log_source=audit`: tìm bằng nPL, vẽ biểu đồ, viết luật trên nó. Có hành động, phân hệ, người, API key đã dùng, IP, user agent, request id, đối tượng, kết quả, lý do hỏng; trường gốc ở `unmapped.*` | Mở | platform-audit |
| Bền | Việc quan trọng (đăng nhập, quyền, key, thiết lập) ghi PostgreSQL **trước**; ghi kho log hỏng thì tác vụ nền thử lại tới khi được, trang Audit đọc dòng PostgreSQL và đánh dấu "degraded" | Mở | platform-audit |
| Trang Audit Log | Lọc theo người, hành động, loại đối tượng, phân hệ, kết quả, thời gian. Không có `settings:system` thì chỉ thấy dòng của mình. Xuất CSV/JSON; chính việc xuất cũng bị ghi. Ô tìm là phía server từ v2.0.18 | Mở | platform-audit, v2-0-18 (+) |
| Evidence Pack | Xuất bằng chứng cho kiểm toán viên theo kỳ: JSON, CSV, PDF kèm sha256. Chỉ siêu dữ liệu (danh sách cột cho phép + test chống lộ nội dung): thu log và **khoảng hở**, lưu giữ, luật và lịch sử sửa, xử lý cảnh báo, vụ việc, quyền. Ánh xạ SOC 2, ISO 27001, NIS2, DORA… Mỗi phần tự nhận `ok / partial / unavailable` kèm lý do | SR | evidence-pack |
| GDPR | Xoá dữ liệu một người chạy nền (`gdpr:anonymize`). Trên spool: xoá cả segment lẫn bộ đệm RAM, ghi biên lai HMAC, khoá biên lai không nằm trong bản sao lưu | KN | settings, nano-spool (+) |
| Kênh thông báo | Slack (incoming webhook, không dùng bot token), Teams (Adaptive Card), PagerDuty (Events v2, ID cảnh báo làm khoá chống trùng), webhook chung (JSON ký HMAC-SHA256, header tuỳ biến). **Email chưa có**: tạo là bị từ chối | Mở; vụ việc chỉ SR | notifications |
| Định tuyến | Mỗi kênh chọn loại sự kiện (cảnh báo SIEM, observability, vụ việc, báo cáo định kỳ, sức khoẻ), mức tối thiểu, lọc theo luật, lọc nhóm và tài nguyên sức khoẻ. Gửi **mọi** kênh khớp, không dừng ở kênh đầu. Kênh mới mặc định nhận cảnh báo SIEM và observability | Mở | notifications |
| Vận hành kênh | Gửi thử đi đúng đường thật; nhật ký các lần gửi gần đây; gửi lại có giãn cách; chặn đích nội bộ (SSRF); bí mật mã hoá. Phải đặt base URL, không thì thẻ không có link | Mở | notifications |

### 1.5 Lưu giữ, đĩa, mã hoá, sao lưu, sức khoẻ, giới hạn

| Tính năng | Chi tiết | Bản | Trang |
|---|---|---|---|
| Lưu giữ sự kiện | ClickHouse: TTL theo bảng, phân vùng theo ngày. Một số cho **mọi** nguồn, không có lưu giữ theo nguồn. API đặt số ngày; API khác ép xoá ngay. Spool: ngày nóng và ngày lạnh đặt riêng bằng biến môi trường | Mở | storage, evidence-pack |
| Dọn siêu dữ liệu | Chính sách riêng cho PostgreSQL: khớp luật, bản ghi phát finding, lịch sử tìm. Tắt mặc định; không bao giờ xoá sự kiện | Mở | storage |
| Tầng lạnh | Chuyển phần cũ sang S3 vẫn tìm được; chỉ cấu hình qua API, có nút thử kết nối | SR (v2.0.27) | storage |
| Áp lực đĩa | Tác vụ nền, chỉ leader làm. Quá mức cao thì xoá phân vùng ngày cũ nhất tới khi xuống mức thấp; mỗi lần xoá có kiểm toán, thông báo một lần mỗi đợt. Bản sau thêm sàn lưu giữ, tạm dừng nhận, chép dòng kiểm toán đi trước khi xoá, dự báo giờ đầy | Mở | disk-pressure, v2-0-27 (+) |
| Mã hoá bí mật | AES-256-GCM kiểu phong bì có phiên bản; dữ liệu kèm (AAD) gồm phạm vi, mục đích, mã dòng, nên bản mã chép sang dòng khác không giải được; xoay khoá không dừng máy. Mất khoá là mất mọi bí mật đã lưu | Mở, SR | encryption-at-rest |
| Mã hoá đĩa | Không tự làm: hướng dẫn LUKS2 (mở bằng TPM2 hoặc Tang), vùng tạm dùng khoá ngẫu nhiên mỗi lần khởi động. Kho đối tượng: SSE/KMS, khoá theo tenant | KN | encryption-at-rest |
| Sao lưu | `scripts/nano backup`: PostgreSQL, `.env`, bảng tra, chứng chỉ; **không gồm sự kiện** trừ khi thêm cờ. Mã hoá và ký bằng cặp khoá người vận hành. Lịch hằng ngày, giữ N bản, đích là thư mục hoặc S3, thử đích bằng tệp thử. Spool: script chụp ổ dữ liệu + `pg_dump`, **kiểm bản chụp rồi mới xoá bản cũ** | Mở, SR | encryption-at-rest, install-compose (+), nano-spool (+) |
| Giới hạn tìm kiếm | Luật không qua hàng đợi. Truy vấn tay: trần chung, trần theo người, hàng đợi theo ưu tiên rồi giờ đến, hiện vị trí và nút huỷ. Đọc lại thiết lập mỗi 60 giây; không đọc được lúc khởi động thì dùng biến môi trường | Mở | search |
| An toàn truy vấn | Trần cho `values()`, `mvexpand`, số nhóm, dòng cache. Phân tích chi phí: `dedup`, `eventstats`, `streamstats`, `transaction` không chặn trên là lỗi; mặc định chỉ cảnh báo, bật thì từ chối và gợi ý sửa | Mở | search |
| Độ hiếm | Đếm số máy khác nhau theo hash, miền, IP; dưới ngưỡng là hiếm | Mở | prevalence |
| Sức khoẻ hệ thống | Trang SIEM Health và loại thông báo riêng: tích hợp, làm giàu, nguồn log, nhận log, parser. Prometheus/Alertmanager đi kèm, tuỳ chọn **tự nạp** cảnh báo hạ tầng vào chính nano qua cửa nhận, kèm nhịp `NanoHeartbeat` 5 phút để viết luật "im 15 phút là hỏng" | Mở | notifications, monitor-self-run (+) |
| Điểm rủi ro | Trọng số 0–1; điểm nhạt dần theo tuổi 0–24 giờ, 1–3, 3–5, 5–7 ngày = 1,0 / 0,7 / 0,4 / 0,2, quá 7 ngày là 0. Luật rủi ro là **luật thường** trên `dataset=risk`, không có bộ lập lịch riêng; luật mẫu ở Live, bật lên thì thành Alerting | SR; Mở chỉ có trọng số | risk-scoring |

### 1.6 pivt (trợ lý trong sản phẩm, SR)

| Phần | Làm gì | Trang |
|---|---|---|
| Ba mặt | Khung chat (có lệnh `@search`, `@case`, `@tune`, `@dashboard`, `@note`…); trợ lý ngay trong trang (soạn luật + MITRE + gợi ý, chỉnh luật, dashboard, parser từ mẫu, nPL từ câu hỏi, sửa truy vấn lỗi, tóm tắt kết quả, sổ tay, playbook, mã làm giàu); việc nền | agents/pivt |
| Điều tra nền | Vụ mới hoặc thêm cảnh báo: trích thực thể, chạy bộ truy vấn **cố định** (điểm xoay, tổng hoạt động, tổng nguồn, dòng thời gian), rồi AI đào thêm và viết tóm tắt. AI hỏng thì phần tất định vẫn ghi, kèm lý do bỏ phần kể | agents/pivt |
| Lệnh `\| ai` | Gửi từng dòng kết quả cho mô hình, thêm `ai_verdict`, `ai_confidence`, `ai_reasoning`. Model chậm không làm hỏng tìm kiếm; bản Mở trả `SKIPPED` nhưng giữ nguyên hình bảng | agents/pivt, search-commands/ai (+) |
| Tự chỉnh luật | Ba chế độ: tự đề xuất (mặc định), chỉ khi người bấm, tắt; cộng công tắc riêng từng luật | settings/pivt-ai |
| Hành động | Trong chat: hiện thẻ xem trước, bấm Apply mới làm, chạy bằng phiên và quyền của **người dùng**, kiểm toán ghi "đến từ pivt". Trên vụ việc: đóng, đánh dấu báo sai, hạ mức, gỡ người phải chờ duyệt (mặc định, tắt được); việc khác AI tự làm và hoàn tác được. v2.6.2 thêm tuỳ chọn tự sửa truy vấn bị parser mới làm hỏng | v2-0-27, v2-0-32, v2-6-2 (+) |
| Săn tìm | Bộ chạy trên máy chủ (`nano-jobs`) hoặc nano Desktop với agent của người phân tích (`claude`, `codex`, `agy`). `agy` không giới hạn được công cụ nên phải có miễn trừ cấp theo từng máy. Bản "charter" (phạm vi, tài sản quý, hạ tầng vô hại, ngưỡng báo) là hướng dẫn, không phải lệnh tha | settings/hunting |

**Nhà cung cấp:** Anthropic, Google AI, OpenAI, Azure OpenAI, AWS Bedrock, Cloudflare Workers AI, và **mô hình cục bộ** qua API kiểu OpenAI (vLLM, Ollama, LocalAI), không cần khoá. Người dùng tự mang khoá, nano không đứng giữa. Chọn model theo từng agent, có thẻ trỏ qua proxy riêng, kiểm sức khoẻ nhà cung cấp, thống kê dùng. Bản cô lập mạng (`AIRGAP_MODE=true`) không bao giờ gọi API công khai. SIEM lõi chạy đủ khi không có AI nào.

**Dữ liệu nào ra ngoài:**

| Tính năng | Gửi gì, đi đâu |
|---|---|
| Săn tìm | Giả thuyết, playbook, danh sách nguồn, **kết quả truy vấn, sự kiện gốc**, bài học đã ghi → nhà cung cấp đã chọn (+ hunts/security) |
| `\| ai` | Tối đa 500 dòng kết quả |
| Hỏi tài liệu | Câu hỏi tối đa 1.000 ký tự → máy tìm tài liệu của nano; mặc định tắt trên bản tự cài |
| etch (sinh parser) | Mẫu log **đã che**: IP, tên máy, email, token, bí mật thay bằng chuỗi giả giữ hình dạng; mặc định không gọi AI (+ nano-etch) |
| MCP, Agent Lane | Mọi thứ agent đọc được, đi tới nhà cung cấp của agent đó |

**Che thông tin chỉ được nói tới ở etch.** Với chat, tóm tắt, điều tra, săn tìm và `| ai`, tài liệu không nói có che. Cách giữ dữ liệu ở nhà mà họ khuyên là dùng mô hình cục bộ. Cho xem trước phần sắp gửi: không nói.

**Chống log xúi giục mô hình** (+ hunts/security): bọc mọi dữ liệu sự kiện trong khối "không đáng tin"; chỉ chữ của đội là lệnh; người phản biện xét bằng chứng gốc **trước** khi đọc lập luận của người điều tra; đọc lại từng sự kiện được trích từ kho; thông báo không chứa chữ do AI viết; AI không giấu được phát hiện, lệnh ẩn của nó tối đa 30 ngày và vẫn hiện ở mục riêng.

### 1.7 Agent bên ngoài

| Công cụ | Chi tiết | Bản | Trang |
|---|---|---|---|
| `nano-investigator` (MCP, stdio, `npx`) | 91 công cụ, 5 prompt, 11 tài nguyên, bản 0.1.16. Chỉ là vỏ mỏng gọi REST bằng một API key. Tìm và lược đồ 9 (`search`, `search_sql`, `explain_query`, `get_field_values`…); cảnh báo 3, **chỉ đọc**; vụ việc 13; sổ tay 9; dashboard 7; luật và MITRE 5, chỉ đọc; rủi ro 5; làm giàu 2; độ hiếm 3; hệ thống 4; parser 23; kết nối nguồn 4; khảo sát săn tìm 4 | Mọi bản; công cụ của tính năng SR thì cần SR | investigator, tool-reference |
| Prompt | `investigate_alert` (độ sâu quick/standard/deep; không đi quá hai bậc xoay nếu chưa hỏi), `hunt_entity`, `hunt_campaign`, `morning_briefing`, `build_parser` (kiểm trước, hỏi trước khi công bố) | như trên | investigate, hunt, triage, build-parsers |
| Mô tả quyền trong giao thức | Mỗi công cụ công bố quyền cần ở `_meta`; xếp Read / Write / Destructive (4 cái: `merge_cases`, `reset_entity_risk`, `undeploy_log_source`, `undeploy_source_config`) | như trên | tool-reference |
| Lưu ≠ công bố ≠ triển khai lại | Bản nháp parser không chạy; publish mới lên; deploy chỉ đẩy lại bản đã publish. So kết quả bản mới với bản đang chạy trên sự kiện thật (`test_parse_live`) | như trên | build-parsers |
| Agent Lane | Cổng HTTPS riêng (8444) vào thẳng ClickHouse bằng SQL chỉ đọc; kèm kỹ năng `nano-agentlane` cho agent. Tắt mặc định, cần hai công tắc. Token riêng, hết hạn bắt buộc, danh sách IP (cấm `/0`), hạn mức theo token, ưu tiên thấp, mọi truy vấn ghi kiểm toán kèm nguyên văn. **Không** theo Source Visibility; dòng kiểm toán bị ẩn | SR | agent-lane |

### 1.8 Detection-as-code

Hai chiều tách nhau:

1. **Git → SIEM: `nanodac`** (CLI, 26 công cụ MCP, GitHub Action; bản 0.1.0; mọi bản). Tệp = YAML đầu + thân nPL.
   - Bắt buộc: `title` (là **khoá khớp** với luật trên máy), `severity`, `mode`, `detection_mode`, thân truy vấn. Tuỳ chọn: `schedule`, `lookback`, `mitre_*`, `alert_mode` (gộp / từng sự kiện), `ai_triage_hints` (`ignore_when`, `suspicious_when`, `context`), `requires`, `auto_tuning`, `playbook`.
   - Lệnh: `init`; `validate` (cục bộ, không gọi API); `test` (chạy trên dữ liệu thật, 7 ngày, hiện 3 dòng); `diff`; `sync` (`--dry-run`, `--force`); `pull`; `repo`; `issue`.
   - An toàn: mặc định không xoá luật mồ côi; có sửa hay xoá thì dừng, đòi `--force`; key chỉ ở biến môi trường.
   - Luồng: nhánh → validate → test → PR → merge → CI chạy sync. Luật mới vào `staging`, rồi `live`, rồi `alerting`, mỗi lần một PR.
   - Công cụ MCP: đọc, tạo, sửa, kiểm, thử, thăng, hạ, chạy ngay luật; tìm; tạo nhánh, ghi tệp, commit, mở PR (dùng `gh` của người dùng); kho luật, độ phủ. `generate_hints` chỉ là chỗ giữ.
2. **SIEM → Git: đích đẩy** (SR). AI chỉnh luật thì **mở PR** thay vì sửa luật trong máy; phần đầu tệp giữ nguyên từng byte, chỉ đổi thân truy vấn; PR có lý do, độ tin cậy, diff. Chỉ github.com, PAT theo đúng một repo, mẫu đường dẫn `{rule_name}`, một đích hoạt động. Git là nguồn sự thật: đổi chỉ có hiệu lực sau merge và pipeline triển khai lại.

## 2. Con số và giới hạn

**Đăng nhập và phiên**

- Mật khẩu ≥ 12 ký tự, đủ hoa, thường, số, ký tự đặc biệt. 5 lần sai thì khoá 15 phút.
- 100 yêu cầu đăng nhập / 5 phút / IP; sau 5 lần sai mỗi lần thử chờ tới 30 giây (+ high-availability); trang Kubernetes ghi thêm 10 / tài khoản / 10 phút (+).
- Access token 15 phút, refresh 7 ngày, im 24 giờ thì hết phiên.
- SCIM: 1.200 yêu cầu/phút/provider, 30 lần sai xác thực/phút/IP. Tối đa 256 ánh xạ nhóm mỗi provider (Google 64).

**Kiểm toán và Evidence Pack**

- API trả tối đa 1.000 dòng; xuất mặc định 10.000, tối đa 100.000.
- Pack: kỳ ≤ 400 ngày; chạy một, chờ 5; hết giờ 30 phút; tệp ≤ 256 MB; giữ 20 bản, không quá 90 ngày. RAM khoảng 80 MiB + 100 KiB mỗi ngày của kỳ, đòi trống gấp đôi mới chạy.

**Đĩa**

- Theo trang: xét mỗi 60 giây; ≥ 80% xoá tới < 70%; 90% nguy cấp; 95% khẩn cấp; tối đa 5 ngày mỗi lần. Theo v2.0.27: tạm dừng nhận ở 92% (503 + `Retry-After`), chạy lại dưới 80%; sàn 7 ngày; dưới 7 ngày chứa thì không cho cài mới.
- Lưu giữ: ClickHouse 365 ngày; spool 90 ngày trên bản chuyển tại chỗ. Prevalence 90 ngày (1–365), cache 60 giây. Thông báo trong ứng dụng: đã đọc 30 ngày, mọi loại 90 ngày.

**Tìm kiếm**

| Thứ | Mặc định | Khoảng |
|---|---|---|
| Truy vấn tay cùng lúc, toàn hệ | 30 | 1–500 |
| Mỗi người | 10 | 1–50 |
| Hàng đợi / chờ tối đa | 100 / 300 giây | 10–1.000 / 10–600 giây |
| Thời gian: luật / tay / phân tích | 30 / 300 / 3.600 giây | cố định |
| RAM: luật / tay / phân tích | 5 / 20 / 50 GB | cố định, hạ theo RAM kho |
| Phần tử mỗi nhóm của `values()` | 100, **cắt im lặng** | tới 1.000.000 |
| Dòng `mvexpand` | 100.000 | 1.000–10.000.000 |
| Nhóm sau xử lý / dòng cache | 1.000.000 / 50.000 | |

**AI và agent**

- `| ai`: 100 dòng, tối đa 500. Săn tìm: mỗi truy vấn ≤ 200 dòng cho model, SQL ≤ 16 KiB. AI Judge: 250.000 token/ngày, chờ 60 giây (+). Một lượt săn 0,30–0,70 USD, trần mặc định khoảng 3,10 USD, đo với `glm-5.3` trên Workers AI (+).
- Săn tìm: charter ≤ 8.000 ký tự; runner online nếu báo trong 5 phút; phát hiện trùng trong 7 ngày (0–90) thì gộp.
- MCP investigator: hạn 60 giây cố định; `search` 100 dòng, `list_alerts` 50; cần Node ≥ 20.
- Agent Lane, mỗi nút: 60 giây, 100.000 dòng, 64 MiB, 2 truy vấn/token, bắt buộc lọc thời gian, quét ≤ 50 GiB; RAM ≤ ¼ nút cho cả làn; token ≤ 90 ngày, 1–10 token; hạn mức chuẩn 600 truy vấn/giờ.
- Rủi ro: ngưỡng 24 giờ > 500 hoặc 7 ngày > 1.000, nguội 240 phút.
- Độ hiếm: < 3 máy; gợi ý 2–3 (dưới 100 máy), 3–5 (tới 1.000), 5–10 (hơn).

## 3. Khi hỏng, và điều nano tự nhận

**Hành vi khi hỏng:** thiếu thông tin quyền (nguồn, nhóm SSO) thì ẩn hoặc từ chối; cấu hình mã hoá sai thì không khởi động; kho log chết thì kiểm toán quan trọng vẫn ở PostgreSQL và SIEM Health báo số tồn; AI chết thì phần tất định vẫn chạy; API khởi động lại giữa chừng thì gói bằng chứng thành `interrupted`; hết license thì gỡ quyền và thu token vẫn chạy.

**Tự nhận còn thiếu**

- Nhật ký kiểm toán **không** có chuỗi băm, không ký, không WORM; hết hạn cùng log. Gói bằng chứng không ký, chỉ có băm.
- Không tự kiểm đồng hồ lúc chạy, chỉ đo độ trễ nhận theo nguồn.
- Màn hình "Resource budgets" lưu được nhưng **không có tác dụng**: dịch vụ tìm dùng trần cố định.
- Bật mã hoá tệp tạm của DuckDB làm nó sập khi tràn ra đĩa, phải mã hoá ở tầng đĩa.
- MCP 0.1.16 vẫn dạy tên trường cũ (UDM); `health_check` sau cổng web trả về trang web, không phải sức khoẻ.
- Alertmanager đi kèm không tự gửi đi đâu; không theo dõi hạn chứng chỉ (+).

**Lỗi đã sửa đáng học**

- Agent Lane v2.0.23: tác vụ đồng bộ không nhận được cấu hình nên xoá quyền token sau khoảng một phút, trong khi UI vẫn báo còn hiệu lực. Bài học: mọi tiến trình đụng cùng trạng thái phải nhận cùng cấu hình, và UI đọc trạng thái thật.
- Kiểm toán bị ghi hai lần trên bản OCSF (sửa v2.0.23). Ô tìm kiểm toán từng chỉ lọc 50 dòng đang hiện (sửa v2.0.18). Bộ chọn quyền từng chỉ hiện 100 mã đầu nên "chọn hết" thiếu quyền (sửa v2.0.36).
- `deploy` parser sau khi sửa vẫn báo thành công nhưng đẩy bản cũ, vì chưa publish.
- pivt từng tự sửa cấu hình nhận log; từ v2.0.32 thành thẻ đề xuất.

## 4. Khác báo cáo cũ, và tài liệu tự mâu thuẫn

**Khác báo cáo cũ (22/12)**

| Điểm | Báo cáo cũ | Tài liệu |
|---|---|---|
| Khoá đăng nhập | Theo cặp (tài khoản, IP), để kẻ lạ không khoá được người thật | Trang quyền: 5 lần sai khoá **tài khoản** 15 phút. Trang HA: đếm từ mọi địa chỉ, làm chậm |
| Email thông báo | Có | Kênh email chưa có; chỉ SOAR gửi qua SMTP riêng |
| AI trong etch | Bản mở có, có khoá thì tự sửa mặc định dùng | Chỉ SR, tắt mặc định, có che mẫu |
| Agent, trợ lý | Trả phí, nên bỏ | pivt trả phí; **MCP và nanodac chạy trên bản mở** |
| Xoá khi đầy đĩa | Không tự xoá trừ khi bật (spool) | Bản ClickHouse **tự xoá mặc định** từ 80% |
| Phiên bản OCSF | 1.10.0 | Đa số trang ghi 1.9; kỹ năng agent và bản 2.6 ghi 1.10 |

**Tài liệu tự mâu thuẫn**

- Đăng xuất: trang SSO nói huỷ mọi phiên; v2.0.35 nói chỉ phiên hiện tại, có nút đăng xuất mọi nơi.
- Đĩa: trang disk-pressure ghi tạm dừng nhận tắt mặc định, chỉ ở 95%; v2.0.27 nói bật, ở 92%, có sàn. Trang còn nói bảng OCSF **không** nằm trong danh sách xoá, tức trên bản mặc định cơ chế không giải phóng được dữ liệu chính.
- Trang storage nói không có chỗ sửa lưu giữ trong UI; v2.0.27 nói có.
- Agent Lane: trang tả cấu hình bằng `.env` và nftables; v2.0.36 chuyển hết vào Settings.

## 5. Ý đáng lấy, và thứ không đáng làm

**Đáng lấy, theo thứ tự**

1. **MCP server mỏng, chỉ gọi REST bằng API key hẹp.** Đây là cách rẻ nhất để có "AI": không giữ khoá nhà cung cấp, không trả tiền model, agent chạy trên máy người dùng. Khởi đầu khoảng 12–15 công cụ: tìm, giải thích truy vấn, giá trị trường, nguồn, cảnh báo, luật, khớp luật, vụ việc nếu có. Ghi quyền cần và nhãn đọc / ghi / phá huỷ cho từng công cụ.
2. **Tệp luật + `siemctl validate | test | diff | sync`** với `--dry-run`, không xoá mồ côi, đòi `--force`. Nên khớp theo `id` cố định trong tệp, không theo tiêu đề như nano (đổi tên thành luật mới). Kiểm truy vấn cục bộ bằng chính parser Go, thứ nanodac phải hỏi máy chủ mới làm được.
3. **`ignore_when` / `suspicious_when` trong tệp luật:** ích cho người đọc cảnh báo dù không có AI.
4. **API key có danh sách quyền riêng, kẹp theo quyền hiện tại của chủ.** Tách quyền "thử luật" khỏi "tạo luật": ở nano key CI chỉ để kiểm vẫn phải có `detections:create`.
5. **Kiểm toán là log tìm được, việc quan trọng ghi PostgreSQL trước.** Thêm chuỗi băm là thứ nano tự nhận thiếu, rẻ, hợp mục tiêu độ bền.
6. **Quyền theo nguồn** kiểu sổ hạn chế, `manage` tách `view_all`, hỏng thì ẩn. Mọi đường đọc mới (SQL, MCP, `| ai`) phải đi qua nó; Agent Lane là ví dụ cho lỗ hổng cố ý.
7. **Đĩa đầy:** từ chối nhận kèm `Retry-After` trước, xoá chỉ khi người dùng bật và có sàn; báo dự kiến giờ đầy. Danh sách bảng được xoá phải có test để không bỏ sót bảng chính.
8. **Thông báo:** định tuyến theo mức và luật, gửi thử qua đường thật, nhật ký gửi, chống SSRF, khoá chống trùng.
9. **Sao lưu** mã hoá, ký, kiểm trước khi xoá bản cũ, nói rõ không gồm sự kiện. **Nhịp tim tự nạp** để phát hiện SIEM câm.
10. **Khi có AI trong máy chủ:** API kiểu OpenAI với base URL (Ollama, vLLM chạy ngay), tắt mặc định, chỉ đề xuất, dữ liệu bọc "không đáng tin", trần token mỗi ngày. Nên làm hơn nano: che thông tin cho **mọi** lời gọi ra ngoài và cho xem trước phần sắp gửi.
11. Thiết lập nào lưu được thì phải có tác dụng, và cắt bớt kết quả thì phải báo.

**Không đáng làm lúc này, một máy một người**

- SSO, SCIM, kho quyền 140 mã. Đủ: admin, analyst, read-only, khoảng 25–30 quyền, TOTP, API key. Giữ cột "nguồn gốc của tư cách nhóm" để thêm OIDC sau không phải đổi lược đồ.
- Evidence Pack, ánh xạ tuân thủ; chỉ lấy ý "khoảng hở thu log theo nguồn".
- SSE/CMEK/BYOK theo tenant; LUKS chỉ cần tài liệu.
- Agent Lane (cho SQL thẳng vào kho): công bảo vệ lớn hơn lợi; `search` qua MCP đủ.
- pivt, săn tìm bằng AI, AI Judge, đích đẩy PR của AI. Làm sau khi có MCP và tệp luật.

Dự án đang nhắm HA nên hai việc phải đúng từ đầu: tác vụ xoá phân vùng chỉ chạy ở một bản, và trần truy vấn tính cho cả cụm hay từng bản phải ghi rõ (nano: Agent Lane tính theo nút, trang search không nói).

## Tệp đã đọc

- **Đọc đủ (38):** mọi tệp `settings*.md` (21) và `agents*.md` (17).
- **Chỉ đọc đoạn cần:** các trang có dấu (+) ở trên, `soar`, `concepts__deployment-models`, `getting-started__` air-gapped, kubernetes, `releases__` v2-0-8, 23, 24, 25, 28, 33–36, 38, v2-6-0 tới 6-2.
- Báo cáo cũ: đọc mục 1 tới 4.4; mục 5 trở đi (mã Go hiện có) không đọc.
