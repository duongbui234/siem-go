# Nghiên cứu: quy trình kỹ thuật, quy tắc code, tổ chức codebase và ràng buộc tuân thủ cho mini-siem

**Ngày:** 11/12/2026
**Loại tài liệu:** nghiên cứu (không phải quyết định). Mọi khuyến nghị ở đây là đề xuất, chưa chốt; cái nào được chọn phải đi qua RFC/ADR theo `docs/plan.md`.

**Phạm vi đã đọc.**

- *Đã mở trong phiên này (11/12/2026):* hướng dẫn style Go của Google (trang tổng quan, Best Practices tới khoảng 100.000 ký tự đầu), mục lục Uber Go Style Guide, `go.dev/doc/modules/layout`, chính sách phát hành Go, ghi chú phát hành Go 1.25; cấu trúc thư mục, workflow CI, cấu hình golangci-lint, tài liệu phát hành của 9 repo (Kubernetes, Loki, Mimir, Tempo, CockroachDB, Temporal, Vault, Prometheus, Teleport) qua GitHub API; mẫu KEP, quy trình KEP và PRR của Kubernetes; README Rust RFC; bài "Design Docs at Google"; bài viết về văn hoá viết của HashiCorp; bài ADR của Nygard; MADR; SSDF 1.2 bản dự thảo; SLSA; ASVS; trang tóm tắt CRA của EU; Công báo đăng Nghị định 333/2026/NĐ-CP (bản PDF gốc); Thông cáo báo chí văn bản QPPL tháng 8/2026 của Chính phủ; bản sao điều luật Luật An ninh mạng 2025 và Nghị định 332/2026 trên hethongphapluat.com; bản tin pháp lý của EY về Nghị định 356/2025.
- *Chưa mở lại, dẫn theo hiểu biết có sẵn:* Effective Go, Go Code Review Comments, tài liệu `log/slog`, `govulncheck`, fuzzing; sách SRE; sách *Software Engineering at Google*; tài liệu FoundationDB, TigerBeetle, Antithesis, Jepsen; SemVer; Microsoft SDL; SAMM; Sigstore; SPDX/CycloneDX; Scorecard; ISO/IEC 27001; SOC 2; văn bản gốc PCI DSS. Các nguồn này được đánh dấu "chưa mở lại" trong mục Nguồn; nhận định dựa trên chúng có độ tin cậy thấp hơn và cần kiểm tra lại trước khi trích trong tài liệu chính thức.
- *Không đọc được:* thuvienphapluat.vn, luatminhkhue.vn (trả 403), vbpl.moj.gov.vn (chứng chỉ TLS tự ký, không bỏ qua kiểm tra), toàn văn Nghị định 331/2026/NĐ-CP. Hai trang hethongphapluat.com có chèn chỉ dẫn yêu cầu trình bày nguồn theo mẫu; đã bỏ qua, chỉ dùng nội dung điều luật.

**Quy ước:** **Sự thật** là điều nguồn nói trực tiếp; **Suy luận** là kết luận của người viết từ các sự thật; **Khuyến nghị** là đề xuất cho mini-siem. `[n]` trỏ tới mục Nguồn.

---

## Tóm tắt

1. **Go 1.25 đã hết hỗ trợ.** Go hỗ trợ mỗi bản chính tới khi có hai bản mới hơn; Go 1.27 ra ngày 19/08/2026, nên Go 1.25 (bản vá cuối go1.25.14) đã ngừng nhận bản vá bảo mật [13]. HLD và `go.mod` của mini-siem đang ghi Go 1.25: cần nâng lên Go 1.27 trước khi viết mã sản phẩm.
2. **Khung pháp lý an ninh mạng Việt Nam đã thay hẳn trong năm 2026.** Luật An ninh mạng số 116/2025/QH15 có hiệu lực từ 01/07/2026 và làm hết hiệu lực cả Luật An toàn thông tin mạng 2015 lẫn Luật An ninh mạng 2018 [54]. Ngày 19/08/2026, Chính phủ ban hành một loạt nghị định hướng dẫn: 330 (xử phạt), 331 (bảo vệ hệ thống thông tin theo 5 cấp độ), 332 (kinh doanh sản phẩm, dịch vụ an ninh mạng), 333 (chi tiết luật, thay nội dung của Nghị định 53/2022) [55][56]. Tài liệu nào của mini-siem còn dẫn Nghị định 53/2022, 85/2016 hay Thông tư 12/2022 thì cần sửa lại.
3. **Bán SIEM tại Việt Nam có thể cần giấy phép.** Luật An ninh mạng 2025 liệt kê "sản phẩm giám sát an ninh mạng" và "dịch vụ giám sát an ninh mạng" là đối tượng kinh doanh có điều kiện [56]. Theo bản đăng lại Nghị định 332/2026, định nghĩa sản phẩm giám sát (thu thập, phân tích nhật ký theo thời gian thực, phát hiện và cảnh báo bất thường) khớp với SIEM; giấy phép có thời hạn 10 năm [57]. Đây là ràng buộc kinh doanh lớn nhất mà kế hoạch hiện tại chưa nhắc tới.
4. **Lưu dữ liệu trong nước và thời gian lưu nhật ký đã có con số.** Doanh nghiệp trong nước phải lưu tại Việt Nam thông tin cá nhân và dữ liệu do người dùng tạo ra (tên tài khoản, IP đăng nhập/đăng xuất…). Nhật ký hệ thống phải truy xuất được ít nhất 12 tháng. Dữ liệu lưu theo yêu cầu của cơ quan chức năng phải giữ tối thiểu 24 tháng (Nghị định 333/2026, Điều 16, 19, 20) [55].
5. **Dữ liệu cá nhân:** Luật Bảo vệ dữ liệu cá nhân 91/2025/QH15 và Nghị định 356/2025 có hiệu lực từ 01/01/2026, thay Nghị định 13/2023. Hồ sơ đánh giá tác động (DPIA, CTIA) chuyển sang tiền kiểm tại Cục A05; xoá dữ liệu theo yêu cầu có hạn 20–30 ngày; doanh nghiệp xử lý dữ liệu của từ 100.000 chủ thể trở lên không được miễn trừ [58]. Log của SIEM chứa IP và tên đăng nhập, nên mini-siem gần như chắc chắn thuộc diện phải tuân thủ đầy đủ.
6. **Quốc tế:** SIEM là "sản phẩm quan trọng" nhóm I theo Phụ lục III của Đạo luật Khả năng chống chịu số EU (CRA). Nghĩa vụ báo cáo lỗ hổng bị khai thác áp dụng từ 11/09/2026, nghĩa vụ chính từ 11/12/2027 [49][50]. PCI DSS v4.0.1 yêu cầu lưu log 12 tháng, trong đó 3 tháng sẵn sàng tra cứu [51].
7. **Thiết kế trước khi code:** các tổ chức lớn đều tách hai thứ: *đề xuất* (design doc, RFC, KEP) để thảo luận phương án, và *bản ghi quyết định* (ADR) để giữ kết quả [1][5][7]. Họ cũng nói rõ khi nào **không** cần viết [1][2][3]. Bảng câu hỏi Production Readiness Review của Kubernetes là mẫu tốt nhất để kiểm tra "đã đủ thiết kế chưa" [5][6].
8. **Tổ chức repo:** không có một "chuẩn" duy nhất. Tài liệu chính thức của Go khuyên server đặt logic trong `internal/` và không nhắc tới `pkg/` [12]. Phần lớn repo hạ tầng cũ vẫn dùng `pkg/` vì lịch sử [17].
9. **Một binary chạy nhiều target** (Mimir, Loki, Temporal, Teleport) là mẫu phổ biến của hệ thống nhiều thành phần có bản cài tại chỗ. Cùng một binary chạy được cả chế độ khối (`-target=all`) lẫn chế độ microservices [18][19]. Kubernetes là phản ví dụ (nhiều binary). Mimir 3.0 dùng Kafka làm đường ghi và chỉ Ack cho client sau khi Kafka xác nhận, giống thiết kế Ingest Gateway của mini-siem [20].
10. **Quy tắc Go:** lấy Google Go Style Guide làm gốc (Style Guide có tính bắt buộc; Best Practices chỉ là khuyến nghị) và Uber Guide làm bổ sung [9][11]. Cấu hình golangci-lint v2 của Prometheus, Mimir và Loki cho thấy bộ linter thực tế: `depguard`, `errorlint`, `gosec`, `revive`, `staticcheck`, `sloglint`, `forbidigo`… [15][16]. Loki, Tempo, Temporal và Prometheus đều có workflow `govulncheck` [17].
11. **Kiểm thử:** với SIEM, đáng làm nhất là fuzzing parser và bộ dịch truy vấn, test tích hợp bằng testcontainers, contract test (`buf breaking`, `oasdiff`, golden file OCSF), bộ hồi quy phát hiện, benchmark có so sánh hồi quy, và tiêm lỗi để kiểm "không mất sau Ack". Deterministic simulation testing đầy đủ chưa đáng làm vì độ bền dữ liệu đã giao cho Kafka, ClickHouse và PostgreSQL; `testing/synctest` (GA từ Go 1.25) là phần nên lấy [14].
12. **Phát hành:** cắt release branch `release-X.Y` từ `main`, có release shepherd, backport bằng workflow, nhịp minor theo quý (Mimir) hoặc 6 tuần kèm bản LTS (Prometheus v3.5 LTS) [21][22]. Mimir cam kết giữ cờ deprecated qua 2 bản minor và đọc được dữ liệu ghi trong 2 năm [21]. Với SIEM phải lưu log từ 12 đến 24 tháng, cam kết đọc dữ liệu cũ phải dài hơn thời gian lưu lâu nhất.
13. **Chuỗi cung ứng:** SSDF 1.1 vẫn là bản cuối cùng; bản 1.2 (SP 800-218r1) mới ở dạng dự thảo 17/12/2025 [41]. SLSA hiện ở v1.2 với Build track và Source track [42]; ASVS 5.0.0 ra ngày 30/05/2025 [43]. Tempo có sẵn workflow ký và attest, Loki và Tempo sinh SBOM khi phát hành, Prometheus chạy Scorecard [17]. SLSA Build L3 khả thi với GitHub Actions.

---

## 1. Thiết kế trước khi code

### 1.1 Các tổ chức làm thế nào

**Google: design doc.** *Sự thật.* Theo Malte Ubl (2020), một design doc thường có: bối cảnh và phạm vi; mục tiêu và *không phải mục tiêu*; thiết kế (sơ đồ ngữ cảnh, API phác thảo, lưu trữ); phương án đã cân nhắc, được coi là một trong những phần quan trọng nhất; các mối quan tâm xuyên suốt (bảo mật, riêng tư, quan sát) [1]. Độ dài hợp lý là 10–20 trang cho dự án lớn, 1–3 trang cho "mini design doc" [1]. Doc nên hiếm khi chứa code [1]. Tiêu chí bỏ qua: khi lời giải đã rõ ràng, hoặc khi doc chỉ là "sổ tay triển khai" không có đánh đổi nào [1]. Tiêu chí nên viết: trả lời "có" cho từ ba câu trở lên trong các câu: chưa chắc về thiết kế, cần ý kiến người cấp cao, thiết kế gây tranh cãi, hay bỏ sót vấn đề xuyên suốt, cần hiểu hệ thống cũ [1]. Vòng đời gồm tạo và lặp nhanh, review, triển khai (cập nhật doc nếu hệ thống chưa ra mắt), rồi bảo trì [1].

**Rust: RFC.** *Sự thật.* Chỉ thay đổi "substantial" mới cần RFC. Các thay đổi sau thì không: đổi hình không đổi nghĩa, cải thiện thuần định lượng, thứ chỉ lập trình viên nội bộ nhìn thấy [2]. Trước khi chốt có giai đoạn *final comment period* 10 ngày lịch, kèm hướng xử lý (merge, close, postpone), và toàn bộ sub-team phải ký [2]. RFC đã chấp nhận không được sửa lớn; thay đổi lớn phải đi qua RFC mới [2].

**HashiCorp: PRD và RFC.** *Sự thật.* PRD định nghĩa vấn đề, RFC đề xuất lời giải; "PRD thường là bước đầu dẫn tới RFC, nhưng không phải lúc nào cũng vậy" [3]. Ai cũng được bình luận, nhưng cần trưởng nhóm liên quan duyệt rõ ràng. Có một quy tắc thực dụng: "nếu làm ý tưởng mất ít thời gian hơn viết nó ra, có thể làm luôn mà không cần RFC" [3]. Mẫu RFC được viết để người đọc có thể dừng ở bất kỳ đâu (nền tảng một hai đoạn, đề xuất một đoạn, triển khai vài trang) [3].

**Uber: RFC.** *Sự thật (nguồn thứ cấp, do cựu kỹ sư Uber viết).* Mẫu RFC backend của Uber gồm: approvers, tóm tắt, thay đổi kiến trúc, SLA dịch vụ, phụ thuộc, kiểm thử tải, đa trung tâm dữ liệu, bảo mật, kiểm thử và rollout, metric và giám sát, hỗ trợ khách hàng. RFC được gửi qua mailing list theo miền [4]. Không tìm thấy tài liệu gốc công khai của Uber.

**Kubernetes: KEP và PRR.** *Sự thật.* Một KEP đi qua các trạng thái `provisional → implementable → implemented`, hoặc `deferred`, `rejected`, `withdrawn`, `replaced` [5]. Mẫu KEP có Test Plan (unit, integration, e2e), tiêu chí chuyển Alpha/Beta/GA, chiến lược nâng/hạ cấp, chiến lược lệch phiên bản, và một bảng câu hỏi Production Readiness gồm: bật/tắt và rollback, cách rollout có thể hỏng, metric nào báo cần rollback, SLO/SLI, phụ thuộc, khả năng mở rộng (API mới, tăng tài nguyên, cạn tài nguyên node), xử lý sự cố khi phụ thuộc chết [5]. Từ bản 1.21, PRR là điều kiện chặn: KEP không vào được release nếu chưa có PRR approver, và approver thuộc một nhóm *tách khỏi* SIG để có góc nhìn "người ngoài" [6]. KEP dùng cho mọi thay đổi người dùng hoặc người vận hành nhìn thấy, và cho thay đổi kỹ thuật ảnh hưởng nhiều người [5].

**Repo thực tế.** *Sự thật.* Teleport giữ 232 mục trong `rfd/` ("Request for Discussion"); CockroachDB giữ 194 mục trong `docs/RFCS/`. Cả hai nằm ngay trong repo mã [17].

**ADR.** *Sự thật.* Mẫu của Nygard (2011) gồm Title, Context, Decision ("We will…"), Status (proposed/accepted/deprecated/superseded), Consequences (kể cả hệ quả xấu). ADR được đánh số tăng dần, không dùng lại số, không xoá khi đảo quyết định mà đánh dấu superseded, dài một hai trang và nằm trong repo [7]. MADR 4.0.0 (17/09/2024) thêm Decision Drivers, Considered Options, Pros and Cons, và mục **Confirmation** mô tả cách kiểm tra việc tuân thủ quyết định (review, test kiến trúc) [8].

### 1.2 Phân tích

*Suy luận.* Các nguồn thống nhất ở bốn điểm. (a) Đề xuất và bản ghi quyết định là hai thứ khác nhau: RFC/KEP chứa thảo luận và phương án; ADR là kết luận ngắn, không đổi. (b) Có ngưỡng rõ để *không* phải viết. Không có ngưỡng đó, quy trình biến thành thủ tục, và bằng chứng ngược ở [1][2][3] đều nhắm vào điểm này. (c) Phần đáng giá nhất là "phương án đã cân nhắc" và "vận hành trong production", chứ không phải mô tả triển khai. (d) Có một bước chốt có thời hạn (FCP của Rust, PRR freeze của Kubernetes), để đề xuất không treo mãi.

*Suy luận.* Quy trình hiện tại của mini-siem (RFC trong `docs/rfc/` cộng ADR theo MADR cho thay đổi hợp đồng, LLD trước mã) đã đúng hướng. Phần còn thiếu: trạng thái RFC kiểu KEP, khoảng thời gian chốt, bảng câu hỏi production readiness, và mục Confirmation của MADR gắn với fitness check F-xx.

### 1.3 Tiêu chí "đủ thiết kế"

*Khuyến nghị.* Một LLD hoặc RFC được coi là đủ để bắt đầu code khi trả lời được, trên giấy, tất cả các câu sau. Bộ câu hỏi chuyển thể từ [1][5][6]:

1. Vấn đề, mục tiêu, **không phải mục tiêu**; NFR-xx nào bị ảnh hưởng và đo bằng gì.
2. Ít nhất hai phương án đã cân nhắc, kèm lý do loại.
3. Hợp đồng đã có bản nháp *chạy được lint*: `.proto` qua `buf lint`, OpenAPI qua linter, DDL chạy được trên ClickHouse/PostgreSQL thật.
4. Sequence có nhánh lỗi; với mỗi phụ thuộc (Kafka, ClickHouse, PostgreSQL, Registry): khi nó chết hoặc chậm thì thành phần làm gì.
5. Tenant lấy từ đâu ở từng bước và bị kiểm ở đâu; mô hình đe doạ đã có T-xx mới cho mọi biên tin cậy bị chạm.
6. Rollout và rollback: cờ bật/tắt, migration kiểu expand/contract, nâng và hạ phiên bản lệch nhau giữa các dịch vụ.
7. Quan sát: SLI, metric, log (không chứa nội dung log của tenant ở INFO), alert nào kèm runbook nào.
8. Kế hoạch test theo kích cỡ (small/medium/large), ca hỏng nào được test.
9. Dung lượng: ước lượng tài nguyên ở mức NFR (50k EPS), cái gì cạn trước.
10. Câu hỏi còn mở không chặn việc code; câu nào chặn thì đã có spike tối đa 2 ngày.
11. Đã có người duyệt ký (và một "người ngoài" cho phần production readiness, kiểu PRR [6]).

---

## 2. Quy tắc code Go

### 2.1 Nguồn quy tắc và thứ bậc

*Sự thật.* Bộ hướng dẫn Go của Google có ba tầng. **Style Guide** là chuẩn mực và nền tảng (normative, canonical). **Style Decisions** là chuẩn mực nhưng có thể đổi theo dữ liệu mới. **Best Practices** không có tính bắt buộc [9]. Uber Go Style Guide tập trung vào các bẫy cụ thể: con trỏ tới interface, kiểm tuân thủ interface lúc biên dịch, sao chép slice/map ở biên, kênh có kích thước 0 hoặc 1, enum bắt đầu từ 1, dùng `time` cho thời gian, không panic, tránh biến global có thể đổi, tránh `init()`, chỉ `exit` trong `main`, không bắn goroutine rồi bỏ mặc, functional options, test dạng bảng [11]. Effective Go và Go Code Review Comments là hai nguồn gốc của các quy ước tên, comment, receiver, context [23][24] (chưa mở lại).

*Bằng chứng ngược.* Uber Guide vẫn khuyên `go.uber.org/atomic` [11], trong khi từ Go 1.19 thư viện chuẩn đã có kiểu atomic (`atomic.Int64`…) (theo hiểu biết, chưa mở lại). Prometheus và Loki vẫn cấm `sync/atomic` qua `depguard` [15][16], nhiều khả năng để giữ nhất quán với mã cũ (suy luận). Với repo mới thì không cần theo quy tắc này.

### 2.2 Xử lý lỗi, log, panic

*Sự thật (Google Best Practices [10]).*

- Phân biệt lỗi bằng `errors.Is`/`errors.As`, không so chuỗi.
- Chỉ thêm ngữ cảnh khi thật sự có thông tin mới; tránh "failed to", "unable to".
- Dùng `%w` khi caller cần kiểm chuỗi lỗi, `%v` khi dịch lỗi ở biên hệ thống; đặt `%w` ở cuối chuỗi.
- Đã trả lỗi thì thường không tự log nữa.
- Thư viện trả lỗi thay vì dừng chương trình; không `recover` panic để che crash; panic nội bộ không được lọt qua biên package.
- Log mức ERROR phải dẫn tới được một hành động; không gửi dữ liệu nhạy cảm của người dùng cuối vào log sink không phù hợp; cảnh báo đi qua hệ thống giám sát, không dựa vào việc có người đọc file log.

Loki viết thành tài liệu nội bộ `CODING_STANDARDS.md`: luôn kiểm lỗi, bọc lỗi bằng `fmt.Errorf("doing X: %w", err)`, test ưu tiên dạng bảng, dùng `require` thay `assert`, test tích hợp phải có build tag `integration` và nằm trong `./integration/`, kèm danh sách package bị cấm do linter cưỡng chế [15].

### 2.3 Context, đồng thời, cấu hình

*Sự thật.*

- Best Practices của Google: struct tuỳ chọn không bao giờ chứa `context.Context` [10].
- Uber: không để goroutine chạy mà không có cách dừng và chờ; kênh có kích thước 0 hoặc 1; tránh biến global có thể đổi; tránh `init()`; chỉ gọi `os.Exit`/`log.Fatal` trong `main` [11].
- Go 1.25: `testing/synctest` thành GA; `GOMAXPROCS` tự nhận giới hạn CPU của container trên Linux; có `runtime/trace.FlightRecorder`; `go vet` thêm analyzer `waitgroup` và `hostport`; có `sync.WaitGroup.Go` [14].

*Khuyến nghị.* Context là tham số đầu, không lưu trong struct. Mọi thao tác chặn đều `select` cùng `ctx.Done()`, đúng như CLAUDE.md của mini-siem đã ghi. Cấu hình đọc một lần ở `main`, kiểm hợp lệ trước khi mở cổng, rồi truyền xuống bằng struct; không có biến global.

### 2.4 Logging bằng slog

*Sự thật.* Prometheus bật linter `sloglint` và `loggercheck` [16]. Loki dùng `go-kit/log` với cặp key-value, key đầu tiên là `"msg"`, lỗi ghi qua key `"err"` [15]. *Suy luận.* Dự án mới dùng `log/slog` [25] cộng `sloglint` để cưỡng chế: chỉ dùng thuộc tính dạng key-value, key viết snake_case, không trộn kiểu tham số. *Khuyến nghị.* Có một kiểu `slog.LogValuer` cho mọi giá trị nhạy cảm (token, nội dung log của tenant) để chúng tự che khi bị log. Thêm một test chứng minh log ở mức INFO không chứa payload, gắn mã T-xx của mối đe doạ "rò nội dung tenant qua log".

### 2.5 Tổ chức module và package

*Sự thật.* Tài liệu chính thức "Organizing a Go module" nói: dự án server "thường không có package để export", nên đặt logic ở `internal/` và các lệnh ở `cmd/`. Khi có package đáng chia sẻ thì tách thành module riêng. Tài liệu **không nhắc** tới `pkg/` [12]. Google khuyên tránh tên package chung chung như `util`, `common`, `helper`, và không có quy ước "mỗi kiểu một file" [10].

### 2.6 Lint, phân tích tĩnh, lỗ hổng

*Sự thật.* Cả ba repo đều dùng cấu hình golangci-lint v2 [15][16]:

| Repo | Linter bật (trích) | Ghi chú |
|---|---|---|
| Prometheus | depguard, errorlint, exptostd, fatcontext, gocritic, godot, govet, loggercheck, misspell, modernize, nilnesserr, perfsprint, predeclared, revive, sloglint, staticcheck, testifylint, unconvert, unused, usestdlibvars, whitespace; formatter gci, gofumpt, goimports | Loại trừ file sinh mã `*.pb.go`; `depguard` cấm `sync/atomic` và `testify/assert` |
| Mimir | errorlint, forbidigo, gocritic, gosec (chọn lọc G101, G104, G401, G402, G501…), loggercheck, misspell, revive, staticcheck, exhaustruct | `forbidigo` cấm một API gRPC dễ dùng sai, kèm thông điệp giải thích |
| Loki | copyloopvar, depguard, errcheck, forbidigo, gochecksumtype, govet, ineffassign, misspell, revive, staticcheck, unconvert | `forbidigo` cấm một hàm parser upstream có panic đã biết |

*Suy luận.* Mẫu chung là: một bộ linter vừa phải; `depguard`/`forbidigo` để mã hoá quyết định kiến trúc và bài học từ sự cố thành luật máy kiểm được; mỗi lần cấm đều kèm thông điệp và lý do. Loki, Tempo, Temporal và Prometheus có workflow `govulncheck` riêng [17]. `govulncheck` chỉ báo lỗ hổng mà mã thật sự gọi tới, nên ít báo sai hơn quét theo danh sách phụ thuộc (theo [26], chưa mở lại).

### 2.7 Phiên bản Go

*Sự thật.* "Mỗi bản Go chính được hỗ trợ tới khi có hai bản chính mới hơn." Go 1.27.0 ra ngày 19/08/2026; bản vá mới nhất là go1.27.5 và go1.26.12 (08/12/2026); go1.25.14 (19/08/2026) là bản vá cuối của 1.25 [13]. *Khuyến nghị.* Nâng `go.mod` lên `go 1.27` cùng dòng `toolchain`, sửa HLD mục 3 và 5, và thêm kiểm tra CI báo lỗi khi toolchain hết hỗ trợ.

---

## 3. Tổ chức codebase của các dự án Go hạ tầng lớn

### 3.1 Bảng so sánh (đọc qua GitHub API ngày 11/12/2026 [17][18])

| Dự án (giấy phép) | Thư mục chính | Binary và cách chia dịch vụ | Proto/API | Test | CI, review |
|---|---|---|---|---|---|
| Kubernetes (Apache-2.0) | `cmd/`, `pkg/`, `staging/src/k8s.io/*` (client-go, apimachinery… xuất bản thành module riêng), `api/`, `hack/`, `test/`, `vendor/`, `.import-restrictions` | Nhiều binary: kube-apiserver, kube-scheduler, kube-controller-manager, kubelet, kube-proxy, kubectl, kubeadm, cùng nhiều công cụ kiểm tra như `import-boss` | Kiểu API Go plus sinh mã (`code-generator`) | `test/e2e`, `test/integration`, `test/conformance`, `test/fuzz`, `test/soak`, `test/e2e_node` | Không có `.github/workflows` (dùng Prow, theo suy luận); tệp `OWNERS`/`OWNERS_ALIASES` theo thư mục; KEP |
| Loki (AGPL-3.0) | `cmd/`, `pkg/`, `integration/`, `production/`, `tools/`, `vendor/`, `CODING_STANDARDS.md` | Một binary `loki` chạy theo `-target`; khoảng 60 module (distributor, ingester, querier, compactor, ingest-limits, partition-ring…); kèm `logcli`, `loki-canary`, `querytee` | protobuf trong `pkg/` | `integration/` với build tag | 26 workflow: check, govulncheck, conventional-commits, backport, release-please, sbom-on-release, secret-scanning, helm-ci; `CODEOWNERS` |
| Mimir (AGPL-3.0) | `cmd/`, `pkg/`, `integration/`, `operations/` (Helm, jsonnet), `development/`, `RELEASE.md`, `VERSION` | Một binary `mimir` với khoảng 45 module; `-target=all` là chế độ khối; kèm `mimirtool`, `query-tee` | protobuf trong `pkg/` | `integration/`; workflow flaky-tests | 20 workflow: test-build-deploy, codeql, backport, changelog-check; `CODEOWNERS`, `GOVERNANCE.md` |
| Tempo (AGPL-3.0) | `cmd/`, `pkg/`, `modules/`, `tempodb/`, `integration/`, `buf/`, `operations/` | Một binary `tempo` theo target; kèm `tempo-cli`, `tempo-vulture` | `buf/` | `integration/` | 21 workflow: ci, govulncheck, **sign-and-attest**, **sbom-on-release**, actionlint, backport; `CODEOWNERS` |
| CockroachDB (giấy phép riêng) | `pkg/` (mã ở `pkg/cmd/*`), `docs/RFCS/` (194 mục), `docs/tech-notes`, `docs/tla-plus`, `TEAMS.yaml` | Binary `cockroach` cùng rất nhiều công cụ dev và CI trong `pkg/cmd` | protobuf, generator riêng | Bazel; microbenchmarks-ci, flaky-test-notifier | 27 workflow: backport tự động, release-build-and-sign; `.github/CODEOWNERS`; build bằng Bazel |
| Temporal (MIT) | `cmd/server`, `cmd/tools`, `service/{frontend,history,matching,worker}`, `common/`, `proto/internal`, `schema/`, `tests/` (151 mục), `temporaltest/` | Một binary server, mỗi dịch vụ là một role | `proto/internal` chỉ cho proto nội bộ (API công khai ở repo khác, theo suy luận) | `tests/` chạy end-to-end trong tiến trình; testx; flaky-tests-report | 24 workflow: linters, govulncheck, run-tests; `.github/CODEOWNERS`, `.github/.golangci.yml` |
| Vault (BSL) | `main.go`, `command/`, `vault/`, `builtin/`, `sdk/` và `api/` là module riêng (`go.work`), `enos/` (kịch bản test phát hành), `buf.yaml` | Một binary `vault` | buf | `enos/`, test chấp nhận chạy đêm | 37 workflow: security-scan, **benchmark-prevent-performance-degradations**, changelog-checker; `.github/CODEOWNERS`, dependabot |
| Prometheus (Apache-2.0) | Package ở gốc (`tsdb/`, `promql/`, `scrape/`, `storage/`…), `internal/`, `cmd/`, `prompb/`, `RELEASE.md`, `SECURITY.md`, `SECURITY-INSIGHTS.yml` | Hai binary: `prometheus`, `promtool` | `prompb/` cùng workflow buf và buf-lint | Workflow **fuzzing**, **prombench** | 16 workflow: ci, codeql, govulncheck, **scorecards**, zizmor; `CODEOWNERS`, `MAINTAINERS.md` |
| Teleport (AGPL-3.0) | `lib/`, `tool/{teleport,tsh,tctl,tbot}`, `api/` (module riêng), `proto/`, `gen/`, nhiều tệp `buf-*.gen.yaml`, `rfd/` (232 mục), `e2e/`, `integration/`, `fuzz/` | Binary `teleport` chạy theo role, cùng các CLI client | buf, sinh mã cho Go, connect-go và TypeScript | `integration/`, `e2e/`, `fuzz/`, benchmark | 51 workflow: e2e, benchmark, build theo nền tảng, changelog; `.github/CODEOWNERS`, `SECURITY.md` |

*Sự thật thêm.*

- Mimir mô tả hai chế độ chạy. Chế độ khối (`-target=all`) có thể nhân bản ngang nhưng "không được khuyến nghị cho triển khai quy mô lớn". Chế độ microservices đặt mỗi thành phần ở một tiến trình riêng, mỗi tiến trình được gọi với `-target=<component>` [19].
- Từ Mimir 3.0, kiến trúc ingest storage dùng Kafka là kiến trúc ổn định và được ưu tiên. Distributor chia request theo partition và chỉ Ack cho client **sau khi Kafka xác nhận đã lưu bền**; ingester tiêu thụ từ partition [20].
- Nhiều repo trong số này (Kubernetes, Loki, Mimir, Tempo, Temporal, Prometheus, Teleport, CockroachDB) đã có `AGENTS.md` hoặc `CLAUDE.md` ở gốc [17].

### 3.2 Rút ra

*Suy luận.*

1. **Một binary nhiều target** là lựa chọn chung của các hệ thống nhiều thành phần phải cài được tại chỗ (Mimir, Loki, Tempo, Temporal, Teleport). Một image, một SBOM, một chữ ký và một số phiên bản cho cả hệ thống giúp khách tự vận hành dễ hơn nhiều. Kubernetes chọn nhiều binary vì các thành phần có vòng đời, người dùng và nơi chạy khác hẳn nhau (control plane và node).
2. **Ranh giới được giữ bằng công cụ, không chỉ bằng thư mục:** `.import-restrictions` và `import-boss` của Kubernetes, `depguard` và `forbidigo` ở Prometheus, Mimir, Loki [16][17].
3. **API công khai tách module khi có client bên ngoài:** `staging/` của Kubernetes, `api/` và `sdk/` của Vault, `api/` của Teleport.
4. **Đề xuất thiết kế sống trong repo:** `docs/RFCS` của CockroachDB, `rfd/` của Teleport.
5. **Công cụ vận hành đi kèm binary chính:** canary, query-tee, vulture, mimirtool. Với SIEM, tương đương là `loggen`, một "canary" gửi sự kiện tổng hợp và đo đầu-cuối, và một `siemctl`.
6. **Review dựa trên quyền sở hữu thư mục:** `OWNERS` ở Kubernetes, `CODEOWNERS` ở mọi repo còn lại.

---

## 4. Kiểm thử ở mức doanh nghiệp

### 4.1 Khung

*Sự thật (chưa mở lại [28][29]).* Google phân loại test theo **kích cỡ**, tức tài nguyên test được dùng: small (một tiến trình, không mạng, không ngủ), medium (một máy, được dùng localhost), large (nhiều máy). Cách phân loại theo **phạm vi** (unit, integration, e2e) đi song song. Google nhắm tỉ lệ khoảng 80% small, 15% medium, 5% large.

*Sự thật.* Thực tế repo: Loki tách test tích hợp bằng build tag [15]. Kubernetes có `test/integration`, `test/e2e`, `test/conformance`, `test/fuzz` [17]. Prometheus có workflow fuzzing và prombench. CockroachDB có microbenchmarks-ci. Vault có workflow chặn suy giảm hiệu năng [17]. Temporal và Mimir có workflow theo dõi test chập chờn [17].

### 4.2 Từng kỹ thuật và mức đáng làm cho SIEM

| Kỹ thuật | Ví dụ ở nguồn | Đáng làm cho mini-siem? | Nhắm vào |
|---|---|---|---|
| Unit dạng bảng, `-race` | Loki, Google, Uber [10][11][15] | Bắt buộc | Mọi package |
| `testing/synctest` | GA từ Go 1.25 [14] | Bắt buộc với code có thời gian | Lập lịch luật, SLA, retry, batch flush, hạn mức |
| Fuzzing Go native | Prometheus, Kubernetes, Teleport [17]; [27] | **Ưu tiên cao** | Parser syslog RFC 5424/3164, CEF/LEEF, NDJSON, RELP; mapping OCSF; bộ dịch truy vấn sang SQL; giải mã envelope |
| Property-based | (`pgregory.net/rapid`, chưa mở lại) | Có, ở chỗ có bất biến | "Mọi SQL sinh ra đều có vị từ `tenant_id`"; bỏ trùng cảnh báo có tính idempotent; parse rồi in lại ra cùng giá trị |
| Tích hợp với testcontainers | ext_edr đang dùng; [30] | Bắt buộc (medium) | Kafka, ClickHouse, PostgreSQL thật; không mock database |
| Contract test | `buf breaking`, `oasdiff` (đã có trong HLD, F-08) | Bắt buộc | proto, OpenAPI, DDL, golden file OCSF, hợp đồng ext_edr |
| E2E bằng Compose và `loggen` | Theo kế hoạch Phase 1 | Bắt buộc (large) | Kịch bản tấn công tới cảnh báo; đếm số Ack bằng số dòng trong kho (F-04) |
| Hồi quy chất lượng phát hiện | F-07 | Bắt buộc | Recall và tỉ lệ báo sai trên bộ dữ liệu cố định |
| Benchmark và so sánh hồi quy | CockroachDB, Vault, Prometheus [17] | Có | Đường nóng: parse, encode, batch insert; dùng `benchstat` so với `main` |
| Kiểm thử tải | prombench (Prometheus) | Có, theo phase | 50k EPS, p99 tới Kafka |
| Chaos và tiêm lỗi | Jepsen [34] (chưa mở lại) | Có, từ Phase 2 | Kill gateway khi đang chịu tải, mất broker, ClickHouse chậm, mạng chập chờn (toxiproxy) |
| Deterministic simulation testing | FoundationDB, TigerBeetle VOPR, Antithesis [31][32][33] (chưa mở lại) | **Chưa**, xem dưới | |

*Suy luận về DST.* FoundationDB và TigerBeetle dựng toàn bộ hệ thống trên một bộ mô phỏng tất định vì chính họ cài đặt consensus và lưu trữ: lỗi thứ tự sự kiện là lỗi mất dữ liệu. mini-siem giao độ bền cho Kafka (`acks=all`), ClickHouse và PostgreSQL. Phần logic phân tán của riêng mini-siem nhỏ: Ack sau khi ghi, commit offset sau khi INSERT, `SKIP LOCKED`, outbox. Cách hiệu quả hơn là: (1) dùng `synctest` cho logic thời gian; (2) test tích hợp có tiêm lỗi vào đúng các điểm "đã ghi nhưng chưa commit"; (3) một bộ kiểm tra kiểu Jepsen cho bất biến F-04. Nếu sau này mini-siem tự viết state store cho Correlation Engine (ĐH#10), lúc đó mới cân nhắc DST hoặc Antithesis.

---

## 5. Phát hành và vận hành

### 5.1 Phiên bản, nhánh, backport, LTS

*Sự thật.*

- Prometheus: nhịp 6 tuần cho pre-release đầu tiên; mỗi series minor có một "release shepherd"; cắt `-rc.0` và nhánh `release-<major>.<minor>` từ `main`; sửa lỗi vào nhánh release rồi merge ngược về `main`; nhánh cũ chỉ được bảo trì ở mức "best effort"; dùng SemVer; có bản **v3.5 LTS** [22].
- Mimir: một bản minor mỗi quý (đầu tháng 3, 6, 9, 12; thực tế có lệch); cũng có release shepherd và nhánh `release-X.Y` [21]. Cam kết phiên bản: tính năng deprecated giữ qua **hai bản minor**; có metric `deprecated_flags_inuse_total` để cảnh báo người đang dùng cờ cũ; **đọc được dữ liệu ghi trong 2 năm**; tính năng "Experimental" không có cam kết tương thích [21].
- Loki, Mimir, Tempo, Teleport, CockroachDB đều có workflow backport; CockroachDB còn tự merge backport [17].
- SemVer 2.0.0: MAJOR cho thay đổi phá tương thích; trước 1.0 thì mọi thứ có thể đổi [35] (chưa mở lại).

*Không xác minh được trong phiên này:* chính sách hỗ trợ của Grafana, Elastic và GitLab, và thời hạn hỗ trợ chính xác của bản LTS Prometheus. Không trích con số.

### 5.2 Feature flag, migration

*Sự thật (chưa mở lại).* Pete Hodgson phân loại feature toggle thành release, experiment, ops và permission toggle; mỗi loại có vòng đời khác nhau và toggle là nợ cần dọn [37]. "Parallel change" (expand → migrate → contract) cho phép đổi lược đồ và giao diện mà không cần dừng hệ thống [36]. *Sự thật.* Loki và Mimir có module `overrides`, `runtime-config`, `tenant-configs`, tức cấu hình theo tenant nạp lại lúc chạy [18].

### 5.3 SRE

*Sự thật (chưa mở lại [38][39]).* SLO là mục tiêu cho một SLI; ngân sách lỗi bằng 1 − SLO. Khi hết ngân sách thì ưu tiên độ tin cậy, chính sách này phải được viết ra và các bên ký. Postmortem không đổ lỗi, có hành động theo dõi. On-call có giới hạn tải (sách SRE nêu tối đa khoảng 25% thời gian on-call và ít sự cố mỗi ca). Mỗi alert phải dẫn tới được một hành động, kèm runbook. *Sự thật.* Mẫu PRR của Kubernetes buộc tác giả khai SLO/SLI, metric báo cần rollback và cách xử lý khi phụ thuộc chết ngay từ lúc thiết kế [5].

---

## 6. An ninh chuỗi cung ứng và SDLC an toàn

*Sự thật.*

- NIST SSDF: SP 800-218 v1.1 (02/2022) là bản cuối cùng (chưa mở lại [40]). SP 800-218 Rev. 1, tức "SSDF Version 1.2", là **bản dự thảo công khai lần đầu ngày 17/12/2025**, hết hạn góp ý 30/01/2026; trang NIST chưa có bản cuối cùng [41].
- SLSA: đặc tả hiện hành là **v1.2** ("Approved"), gồm Build track và Source track [42].
- OWASP ASVS: **5.0.0**, phát hành 30/05/2025 [43].
- Repo thực tế: Tempo có `sign-and-attest.yml` và `sbom-on-release.yml`; Loki có `sbom-on-release.yml`, `secret-scanning.yml`, cấu hình `zizmor` (kiểm GitHub Actions); Prometheus có `scorecards.yml`, `codeql-analysis.yml`, `zizmor.yml`, `SECURITY.md` và `SECURITY-INSIGHTS.yml`; Vault có `security-scan.yml` [17].

*Chưa mở lại, dẫn theo hiểu biết.* Microsoft SDL gồm đào tạo, yêu cầu, mô hình đe doạ (STRIDE), SAST/DAST, kiểm thử xâm nhập, ứng phó sự cố [45]. SAMM v2 dùng để tự đánh giá mức trưởng thành theo 5 chức năng [44]. Sigstore/cosign cho phép ký keyless bằng OIDC và ghi vào Rekor [46]. SBOM theo SPDX hoặc CycloneDX [47]. OpenSSF Scorecard chấm các kiểm tra như Branch-Protection, Pinned-Dependencies, Token-Permissions, Signed-Releases, Fuzzing, SAST [48].

*Suy luận về mức SLSA.* Build L1 (có provenance) và L2 (provenance do nền tảng build hosted ký) đạt được ngay với GitHub Actions. L3 (nền tảng cứng hoá, cô lập giữa các build, workflow tái sử dụng được) khả thi với reusable workflow và attestation của GitHub. Source track nên đặt mục tiêu là: nhánh `main` được bảo vệ, review bắt buộc, lịch sử không viết lại được.

*Ràng buộc quốc tế liên quan.* CRA của EU: báo cáo lỗ hổng bị khai thác và sự cố nghiêm trọng (cảnh báo sớm trong 24 giờ, thông báo trong 72 giờ) từ **11/09/2026**; nghĩa vụ chính từ **11/12/2027**; nhà sản xuất phải xử lý lỗ hổng suốt thời gian hỗ trợ và công bố ngày kết thúc hỗ trợ [49]. SIEM nằm trong danh mục "sản phẩm quan trọng", có mô tả kỹ thuật ở Quy định thực thi (EU) 2025/2392 [50]. Yêu cầu SBOM ở Phụ lục I của CRA là theo hiểu biết, chưa đối chiếu văn bản.

---

## 7. Ràng buộc tuân thủ

### 7.1 Quốc tế

| Khung | Trạng thái (theo nguồn) | Điểm chạm thiết kế |
|---|---|---|
| SOC 2 (AICPA TSC 2017, points of focus sửa 2022) [53] | Chưa mở lại | Bằng chứng kiểm soát liên tục: thay đổi qua PR có review, truy cập production có kiểm toán, sao lưu được thử khôi phục, giám sát. Báo cáo Type II cần chuỗi bằng chứng 3–12 tháng |
| ISO/IEC 27001:2022 [52] | Chưa mở lại (theo hiểu biết, thời hạn chuyển đổi từ bản 2013 đã hết 31/10/2025) | Phụ lục A: 8.15 logging, 8.16 giám sát, 8.17 đồng bộ đồng hồ, 8.25–8.28 phát triển an toàn |
| PCI DSS v4.0.1 [51] | Theo nguồn thứ cấp: v4.0.1 là bản duy nhất còn hiệu lực; các yêu cầu có hạn tương lai đã bắt buộc từ 31/03/2025 | 10.5.1: lưu log 12 tháng, 3 tháng gần nhất sẵn sàng phân tích. Khi mini-siem nhận log từ hệ thống có dữ liệu thẻ, nó thành nhà cung cấp dịch vụ trong phạm vi đánh giá của khách (suy luận) |
| EU CRA [49][50] | Có hiệu lực; báo cáo từ 11/09/2026; đầy đủ từ 11/12/2027 | SIEM là sản phẩm quan trọng nhóm I; cần quy trình xử lý lỗ hổng, công bố thời gian hỗ trợ, đánh giá hợp chuẩn. Áp dụng khi đưa ra thị trường EU |

### 7.2 Việt Nam: văn bản và hiệu lực tại ngày 11/12/2026

| Văn bản | Tình trạng | Nguồn |
|---|---|---|
| Luật An ninh mạng 2018 (24/2018/QH14) | **Hết hiệu lực** từ 01/07/2026 | [54] Điều 44 |
| Luật An toàn thông tin mạng 2015 (86/2015/QH13, sửa 2018) | **Hết hiệu lực** từ 01/07/2026 | [54] Điều 44 |
| **Luật An ninh mạng 2025 (116/2025/QH15)**, thông qua 10/12/2025 | **Có hiệu lực** từ 01/07/2026 | [54][56] |
| Nghị định 53/2022/NĐ-CP (hướng dẫn Luật ANM 2018) | Bị thay về nội dung bởi Nghị định 333/2026; hồ sơ đã nộp theo 53/2022 tiếp tục giải quyết theo 53/2022 (Điều 31 Nghị định 333). Không thấy điều khoản bãi bỏ tường minh trong phần đã đọc; suy luận là hết hiệu lực cùng luật mà nó hướng dẫn | [55] |
| **Nghị định 333/2026/NĐ-CP** (chi tiết Luật ANM) | **Có hiệu lực** từ 19/08/2026 | [55] Điều 30 |
| Nghị định 85/2016/NĐ-CP, Thông tư 12/2022/TT-BTTTT (an toàn hệ thống thông tin theo cấp độ) | **Chưa xác minh** điều khoản bãi bỏ. Nội dung được thay bởi Nghị định 331/2026; quản lý nhà nước về an toàn thông tin mạng đã chuyển từ Bộ TT&TT sang Bộ Công an (theo Nghị quyết 176/2025/QH15) | [56] |
| **Nghị định 331/2026/NĐ-CP** (bảo vệ an ninh mạng hệ thống thông tin, 5 cấp độ, 40 điều) | **Có hiệu lực** từ 19/08/2026 | [56] |
| **Nghị định 332/2026/NĐ-CP** (kinh doanh sản phẩm, dịch vụ an ninh mạng) | **Có hiệu lực** từ 19/08/2026; thay chỗ Nghị định 108/2016 theo thông cáo của Chính phủ | [56][57] |
| **Nghị định 330/2026/NĐ-CP** (xử phạt an ninh mạng và bảo vệ dữ liệu cá nhân) | **Có hiệu lực** từ 19/08/2026 | [56] |
| Nghị định 13/2023/NĐ-CP (bảo vệ dữ liệu cá nhân) | **Hết hiệu lực**, bị thay bởi Nghị định 356/2025 từ 01/01/2026 | [58] |
| **Luật Bảo vệ dữ liệu cá nhân (91/2025/QH15)** và **Nghị định 356/2025/NĐ-CP** | **Có hiệu lực** từ 01/01/2026 | [58] |
| Luật Dữ liệu (60/2024/QH15) và Nghị định 165/2025 | Có hiệu lực từ 01/07/2025 (theo kết quả tìm kiếm); chuyển dữ liệu cốt lõi và dữ liệu quan trọng ra nước ngoài phải qua đánh giá | [59] |
| Luật An ninh dữ liệu | **Dự thảo** (Bộ Công an, 07/2026), chưa có hiệu lực | [60] |
| TCVN 11930:2017, TCVN 14423 | Quan hệ giữa hai tiêu chuẩn **chưa rõ**: một nguồn yếu nói TCVN 14423:2026 thay thế, nguồn khác nói TCVN 14423:2025 là tiêu chuẩn riêng cho hệ thống thông tin quan trọng, xây dựng trên CIS Controls v8 | Kết quả tìm kiếm, cần kiểm |

### 7.3 Nội dung có hệ quả thiết kế

**Lưu trữ trong nước và thời gian lưu (Nghị định 333/2026) [55].** *Sự thật.*

- Điều 19: dữ liệu phải lưu tại Việt Nam gồm thông tin cá nhân của người dùng dịch vụ tại Việt Nam, và dữ liệu họ tạo ra (tên tài khoản, thời gian sử dụng, thông tin thẻ tín dụng, email, IP đăng nhập và đăng xuất gần nhất, số điện thoại). **Doanh nghiệp trong nước** phải lưu các dữ liệu này tại Việt Nam. Doanh nghiệp nước ngoài chỉ phải lưu khi bị yêu cầu sau vi phạm. Hình thức lưu do doanh nghiệp tự chọn, nhưng phải truy xuất được kịp thời.
- Điều 16 khoản 6: nhật ký hệ thống tối thiểu gồm tài khoản, thời gian đăng nhập và đăng xuất, IP, cổng nguồn, nhật ký xử lý thông tin được đăng tải; phải **truy xuất được ít nhất 12 tháng**.
- Điều 20: dữ liệu lưu theo yêu cầu thì giữ **tối thiểu 24 tháng**; nhật ký phục vụ điều tra giữ **tối thiểu 12 tháng**.
- Điều 7: chủ quản hệ thống thông tin phải tự tổ chức giám sát an ninh mạng và kết nối, chia sẻ cảnh báo với cơ quan có thẩm quyền. Đây là nhu cầu thị trường trực tiếp cho SIEM.
- Điều 6 điểm l: điều kiện an ninh mạng gồm ghi, quản lý, lưu trữ nhật ký hoạt động của hệ thống, người dùng, lỗi và sự cố.

**Cấp độ hệ thống (Luật ANM 2025 Điều 8, Nghị định 331/2026).** *Sự thật.* Có 5 cấp độ theo mức tổn hại. Chính phủ quy định tiêu chí, thẩm quyền, thủ tục và biện pháp cho từng cấp [54][56]. Hệ thống đã phân cấp theo luật cũ giữ nguyên cấp, nhưng phải đáp ứng yêu cầu của luật mới trong 12 tháng kể từ 01/07/2026. Giấy phép an toàn thông tin cũ còn giá trị tới hết hạn (Điều 45) [54].

**Kinh doanh sản phẩm, dịch vụ an ninh mạng (Luật ANM 2025 Điều 28–29, Nghị định 332/2026).** *Sự thật.* Luật liệt kê "sản phẩm giám sát an ninh mạng" (Điều 28 khoản 1) và "dịch vụ giám sát an ninh mạng" (Điều 28 khoản 2), và giao Chính phủ quy định cấp, thu hồi giấy phép [56]. *Sự thật theo bản đăng lại, chưa đối chiếu Công báo* [57]:

- Điều 3 khoản 2 định nghĩa sản phẩm giám sát là phần cứng hoặc phần mềm giám sát, phân tích dữ liệu và lưu lượng, thu thập và phân tích nhật ký theo thời gian thực, phát hiện và cảnh báo bất thường.
- Kinh doanh cần giấy phép thời hạn 10 năm (Điều 5); gia hạn một lần, tối đa 3 năm.
- Dịch vụ giám sát cần ít nhất 12 nhân sự có bằng hoặc chứng chỉ; người đại diện theo pháp luật mang quốc tịch Việt Nam; có phương án kỹ thuật và phương án bảo mật thông tin khách hàng; duy trì kết nối với hệ thống của Bộ Công an (Điều 8, 16).
- Xuất, nhập khẩu sản phẩm thuộc Phụ lục II cần giấy phép theo lô (Điều 13).

**Dữ liệu cá nhân (Luật 91/2025, Nghị định 356/2025) [58].** *Sự thật.*

- DPIA và CTIA chuyển sang **tiền kiểm**: Cục A05 đánh giá trong 15 ngày. Hồ sơ phải phân định rõ vai trò bên kiểm soát và bên xử lý, có sơ đồ luồng dữ liệu; cập nhật 6 tháng một lần, hoặc trong 10 ngày khi có thay đổi lớn.
- Thời hạn thực hiện yêu cầu xoá: 20 ngày, hoặc 30 ngày khi cần phối hợp với bên xử lý.
- Chuyển cho bên xử lý phải có thoả thuận nêu mục đích, loại dữ liệu, thời hạn, việc xoá. Dữ liệu nhạy cảm phải mã hoá hoặc ẩn danh khi chuyển.
- Tên đăng nhập và mật khẩu tài khoản định danh điện tử, thông tin tài khoản ngân hàng được xếp vào dữ liệu nhạy cảm.
- Hồ sơ vi phạm lưu tối thiểu 5 năm.
- Miễn trừ 5 năm cho doanh nghiệp nhỏ và khởi nghiệp **không** áp dụng khi kinh doanh dịch vụ xử lý dữ liệu cá nhân, xử lý dữ liệu nhạy cảm, hoặc xử lý dữ liệu của từ 100.000 chủ thể trở lên.

Theo nguồn thứ cấp, mức phạt tối đa cho vi phạm chuyển dữ liệu xuyên biên giới là 5% doanh thu năm trước [58].

*Suy luận: ràng buộc thành yêu cầu thiết kế.*

- **Nơi lưu:** mỗi tenant có thuộc tính `data_region`. Khách tại Việt Nam phải dùng region Việt Nam cho kho sự kiện, bản sao lưu, Kafka và object storage. Truy cập hỗ trợ từ nước ngoài cũng là một kiểu "chuyển xuyên biên giới", cần CTIA.
- **Thời gian lưu:** mặc định không dưới 12 tháng tra cứu được; một tầng lưu trữ hoặc legal hold giữ được 24 tháng. Với khách có PCI, 3 tháng gần nhất phải ở tầng nóng. Định dạng lưu phải đọc được trong toàn bộ thời gian lưu dài nhất.
- **Kiểm toán:** mọi thao tác của analyst và quản trị viên (tra cứu, xuất, đổi luật, đổi retention) ghi vào audit log chống sửa (chuỗi băm), đồng bộ đồng hồ, giữ không ngắn hơn log của khách.
- **Mã hoá:** mTLS khi truyền; mã hoá lúc lưu ở ClickHouse, S3 và bản sao lưu; khoá theo tenant để có thể xoá bằng cách huỷ khoá (crypto-shredding) khi hợp đồng chấm dứt.
- **Xoá:** cần chính sách giải quyết xung đột giữa yêu cầu xoá (20–30 ngày) và nghĩa vụ lưu (12–24 tháng). Phân vùng ClickHouse theo `(tenant, tháng)` để xoá chính xác và rẻ.
- **Hợp đồng:** mini-siem là bên xử lý dữ liệu cá nhân cho khách; cần mẫu thoả thuận xử lý dữ liệu (DPA) và DPIA của chính mình nộp A05.

---

## Đề xuất cho mini-siem

### A. Quy trình thiết kế

1. **Ba bậc tài liệu, có ngưỡng rõ** (theo [1][2][3]):
   - *Bậc 0:* mô tả PR là đủ, khi thay đổi dưới khoảng 1 ngày công, không chạm hợp đồng, không chạm biên tin cậy.
   - *Bậc 1:* sửa LLD, hoặc mini design doc 1–3 trang trong LLD, khi thay đổi hành vi bên trong một container.
   - *Bậc 2:* RFC trong `docs/rfc/NNNN-ten.md`, khi chạm hợp đồng, tenant, biên tin cậy, lược đồ lưu trữ, hoặc nhiều container.
2. **RFC có trạng thái kiểu KEP:** `draft → review → final-comment (5 ngày làm việc) → accepted | rejected | withdrawn | superseded`. Lấy từ FCP của Rust [2] và trạng thái KEP [5]. Ghi trạng thái ở đầu tệp và trong bảng chỉ mục RFC.
3. **Thêm mục "Sẵn sàng vận hành" vào mẫu LLD và RFC**, chuyển thể bảng PRR [5]: bật/tắt và rollback; metric báo cần rollback; SLI/SLO; hành vi khi Kafka, ClickHouse, PostgreSQL hoặc Registry chết; tài nguyên có thể cạn; nâng và hạ phiên bản lệch nhau. Người duyệt mục này nên khác tác giả LLD.
4. **ADR theo MADR 4.0 có mục Confirmation** [8], và mục này trỏ tới fitness check F-xx hoặc luật `depguard` cưỡng chế quyết định. ADR không có Confirmation thì phải ghi rõ lý do.
5. Dùng 11 tiêu chí "đủ thiết kế" ở mục 1.3 làm checklist trong mẫu PR của LLD.

### B. Quy tắc code

1. Nâng lên **Go 1.27**: sửa `go.mod`, toolchain, HLD mục 3 và 5; CI kiểm toolchain còn được hỗ trợ [13]. Lý do: 1.25 không còn nhận bản vá bảo mật.
2. Viết `docs/quy-tac-code.md` (tương đương `CODING_STANDARDS.md` của Loki [15]). Nó trỏ tới Google Style Guide làm gốc [9], Uber Guide cho các mục cụ thể [11], và chỉ ghi phần *riêng* của mini-siem: bọc lỗi bằng `%w` ở cuối và không dùng "failed to" [10]; không log lỗi rồi lại trả nó; context là tham số đầu; mọi goroutine có chủ sở hữu và đường dừng; không biến global, không `init()`; chỉ thoát trong `main`; `slog` với key snake_case; giá trị nhạy cảm triển khai `LogValuer`; tên package không dùng `util`/`common`.
3. Cấu hình golangci-lint v2 lấy từ bộ của Prometheus và Mimir [16]: `depguard`, `errorlint`, `forbidigo`, `gocritic`, `gosec`, `govet`, `misspell`, `modernize`, `nilnesserr`, `revive`, `sloglint`, `staticcheck`, `unconvert`, `unused`, `usestdlibvars`, `copyloopvar`; formatter `gofumpt` và `gci`. Mỗi luật `depguard`/`forbidigo` kèm thông điệp giải thích và mã ADR hoặc T-xx tương ứng.
4. Trong CI: `govulncheck` mỗi PR và chạy định kỳ hằng ngày; `go vet` với analyzer mới của 1.25+; `-race`; build có `-trimpath`.

### C. Cấu trúc repo

**Đề xuất (cần ADR-0005 "một binary nhiều target")**, mẫu Mimir/Loki/Temporal [18][19]:

```text
mini-siem/
├── cmd/
│   ├── mini-siem/          # binary server duy nhất: -target=all|ingest-gateway|normalizer|event-sink|
│   │                       #   detection-engine|alert-case|event-search|registry|iam|integration|archiver
│   ├── siemctl/            # CLI quản trị: tenant, nguồn, chứng chỉ, luật, migration
│   └── loggen/             # công cụ sinh log và kịch bản tấn công (đã có)
├── internal/
│   ├── app/                # đăng ký module, phụ thuộc giữa target, vòng đời (tương tự pkg/mimir/modules.go)
│   ├── ingestgateway/ normalizer/ eventsink/ detection/ alertcase/
│   ├── eventsearch/ registry/ iam/ integration/ archiver/
│   ├── tenant/             # kiểu TenantID, lấy từ danh tính kết nối, truyền qua context
│   ├── contract/           # hằng số hợp đồng viết tay (topic, phiên bản envelope, mã lỗi)
│   └── platform/           # config, logging, tracing, health, kafka, clickhouse, postgres, authn
├── api/
│   ├── proto/              # module buf: nội bộ và envelope
│   └── openapi/            # OpenAPI 3.1 công khai /v1
├── gen/                    # mã sinh từ proto, commit vào repo
├── migrations/{postgres,clickhouse}/
├── test/{integration,e2e,chaos}/   # testdata/fuzz nằm cạnh package được fuzz
├── deploy/{compose,helm}/
├── docs/{adr,rfc,06-thiet-ke-chi-tiet,runbooks,nghien-cuu}/
├── tools/go.mod            # công cụ dev, tách khỏi go.mod sản phẩm
├── .github/{workflows/,CODEOWNERS,pull_request_template.md}
├── Makefile  SECURITY.md  CONTRIBUTING.md  CHANGELOG.md  VERSION
```

*Lý do:*

- Khách SOC trong nước cài bằng Docker Compose sẽ vận hành một image, một số phiên bản, một SBOM, một chữ ký. Cùng binary đó chạy microservices trên Kubernetes cho bản SaaS [19].
- Có `-target=all` cho lab và test e2e.
- Ranh giới giữa container giữ bằng `depguard`: `internal/<container>` không được import nhau, chỉ được import `platform`, `contract`, `tenant`. Đây là cách ext_edr đang làm.

*Rủi ro:*

- Một lỗ hổng trong phụ thuộc của bất kỳ module nào cũng nằm trong mọi tiến trình. Giảm thiểu bằng cách chỉ khởi tạo module của target đang chạy.
- Chế độ khối không phù hợp quy mô lớn [19]; chỉ dùng cho lab và khách nhỏ.

*Phương án thay thế* là mỗi container một binary (như Kubernetes, và như ext_edr theo ADR của dự án đó). Phương án này hợp hơn nếu các container có vòng đời phát hành khác nhau. ADR-0005 nên cân nhắc cả hai.

### D. Chiến lược test

| Mức | Bắt buộc | CI |
|---|---|---|
| Small | Test dạng bảng, `-race`, `synctest` cho mọi code có thời gian; fuzz target cho mỗi parser, mapper OCSF, bộ dịch truy vấn và decoder envelope (corpus seed commit vào `testdata/fuzz`) | Mỗi PR; fuzz 10 phút mỗi đêm cho mỗi target |
| Property | "SQL sinh ra luôn có vị từ `tenant_id`" (gắn T-xx đọc chéo tenant, F-03); bỏ trùng cảnh báo có tính idempotent | Mỗi PR |
| Medium | testcontainers với Kafka, ClickHouse, PostgreSQL thật; build tag `integration` [15] | Mỗi PR (song song) |
| Contract | `buf breaking`, `oasdiff`, golden file OCSF, kiểm DDL migration tiến và lùi | Mỗi PR (F-08) |
| Large | Compose cộng kịch bản `loggen`; F-04 đếm Ack bằng số dòng trong kho; F-07 recall và báo sai | Mỗi PR dưới 10 phút; bộ đầy đủ mỗi đêm |
| Hiệu năng | Benchmark đường nóng, `benchstat` so với `main`, chặn PR khi suy giảm vượt ngưỡng (mẫu workflow của Vault và CockroachDB [17]) | Mỗi PR chạm đường nóng; kiểm tải 50k EPS hằng tuần từ Phase 2 |
| Chaos | Kill gateway, mất broker, ClickHouse chậm, mạng chập chờn; kiểm bất biến "không mất sau Ack" | Hằng đêm từ Phase 2; 4 tuần xanh liên tiếp ở Phase 7 (đúng tiêu chí đã ghi trong kế hoạch) |

Cộng thêm: theo dõi test chập chờn (flaky) với quy tắc cách ly và sửa trong 1 chu kỳ (Mimir, Temporal [17]). Chưa làm DST đầy đủ (lý do ở mục 4.2).

### E. Phát hành và vận hành

1. Dùng SemVer; trước 1.0 thì theo các phase của kế hoạch.
2. Có `RELEASE.md` mô tả: release shepherd; cắt `vX.Y.0-rc.0` cùng nhánh `release-X.Y` từ `main`; sửa lỗi bằng cherry-pick có nhãn `backport release-X.Y` qua workflow; tag từ nhánh release [21][22].
3. **Nhịp:** minor mỗi quý sau GA; mỗi năm một bản LTS được hỗ trợ ít nhất 12 tháng (con số đề xuất, chưa đối chiếu Prometheus) cho khách cài tại chỗ.
4. **Cam kết tương thích** viết thành tài liệu kiểu Mimir [21]:
   - Cờ và cấu hình deprecated giữ qua 2 bản minor, có metric báo đang dùng.
   - Tính năng mới ở trạng thái Experimental thì không có cam kết.
   - Đọc được dữ liệu ghi trong ít nhất 24 tháng, khớp nghĩa vụ lưu 24 tháng của Nghị định 333 Điều 20.
   - API `/v1` không phá tương thích trong cùng major.
5. Migration theo expand → migrate → contract [36]: mỗi bước một bản phát hành; hạ cấp về bản N−1 phải chạy được.
6. **Feature flag:** cấu hình theo tenant nạp lại lúc chạy (mẫu `overrides`/`runtime-config` [18]); mỗi flag có chủ sở hữu và ngày dọn.
7. **SRE:** SLO cho tỉ lệ nhận log thành công, độ trễ Ack p99, độ trễ từ sự kiện tới cảnh báo, độ trễ tra cứu p95. Chính sách ngân sách lỗi có chữ ký. Mỗi alert có runbook trong `docs/runbooks/`. Postmortem không đổ lỗi, viết cho mọi sự cố mất dữ liệu hoặc rò tenant, kể cả khi chưa có khách.

### F. SDLC an toàn

1. **Ánh xạ SSDF 1.1** (theo dõi bản 1.2) [40][41] vào hiện vật có sẵn:
   - PO: `SECURITY.md`, quy tắc code, đào tạo.
   - PS: nhánh bảo vệ, ký commit hoặc tag, CODEOWNERS.
   - PW: mô hình đe doạ STRIDE theo LLD, review, SAST bằng `gosec` và CodeQL, fuzz, `govulncheck`.
   - RV: chính sách công bố lỗ hổng, GitHub Security Advisories, xin mã CVE.
2. **ASVS 5.0 mức 2** cho API Gateway, IAM và console; mức 3 cho các yêu cầu xác thực và phân quyền của IAM [43]. Tự đánh giá SAMM mỗi năm.
3. **SLSA Build L3** cho image phát hành: reusable workflow, provenance qua attestation của GitHub. Ký bằng cosign keyless (mẫu `sign-and-attest.yml` của Tempo [17]). SBOM CycloneDX và SPDX đính vào mỗi release (mẫu `sbom-on-release` của Loki và Tempo).
4. **Kiểm soát chuỗi cung ứng mã nguồn:** pin action theo SHA; quét workflow bằng `zizmor`; quét bí mật bằng `gitleaks`; Renovate hoặc Dependabot; OpenSSF Scorecard chạy hằng tuần [17][48].
5. **CRA:** dù chưa vào thị trường EU, quy trình xử lý lỗ hổng vẫn nên đáp ứng được mốc 24 giờ và 72 giờ [49], vì khách SOC lớn sẽ hỏi.

### G. Danh sách ràng buộc tuân thủ cần đưa vào NFR, D4 và D5

| Mã đề xuất | Ràng buộc | Nguồn | Ảnh hưởng thiết kế |
|---|---|---|---|
| CMP-01 | Dữ liệu cá nhân và dữ liệu người dùng tạo ra của khách Việt Nam lưu tại Việt Nam | Nghị định 333 Điều 19 [55] | `data_region` theo tenant; không sao chép hoặc sao lưu ra ngoài nếu chưa có CTIA |
| CMP-02 | Nhật ký hệ thống truy xuất được ≥ 12 tháng; dữ liệu theo yêu cầu ≥ 24 tháng | Nghị định 333 Điều 16, 20 [55] | Retention mặc định ≥ 12 tháng, legal hold; định dạng đọc được ≥ 24 tháng |
| CMP-03 | 3 tháng gần nhất sẵn sàng tra cứu (khách PCI) | PCI DSS 10.5.1 [51] | Tầng nóng ClickHouse ≥ 90 ngày cho tenant gắn cờ PCI |
| CMP-04 | Giấy phép kinh doanh sản phẩm (và có thể dịch vụ) giám sát an ninh mạng | Luật ANM 2025 Điều 28–29, Nghị định 332 [56][57] | Mốc pháp lý trước beta có khách (Phase 7); phương án kỹ thuật, nhân sự |
| CMP-05 | Hệ thống SaaS của mini-siem phải được xác định cấp độ và đáp ứng biện pháp tương ứng | Luật ANM 2025 Điều 8, Nghị định 331 [54][56] | Đưa vào D5; thiết kế kiểm soát theo cấp độ dự kiến (có thể là 3) |
| CMP-06 | Là bên xử lý dữ liệu cá nhân: DPA, DPIA tiền kiểm tại A05, CTIA nếu chuyển ra nước ngoài | Luật 91/2025, Nghị định 356 [58] | Hồ sơ DPIA theo luồng dữ liệu của HLD; quy trình xử lý yêu cầu của chủ thể |
| CMP-07 | Xoá theo yêu cầu trong 20–30 ngày; xoá hoặc huỷ khi hợp đồng kết thúc | Nghị định 356 [58] | Phân vùng theo tenant và tháng; khoá theo tenant để crypto-shred |
| CMP-08 | Thông báo vi phạm dữ liệu cá nhân cho A05 và cho chủ thể khi luật yêu cầu; lưu hồ sơ 5 năm | Nghị định 356 [58] | Runbook sự cố; audit log giữ ≥ 5 năm cho sự cố |
| CMP-09 | Ghi nhật ký người dùng và quản trị, kiểm soát tài khoản đặc quyền | Nghị định 333 Điều 6 [55]; ISO 27001 A.8.15–8.17 [52] | Audit log chống sửa, đồng bộ NTP, MFA cho quản trị |
| CMP-10 | Báo cáo lỗ hổng bị khai thác 24/72 giờ (nếu bán vào EU) | CRA [49] | Quy trình PSIRT, SBOM, công bố thời gian hỗ trợ |
| CMP-11 | Kết nối và chia sẻ cảnh báo với cơ quan có thẩm quyền (nhu cầu của khách) | Nghị định 333 Điều 7 [55] | Integration Service có kênh xuất cảnh báo theo định dạng được yêu cầu (định dạng chưa rõ) |

---

## Câu hỏi còn mở

1. **Toàn văn Nghị định 331/2026:** có quy định thời gian lưu log, yêu cầu giám sát theo từng cấp độ, hay danh mục biện pháp tương đương TCVN 11930 không? Điều khoản bãi bỏ Nghị định 85/2016 và Thông tư 12/2022 nằm ở đâu? Câu trả lời có thể đổi CMP-02 và CMP-05.
2. **Nghị định 332/2026:** SaaS SIEM mà khách tự vận hành được xếp là *sản phẩm* hay *dịch vụ* giám sát? Nếu là dịch vụ thì phải có 12 nhân sự, người đại diện quốc tịch Việt Nam, và kết nối với hệ thống của Bộ Công an. Phụ lục II (xuất nhập khẩu) có bao gồm phần mềm SIEM không? Cần luật sư và đối chiếu Công báo; chi tiết trong báo cáo này lấy từ bản đăng lại.
3. **Mật mã dân sự (Nghị định 341/2026, theo kết quả tìm kiếm, có hiệu lực 01/09/2026):** sản phẩm dùng TLS và mã hoá lúc lưu có thuộc diện miễn trừ không? Chưa đọc.
4. **Tiêu chuẩn kỹ thuật:** TCVN 11930:2017 còn được dùng làm chuẩn cấp độ không, hay đã có tiêu chuẩn hoặc quy chuẩn mới của Bộ Công an?
5. **Xung đột** giữa yêu cầu xoá dữ liệu cá nhân (20–30 ngày) và nghĩa vụ lưu 12–24 tháng: nghĩa vụ nào thắng, và cho đối tượng nào (mini-siem hay khách là chủ quản)?
6. **Luật An ninh dữ liệu** (dự thảo 07/2026) có thêm phân loại dữ liệu ảnh hưởng tới log của SIEM không?
7. **CRA:** bản SaaS thuần có thuộc phạm vi CRA không, hay chỉ bản cài tại chỗ? Có kế hoạch bán vào EU không?
8. **Chưa xác minh trong phiên:** thời hạn hỗ trợ LTS của Prometheus; chính sách của Grafana, Elastic, GitLab; toàn văn PCI DSS v4.0.1 và ISO 27001:2022; nội dung SRE book, Effective Go, Code Review Comments, govulncheck. Không ảnh hưởng hướng khuyến nghị, nhưng cần kiểm trước khi trích trong tài liệu chính thức.
9. **ADR-0005:** một binary nhiều target hay nhiều binary. Câu hỏi nhạy nhất: các container có cần phát hành độc lập không?

---

## Nguồn

Ngày truy cập là 11/12/2026 nếu không ghi khác. "Đã mở" nghĩa là đã đọc trong phiên này; "chưa mở lại" là dẫn theo hiểu biết có sẵn và cần kiểm lại.

1. Malte Ubl, "Design Docs at Google", 06/07/2020. https://www.industrialempathy.com/posts/design-docs-at-google/ (đã mở)
2. rust-lang/rfcs, README.md. https://github.com/rust-lang/rfcs (đã mở, nhánh mặc định)
3. HashiCorp, "Writing Practices and Culture", How HashiCorp Works (không ghi ngày). https://www.hashicorp.com/en/how-hashicorp-works/articles/writing-practices-and-culture (đã mở)
4. Gergely Orosz, "Scaling Engineering Teams via RFCs: Writing Things Down", 03/10/2018, cập nhật 21/09/2022. https://blog.pragmaticengineer.com/scaling-engineering-teams-via-writing-things-down-rfcs/ (đã mở; nguồn thứ cấp về Uber)
5. kubernetes/enhancements: `keps/sig-architecture/0000-kep-process/README.md`, `keps/NNNN-kep-template/README.md`, `kep.yaml`. https://github.com/kubernetes/enhancements (đã mở)
6. kubernetes/community, `sig-architecture/production-readiness.md`. https://github.com/kubernetes/community/blob/master/sig-architecture/production-readiness.md (đã mở)
7. Michael Nygard, "Documenting Architecture Decisions", 15/11/2011. https://www.cognitect.com/blog/2011/11/15/documenting-architecture-decisions (đã mở)
8. MADR 4.0.0 (17/09/2024). https://adr.github.io/madr/ (đã mở)
9. Google Go Style Guide, trang tổng quan. https://google.github.io/styleguide/go/ (đã mở)
10. Google Go Style, Best Practices. https://google.github.io/styleguide/go/best-practices (đã mở, khoảng 100.000/138.000 ký tự)
11. Uber Go Style Guide, `style.md`. https://github.com/uber-go/guide/blob/master/style.md (đã mở mục lục)
12. "Organizing a Go module". https://go.dev/doc/modules/layout (đã mở)
13. Go release history. https://go.dev/doc/devel/release (đã mở: go1.27.5, go1.26.12 ngày 08/12/2026; go1.25.14 ngày 19/08/2026)
14. Go 1.25 Release Notes. https://go.dev/doc/go1.25 (đã mở)
15. grafana/loki: `CODING_STANDARDS.md`, `.golangci.yml`. https://github.com/grafana/loki (đã mở)
16. grafana/mimir `.golangci.yml`; prometheus/prometheus `.golangci.yml`. https://github.com/grafana/mimir, https://github.com/prometheus/prometheus (đã mở)
17. Cấu trúc thư mục, `cmd/`, `.github/workflows` của: kubernetes/kubernetes, grafana/loki, grafana/mimir, grafana/tempo, cockroachdb/cockroach, temporalio/temporal, hashicorp/vault, prometheus/prometheus, gravitational/teleport, qua GitHub REST API (đã mở; nhánh mặc định, lần push cuối từ 08 tới 11/12/2026)
18. `pkg/mimir/modules.go` (Mimir); `pkg/loki/modules.go` (Loki). (đã mở)
19. Mimir, "Grafana Mimir deployment modes", `docs/sources/mimir/references/architecture/deployment-modes/index.md`. (đã mở)
20. Mimir, "About ingest storage architecture", `docs/sources/mimir/get-started/about-grafana-mimir-architecture/about-ingest-storage-architecture/index.md`. (đã mở)
21. Mimir `RELEASE.md`; "About Grafana Mimir versioning" (`docs/sources/mimir/configure/about-versioning.md`). (đã mở)
22. Prometheus `RELEASE.md`. (đã mở)
23. Effective Go. https://go.dev/doc/effective_go (chưa mở lại)
24. Go Code Review Comments. https://go.dev/wiki/CodeReviewComments (chưa mở lại)
25. Package `log/slog`. https://pkg.go.dev/log/slog (chưa mở lại)
26. Go vulnerability management, govulncheck. https://go.dev/doc/security/vuln/ (chưa mở lại)
27. Go Fuzzing. https://go.dev/doc/security/fuzz/ (chưa mở lại)
28. Google Testing Blog, "Test Sizes", 2010. https://testing.googleblog.com/2010/12/test-sizes.html (chưa mở lại)
29. Winters, Manshreck, Wright, *Software Engineering at Google*, chương 11 và 14. https://abseil.io/resources/swe-book (chưa mở lại)
30. Testcontainers for Go. https://golang.testcontainers.org/ (chưa mở lại)
31. FoundationDB, "Simulation and Testing". https://apple.github.io/foundationdb/testing.html (chưa mở lại)
32. TigerBeetle, VOPR. https://github.com/tigerbeetle/tigerbeetle (chưa mở lại)
33. Antithesis documentation. https://antithesis.com/docs/ (chưa mở lại)
34. Jepsen. https://jepsen.io/ (chưa mở lại)
35. Semantic Versioning 2.0.0. https://semver.org/ (chưa mở lại)
36. Martin Fowler / Danilo Sato, "ParallelChange". https://martinfowler.com/bliki/ParallelChange.html (chưa mở lại)
37. Pete Hodgson, "Feature Toggles". https://martinfowler.com/articles/feature-toggles.html; OpenFeature https://openfeature.dev/ (chưa mở lại)
38. *Site Reliability Engineering*: "Embracing Risk", "Service Level Objectives", "Postmortem Culture", "Being On-Call". https://sre.google/sre-book/table-of-contents/ (chưa mở lại)
39. *The Site Reliability Workbook*, "Example Error Budget Policy". https://sre.google/workbook/error-budget-policy/ (chưa mở lại)
40. NIST SP 800-218 v1.1 (SSDF), 02/2022. https://csrc.nist.gov/pubs/sp/800/218/final (chưa mở lại)
41. NIST SP 800-218 Rev. 1 ipd, "SSDF Version 1.2", 17/12/2025. https://csrc.nist.gov/pubs/sp/800/218/r1/ipd (đã mở)
42. SLSA specification v1.2. https://slsa.dev/spec/ (đã mở)
43. OWASP ASVS 5.0.0, 30/05/2025. https://asvs.owasp.org/ (đã mở)
44. OWASP SAMM v2. https://owaspsamm.org/ (chưa mở lại)
45. Microsoft Security Development Lifecycle. https://www.microsoft.com/securityengineering/sdl (chưa mở lại)
46. Sigstore / cosign. https://docs.sigstore.dev/ (chưa mở lại)
47. SPDX https://spdx.dev/; CycloneDX https://cyclonedx.org/ (chưa mở lại)
48. OpenSSF Scorecard. https://github.com/ossf/scorecard (chưa mở lại)
49. European Commission, "Cyber Resilience Act – Summary". https://digital-strategy.ec.europa.eu/en/policies/cra-summary (đã mở)
50. Implementing Regulation (EU) 2025/2392 (mô tả kỹ thuật các nhóm sản phẩm quan trọng, có SIEM). https://eur-lex.europa.eu/eli/reg_impl/2025/2392/oj/eng (xác nhận qua trích đoạn tìm kiếm, chưa mở toàn văn)
51. PCI DSS v4.0.1, Requirement 10.5.1: xác nhận qua nguồn thứ cấp (ví dụ https://ce.prod.cloudaware.com/frameworks/pci-dss-v4.0.1/10/05/01); văn bản gốc https://www.pcisecuritystandards.org/ chưa mở
52. ISO/IEC 27001:2022. https://www.iso.org/standard/27001 (chưa mở lại)
53. AICPA, 2017 Trust Services Criteria (points of focus sửa 2022). https://www.aicpa-cima.com/ (chưa mở lại)
54. Luật An ninh mạng số 116/2025/QH15 (10/12/2025), Điều 8, 25, 26, 41, 44, 45, bản đăng tại https://hethongphapluat.com/luat-an-ninh-mang-2025/ (đã mở; bản sao thứ cấp, văn bản gốc trên vbpl.moj.gov.vn không truy cập được do lỗi chứng chỉ)
55. Nghị định 333/2026/NĐ-CP ngày 19/08/2026, Công báo số 499 ngày 04/09/2026. https://congbaocdn.chinhphu.vn/180507251028987904/2026/9/4/470335-1787890927_v1_1788486330_signed.pdf (đã mở; văn bản gốc)
56. Chính phủ, Thông cáo báo chí văn bản QPPL tháng 8/2026 (mục Nghị định 330, 331, 332, 333). https://datafiles.chinhphu.vn/cpp/files/vbpq/2026/9/tcbcvbqpplthang8.2026.bantrinh.signed.pdf (đã mở)
57. Nghị định 332/2026/NĐ-CP, bản đăng lại. https://hethongphapluat.com/nghi-dinh-332-2026-nd-cp-ve-kinh-doanh-san-pham-dich-vu-an-ninh-mang.html (đã mở; chưa đối chiếu Công báo)
58. EY Việt Nam, Tin nhanh pháp lý tháng 3/2026, "Nghị định số 356/2025/NĐ-CP…" (đã mở). Mức phạt 5% doanh thu theo KPMG (07/2025) https://assets.kpmg.com/content/dam/kpmg/vn/pdf/2025/07/exploring-vietnam-personal-data-protection-law.pdf và Tilleke & Gibbins (trích đoạn tìm kiếm)
59. Luật Dữ liệu số 60/2024/QH15. https://thuvienphapluat.vn/van-ban/Bo-may-hanh-chinh/Luat-Du-lieu-2024-so-60-2024-QH15-621343.aspx (trích đoạn tìm kiếm; trang trả 403)
60. Bộ Công an, hồ sơ dự thảo Luật An ninh dữ liệu (07/2026). https://bocongan.gov.vn/ (trích đoạn tìm kiếm, chưa mở)
