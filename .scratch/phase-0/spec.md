# Phase 0: Nền

Status: ready-for-agent
Loại: docs
Khu vực: ops

**Tiêu chí thoát** (`docs/plan.md` mục 4):

1. ADR-0001..0004 ở trạng thái Chấp nhận, ghi người duyệt và ngày.
2. NFR có con số và cách đo, trong tài liệu D2.
3. CI xanh trên `main`.
4. `make lab-up` trên máy sạch xong trong dưới 5 phút, mọi dịch vụ healthy.

Nguồn quyết định: ba vòng grill Phase 0 ngày 12/12/2026 (vòng 1 Q1–Q11, vòng 2 Q1–Q6, vòng 3 Q1–Q6) và phần cấu hình agent skills cùng ngày.

## Problem Statement

mini-siem đã có thiết kế dày (kiến trúc tổng thể, HLD 0.2, 11 LLD, 9 ADR, RFC-0001), nhưng chưa có thứ gì cho phép bắt đầu viết mã sản phẩm một cách an toàn. Bốn quyết định nền vẫn ở trạng thái Đề xuất. Các con số NFR nằm rải trong HLD thay vì một tài liệu được duyệt. Repo không có CI, nên "xanh ở máy" không chứng minh được gì, và một lỗi định dạng, lỗ hổng phụ thuộc hay bí mật lỡ commit sẽ lọt thẳng vào `main` (từ nay commit thẳng `main`, không qua PR). Không có lab Kafka, ClickHouse, PostgreSQL chung, nên mỗi lần thử phải dựng tay, và hai cổng trong bảng cổng lab đã bị dự án khác chiếm. Mô hình tenant chưa trả lời được các câu như: analyst của đơn vị vận hành tra cứu 30 tenant có phải đọc chéo không, người dùng phía khách được làm gì, tenant tạm ngừng thì luật có chạy không. Thiết kế còn mâu thuẫn ở chỗ nhận syslog UDP thẳng bằng dải IP (06-4) so với ADR-0003.

ddevtk làm một mình, nên mọi thứ cần đủ chặt để thay cho người duyệt thứ hai: máy kiểm phải bắt được điều mà con người dễ bỏ qua.

## Solution

Sau Phase 0, ddevtk có:

- Bốn ADR nền đã Chấp nhận, đã sửa theo vòng 2. ADR-0001: ClickHouse 26.8 LTS (ddevtk đổi từ 26.3 ngày 12/12/2026). ADR-0002: OCSF 1.10.0, cách lưu trung lập. ADR-0003: dải IP chỉ dùng trong mạng riêng. ADR-0004: một máy là profile Lab, không cam kết NFR-05.
- PRD một trang (D1) và NFR có mã (D2), với giả định quy mô 50k EPS, bản ghi 600 byte, 200 tenant mỗi cụm chuẩn.
- Mô hình tenant (D4), STRIDE cho biên Internet → Ingest Gateway (D5 phần 1), C4 mức 1 và 2 dạng mã.
- Một lệnh `make check` chạy giống hệt ở máy và ở CI, chặn lỗi định dạng, lint, lỗ hổng, bí mật, tài liệu hỏng, sơ đồ hỏng, lệch toolchain.
- Một lệnh `make lab-up` dựng lab đầy đủ trong dưới 5 phút và tự kiểm lab đúng như thiết kế.
- Đo đạc đầu tiên về ClickHouse trên 10 triệu dòng, so DDL hiện tại với DDL `JSON` của RFC-0001.
- Việc theo dõi trong `.scratch/phase-0/`, giấy phép tạm, hồ sơ câu hỏi pháp lý, và một retro.

## User Stories

**Quy trình làm việc**

1. Là ddevtk, tôi muốn commit thẳng `main` và Claude push ngay sau mỗi commit đã xanh, để không mất công tạo nhánh và PR khi chỉ có một người.
2. Là ddevtk, tôi muốn quy ước commit thẳng `main` được ghi trong CLAUDE.md, `plan.md` và quy trình kỹ thuật, để agent sau không quay lại quy tắc PR cũ.
3. Là ddevtk, tôi muốn mỗi việc 0.x là một tệp trong `.scratch/phase-0/issues/` có dòng `Status:`, để nhìn thư mục là biết tiến độ.
4. Là ddevtk, tôi muốn commit xong việc ghi đường dẫn tệp issue và đổi `Status:` trong cùng commit, để lịch sử git cho biết việc nào xong lúc nào.
5. Là ddevtk, tôi muốn Claude là tác giả và tôi là người duyệt duy nhất, ghi "Chấp nhận (ddevtk, ngày)", để quy trình "người duyệt khác tác giả" vẫn có nghĩa khi làm một mình.
6. Là ddevtk, tôi muốn việc nào chỉ tôi quyết được thì Claude hỏi theo vòng kèm đề xuất, để tôi trả lời nhanh mà không bị tự quyết thay.
7. Là ddevtk, tôi muốn sổ nợ có TD-01, TD-02 từ đầu, để nợ biết trước không bị quên.
8. Là ddevtk, tôi muốn 11 tiêu chí "đủ thiết kế" nằm trong khuôn LLD và khuôn RFC thay vì PR template, để danh sách vẫn được dùng khi không có PR.
9. Là người báo lỗ hổng, tôi muốn `SECURITY.md` chỉ cách báo riêng tư qua GitHub, để không phải công khai lỗ hổng và không cần email cá nhân của ddevtk.

**CI và `make check`**

10. Là ddevtk, tôi muốn `make check` ở máy chạy đúng tập kiểm mà CI chạy, để "xanh ở máy" nghĩa là "xanh ở CI".
11. Là ddevtk, tôi muốn CI chạy trên mỗi lần push lên `main` và xong trong dưới 5 phút, để biết ngay commit vừa push có làm hỏng gì không.
12. Là ddevtk, tôi muốn golangci-lint chạy theo cấu hình ở quy tắc code, gồm `depguard` cấm client ngoài danh sách của ADR-0001 và ADR-0004, để quyết định kiến trúc được máy giữ (F-01, F-02).
13. Là ddevtk, tôi muốn govulncheck chặn phụ thuộc có lỗ hổng đã biết, để không đưa lỗ hổng vào `main` (F-09, T-10).
14. Là ddevtk, tôi muốn gitleaks chặn bí mật lỡ commit, để token hay khoá không lọt vào lịch sử git (T-11).
15. Là ddevtk, tôi muốn actionlint và zizmor kiểm chính các workflow, và mọi action được pin theo SHA, để CI không thành đường tấn công chuỗi cung ứng (T-10).
16. Là ddevtk, tôi muốn markdownlint với cấu hình nới chỉ bắt lỗi cấu trúc, để 11 nghìn dòng tài liệu tiếng Việt có bảng rộng không làm CI đỏ vì lý do vụn vặt.
17. Là ddevtk, tôi muốn mọi sơ đồ Mermaid trong tài liệu được kiểm là dựng được, để sơ đồ hỏng không nằm im trong LLD.
18. Là ddevtk, tôi muốn `structurizr validate` chạy trên C4 dạng mã, để sơ đồ kiến trúc luôn hợp lệ (F-10).
19. Là ddevtk, tôi muốn CI đỏ khi phiên bản Go ở module chính, module công cụ và CI lệch nhau, hoặc khi phiên bản đó hết hỗ trợ, để toolchain không trôi.
20. Là ddevtk, tôi muốn repo chạy Go 1.27 (toolchain 1.27.5), để đúng quy tắc code và có các tính năng đã chọn.

**Lab**

21. Là ddevtk, tôi muốn `make lab-up` dựng Kafka 3 broker KRaft, ClickHouse, PostgreSQL, Prometheus, Grafana, Jaeger trên một máy, để thử mọi thứ mà không dựng tay.
22. Là ddevtk, tôi muốn lab dùng project name riêng và cổng theo bảng cổng, với ClickHouse native ở 19001 và Ingest HTTPS ở 8444, để không đụng flashsale và ext-lab đang chạy trên cùng máy.
23. Là ddevtk, tôi muốn mọi image lab ghim theo digest (ClickHouse 26.8 LTS, PostgreSQL 18, Kafka 4.x mới nhất), để lab hôm nay và lab tháng sau giống nhau.
24. Là ddevtk, tôi muốn `make lab-up` tự kiểm sau khi dựng: mọi dịch vụ healthy, nghe đúng cổng, đúng phiên bản, Kafka áp RF 3 và `min.insync.replicas=2`, để biết lab đúng thiết kế chứ không chỉ "đã chạy".
25. Là ddevtk, tôi muốn `make lab-up` báo tổng thời gian, để kiểm được tiêu chí thoát dưới 5 phút.
26. Là ddevtk, tôi muốn `make lab-certs` sinh CA lab và chứng chỉ nguồn mẫu, để Phase 1 thử mTLS ngay.
27. Là ddevtk, tôi muốn `make lab-down` dọn sạch lab, để giải phóng ổ (máy còn khoảng 41 GB).

**Tài liệu nền**

28. Là ddevtk, tôi muốn PRD một trang tổng hợp từ tổng quan và HLD mà không thêm tính năng mới, để có một trang trả lời "xây gì, cho ai".
29. Là ddevtk, tôi muốn D2 nhận NFR-01..18 với giả định 50k EPS, 600 byte, 200 tenant ghi rõ là giả định sẽ ước lại sau Phase 2, để NFR có số mà không giả vờ đã biết quy mô thật.
30. Là ddevtk, tôi muốn D4 định nghĩa đọc chéo tenant theo tập tenant được cấp, để analyst của đơn vị vận hành tra nhiều tenant hợp lệ mà NFR-09 vẫn đo được.
31. Là ddevtk, tôi muốn D4 ghi mỗi cụm có đúng một đơn vị vận hành và không có cấp trên tenant, để không ai thiết kế nhầm cho nhiều MSSP chung cụm.
32. Là người dùng của tenant, tôi muốn đăng nhập cùng console và xem cảnh báo, vụ việc, báo cáo của tenant mình, bình luận trên vụ việc, để theo dõi SOC làm gì cho mình mà không cần cổng tự phục vụ.
33. Là ddevtk, tôi muốn D4 có sơ đồ vòng đời tenant (Hoạt động, Tạm ngừng, Đã xoá) với hệ quả cho nhận log, luật, tra cứu, cảnh báo, để các LLD áp cùng một nghĩa.
34. Là ddevtk, tôi muốn D5 phần 1 liệt kê T-01..T-20 ở biên Internet → Ingest Gateway, mỗi mối có biện pháp và nơi kiểm, để LLD Phase 1 có danh sách đe doạ phải chặn.
35. Là ddevtk, tôi muốn C4 mức 1 và 2 viết bằng mã khớp HLD mục 6–7, để sơ đồ không lệch kiến trúc.
36. Là ddevtk, tôi muốn khoá CEF trong 06-2 được đối chiếu với những gì ext_edr thật sự phát ra, để hợp đồng ext_edr không chỉ đúng trên giấy.

**Quyết định cần duyệt**

37. Là ddevtk, tôi muốn bốn ADR nền được sửa đúng theo vòng 2 rồi ghi Chấp nhận, để đạt tiêu chí thoát 1.
38. Là ddevtk, tôi muốn 06-4 và `GLOSSARY.md` khớp ADR-0003 về dải IP, để không còn mâu thuẫn trong thiết kế.
39. Là ddevtk, tôi muốn duyệt ADR-0005..0009, HLD và LLD Phase 1 bằng một vòng hỏi khi tới lượt, để quyết định nhanh mà vẫn bị chất vấn.
40. Là ddevtk, tôi muốn HLD 0.2 được áp vào các LLD Phase 1 sau khi duyệt, để Phase 1 không mở đầu bằng LLD còn dòng "chưa sửa theo".

**Đo đạc, pháp lý, kết thúc**

41. Là ddevtk, tôi muốn nạp 10 triệu dòng `loggen` vào ClickHouse của lab và đo kích thước, tỉ lệ nén, 3 truy vấn mẫu và một truy vấn lọc theo trường chưa trích, cho cả DDL hiện tại lẫn DDL `JSON`, để có số liệu đầu tiên cho 06-1, VM-1 và RFC-0001.
42. Là ddevtk, tôi muốn một `LICENSE` độc quyền tạm thời, để repo có trạng thái pháp lý rõ trong lúc chờ luật sư, và vẫn mở được về sau.
43. Là ddevtk, tôi muốn danh sách câu hỏi CMP-04, CMP-06 có người phụ trách và hạn trước Phase 7, để việc pháp lý không bị để tới phút cuối.
44. Là ddevtk, tôi muốn cuối phase đi qua từng tiêu chí thoát kèm bằng chứng và viết retro, để biết thật sự đã xong hay chưa.

## Implementation Decisions

**Thứ tự:** hạ tầng repo (0.10, 0.11, 0.7, 0.8, 0.13), rồi tài liệu (0.2, 0.4, 0.3, 0.6), duyệt chen vào khi ddevtk có thời gian (0.1 trước, rồi 0.12 và 0.5, rồi 0.14), spike 0.9 và pháp lý 0.15 cuối cùng.

**Theo dõi việc**

- Mỗi việc 0.1–0.15 là một tệp issue, số tệp trùng số việc. `Blocked by:` theo cột phụ thuộc của kế hoạch triển khai: 0.7 chờ 0.11; 0.3, 0.4 chờ 0.1; 0.9 chờ 0.8; 0.12 chờ 0.5; 0.13, 0.14 chờ 0.12.
- Việc chỉ ddevtk làm được (0.1 bước chấp nhận, 0.5, 0.12, 0.15 bước chọn người và hạn) mang `Status: ready-for-human`; còn lại `ready-for-agent`.
- Nghiệm thu 0.10 sửa thành sổ nợ cùng thư mục `.scratch/phase-0/`; không có milestone, nhãn hay issue GitHub. Nghiệm thu 0.13 sửa thành: khuôn LLD và RFC có 11 tiêu chí, `SECURITY.md`, các README của ADR và RFC; không còn `CODEOWNERS` hay PR template.

**`make check` là cổng duy nhất**

- Mọi kiểm mới là một target `make` riêng (lint Go, lỗ hổng, bí mật, workflow, Markdown, Mermaid, Structurizr, toolchain), và `make check` gọi tất cả. Workflow CI chỉ gọi `make check`, không lặp lại logic kiểm.
- Công cụ được ghim phiên bản trong module công cụ riêng hoặc theo digest image. Không cài theo "latest" ở CI.
- Kiểm toolchain so ba nguồn: chỉ thị `go`/`toolchain` của module chính, của module công cụ, và phiên bản Go mà CI dùng. Đồng thời so với danh sách bản Go còn hỗ trợ. Dockerfile chưa có ở Phase 0, nên chưa nằm trong phép so; thêm vào ở Phase 1.
- markdownlint chỉ bật nhóm luật cấu trúc (tiêu đề, danh sách, khối mã); tắt độ dài dòng và các luật về bảng.
- Workflow CI chạy trên push vào `main`, quyền token tối thiểu, mọi action pin theo SHA đầy đủ.

**Lab**

- Một tệp Compose cho lab, project name `mini-siem-lab`. Cổng theo bảng ở `plan.md` mục 7 sau khi đổi ClickHouse native sang 19001 và Ingest HTTPS sang 8444; mọi chỗ trong tài liệu nhắc hai cổng cũ đều sửa.
- Kafka 3 broker KRaft, cấu hình mặc định ở broker: `min.insync.replicas=2`, `default.replication.factor=3`, `unclean.leader.election.enable=false`, mỗi broker một `broker.rack` khác nhau.
- ClickHouse một node 26.8 LTS; PostgreSQL 18; Prometheus, Grafana, Jaeger theo bảng cổng. Mọi image ghim digest.
- Target kiểm lab là một script độc lập, gọi được riêng, và `make lab-up` gọi nó ở cuối. Script trả mã khác 0 khi bất kỳ kiểm nào hỏng, in rõ kiểm nào hỏng. Script tạo một topic thử rồi đọc lại cấu hình thật của topic, không chỉ đọc cấu hình broker.
- `make lab-certs` sinh CA lab và chứng chỉ nguồn mẫu vào thư mục bị `.gitignore`; khoá CA lab không bao giờ được commit.

**Go 1.27:** chỉ thị `go 1.27` và `toolchain go1.27.5` ở cả module chính và module công cụ. Mã hiện có (`loggen`) phải còn xanh.

**Tài liệu**

- D1, D2, D4, D5 ở các đường dẫn đã định trong `plan.md` mục 3. Mỗi tài liệu có dòng Thay đổi và bảng Việc còn mở.
- D2 giữ nguyên mã NFR-01..18 từ HLD. HLD mục 2 chuyển thành tham chiếu tới D2 để chỉ còn một nguồn sự thật.
- D4 dùng đúng thuật ngữ trong `GLOSSARY.md`: Đơn vị vận hành, Tenant, Tenant tạm ngừng, Tenant đã xoá, Tenant nền tảng, Người dùng, Người dùng của tenant, Vai trò, Tập tenant được cấp, Đọc chéo tenant. Ma trận đọc chéo liệt kê từng loại chủ thể (người dùng của đơn vị vận hành, người dùng của tenant, token API, tài khoản dịch vụ) với từng loại dữ liệu.
- Vòng đời tenant: Tạm ngừng thì gateway từ chối log mới, luật dừng, tra cứu và xử lý cảnh báo, vụ việc đang mở vẫn được; Đã xoá thì dữ liệu huỷ theo khoá, mã không cấp lại. Đổi cột `suspended` sang `status` ghi vào Việc còn mở của 06-4, không làm ở Phase 0.
- `tong-quan.md` sửa câu "người dùng phụ" cho rõ ranh giới giữa người dùng của tenant (có ở 1.0) và cổng tự phục vụ (ngoài 1.0, ĐH#11).
- D5 phần 1 nhận T-01..T-20 từ HLD, giữ mã, thêm cột "nơi kiểm" (test, analyzer, fitness check).
- C4 bằng Structurizr DSL, mức 1 và 2, phần tử khớp tên container ở HLD mục 7.

**ADR (0.1)**, sửa thẳng vì còn Đề xuất, rồi ddevtk duyệt chấp nhận:

- ADR-0001: ghim ClickHouse 26.8 LTS làm bản tối thiểu; VM-1 chỉ còn đo hiệu năng.
- ADR-0002: ghim OCSF 1.10.0, đóng VM-13; câu "phép chiếu phẳng" thành "cách lưu ở 06-1, đang xét lại ở RFC-0001".
- ADR-0003: dải IP chỉ là danh tính khi listener UDP/TCP nằm ở mạng riêng (bản tại chỗ, VPN site-to-site của tenant). Trên Internet chỉ nhận TLS, RELP-TLS, HTTPS hoặc qua collector. 06-4 thêm cờ listener chỉ ở mạng riêng.
- ADR-0004: khách tại chỗ một máy chạy profile Lab, công bố không cam kết NFR-05; không thêm profile thứ ba. Ghi vào giới hạn công bố của HLD.

**0.6:** đọc mã ext_edr trên máy (chỉ đọc), đối chiếu khoá CEF và việc mở 5 của 06-2, ghi kết quả vào 06-2 thay cho "biên bản phản hồi". ddevtk là người phụ trách cả hai phía.

**0.9 spike:** ClickHouse của lab, 10 triệu dòng `loggen`. Hai bảng: DDL 06-1 hiện tại và DDL `JSON` của RFC-0001. Đo kích thước trên đĩa, tỉ lệ nén, thời gian nạp, 3 truy vấn mẫu của VM-1, một truy vấn lọc `firewall_rule.name`. Kết quả một dòng vào 06-1 và RFC-0001, kèm bảng chi tiết trong RFC.

**0.15:** `LICENSE` độc quyền, "All rights reserved". Danh sách câu hỏi CMP-04, CMP-06 có ddevtk là người phụ trách, hạn trước Phase 7.

## Testing Decisions

- Test tốt chỉ kiểm hành vi nhìn thấy từ ngoài: mã thoát và thông báo của `make check` hay `make lab-up`, cấu hình thật mà dịch vụ báo ra. Không kiểm nội dung tệp cấu hình.
- **Điểm kiểm 1: `make check`.** Mỗi cổng mới được chứng minh bằng một lần phá cố ý ở máy, chạy rồi hoàn tác, không commit: lệch phiên bản Go ở một module thì đỏ; thêm một chuỗi giống token thì gitleaks đỏ; một khối Mermaid sai cú pháp thì đỏ; import một client Kafka bị cấm thì `depguard` đỏ; một action không pin SHA thì zizmor đỏ. Ghi kết quả từng lần phá vào tệp issue 0.7. Sau đó một lần push thật lên `main` phải xanh trong dưới 5 phút.
- **Điểm kiểm 2: `make lab-up` và script kiểm lab.** Đường thường: trên máy đã xoá image và volume của lab, `make lab-up` xanh, báo tổng thời gian dưới 5 phút. Điểm hỏng: dừng một broker rồi chạy lại script kiểm thì script đỏ, chỉ đúng broker hỏng; đổi một cổng trong Compose thì script đỏ ở kiểm cổng.
- Tài liệu không có test riêng ngoài lint trong `make check`; nội dung do ddevtk duyệt.
- Tiền lệ trong repo: test table-driven của `loggen` chạy với `-race` qua `make check` hiện tại. Script kiểm lab theo cùng tinh thần: mỗi kiểm một dòng, một tên, một kết quả.
- Spike 0.9 là đo đạc, không phải test; kết quả là số liệu, không chặn CI.

## Out of Scope

- Mọi mã sản phẩm (Ingest Gateway, Normalizer, Event Sink…): bắt đầu ở Phase 1.
- Dockerfile, image phát hành, ký image, SBOM: Phase 1 trở đi.
- Các bước CI cần lệnh chưa tồn tại: test tích hợp, `buf` cho protobuf, kiểm migration, test nội dung, E2E. Thêm khi phase tạo ra chúng.
- Benchmark so `main`, fuzz hằng đêm, tải 50k EPS, Scorecard, Renovate.
- Chấp nhận RFC-0001: chỉ đo bước đầu ở 0.9; quyết sau spike nhiều tenant ở Phase 3.
- Đổi cột trạng thái tenant trong 06-4, cấp tổ chức trên tenant, cổng tự phục vụ.
- Chọn giấy phép mã nguồn mở.
- Diễn tập lỗi cuối phase: Phase 0 không có mã nên không có.

## Further Notes

- Máy dev có 20 nhân, 38 GB RAM, còn khoảng 41 GB trống trên ổ. Spike 10 triệu dòng và lab đầy đủ vừa đủ. Dọn lab bằng `make lab-down` sau spike.
- Trên máy đang chạy flashsale (5432, 6379, 9000, 9001, 9090, 9200…) và ext-lab (8443, có ClickHouse và Redpanda riêng). Lab mini-siem không được dùng chung mạng hay volume với hai dự án đó.
- Go mới nhất là 1.27.5; 1.26 vẫn còn hỗ trợ.
- Phase 0 dự kiến 2 tuần từ 11/12/2026.
