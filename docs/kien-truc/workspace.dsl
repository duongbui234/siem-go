// Mô hình C4 chính thức của mini-siem (D3): mức 1 ngữ cảnh hệ thống, mức 2 container.
// HLD mục 6 và 7 là bản đọc nhanh; khi hai nơi khác nhau, sửa cả hai trong cùng commit.
// `make docs-check` chạy `structurizr validate` và so tên container ở đây với HLD bảng 7.1 (F-10).
// Mỗi container là một target của binary `mini-siem` (ADR-0005); thuộc tính `target` ghi tên target,
// để từ Phase 1 F-10 so được với danh sách target đăng ký trong `internal/app`.
workspace "mini-siem" "SIEM đa tenant: nhận log, chuẩn hoá OCSF, lưu ClickHouse, phát hiện, cảnh báo và vụ việc." {

    !identifiers flat

    // Workspace chỉ mô tả một hệ thống (mini-siem); khai báo để inspector kiểm đúng phạm vi.
    configuration {
        scope softwaresystem
    }

    model {
        // Người
        analyst = person "Analyst và trưởng ca SOC" "Người dùng của đơn vị vận hành: tra cứu, xử lý cảnh báo và vụ việc trên tập tenant được cấp."
        ruleAuthor = person "Người viết luật" "Viết, chạy thử, phát hành luật và parser dạng gói nội dung."
        platformAdmin = person "Quản trị nền tảng" "Đưa tenant, nguồn, người dùng vào hệ thống; đọc kiểm toán."
        tenantUser = person "Người dùng của tenant" "Người phía khách hàng: xem cảnh báo, vụ việc, báo cáo của đúng tenant mình và bình luận."

        // Hệ thống bên ngoài
        logSource = softwareSystem "Nguồn log của khách" "Máy chủ, firewall, ứng dụng gửi log." "Bên ngoài"
        collector = softwareSystem "Collector tại khách" "OpenTelemetry Collector, tuỳ chọn, có đệm đĩa (ADR-0009)." "Bên ngoài"
        extEdr = softwareSystem "ext_edr" "Gửi cảnh báo EDR theo hợp đồng 06-2." "Bên ngoài"
        tip = softwareSystem "Nguồn tình báo mối đe doạ" "MISP, TAXII: cung cấp IoC." "Bên ngoài"
        contentHub = softwareSystem "Kho nội dung" "Phát hành gói nội dung có chữ ký (ADR-0008)." "Bên ngoài"
        notify = softwareSystem "Email, chat, ticket" "Nhận thông báo." "Bên ngoài"
        objectStorage = softwareSystem "Object storage" "Lưu Parquet dài hạn và bản gốc gói nội dung." "Bên ngoài"

        siem = softwareSystem "mini-siem" "SIEM đa tenant viết bằng Go." {
            // Nhận
            ingestGateway = container "Ingest Gateway" "Nhận mọi kênh, xác thực danh tính nguồn, gán event_id, Ack sau khi Kafka xác nhận." "Go" {
                properties {
                    "target" "ingest-gateway"
                }
            }
            kafkaBridge = container "Kafka Bridge" "Đọc topic Kafka có sẵn của khách." "Go" "Sau 1.0" {
                properties {
                    "target" "kafka-bridge"
                }
            }

            // Bus và kho
            kafka = container "Kafka" "Bus: ingest.raw, events.norm, signals, alert, *.dlq, source.heartbeat, sink.watermark, audit.counts (ADR-0004)." "Apache Kafka 4" "Kho"
            clickhouse = container "ClickHouse" "Kho sự kiện: events, signals, ioc, pipeline_counts (ADR-0001)." "ClickHouse 26.8 LTS" "Kho"
            postgres = container "PostgreSQL" "Kho điều khiển, mỗi dịch vụ một schema (ADR-0004)." "PostgreSQL 18" "Kho"

            // Xử lý
            normalizer = container "Normalizer" "Chọn parser trong phạm vi nguồn, map OCSF, làm giàu, che trường." "Go" {
                properties {
                    "target" "normalizer"
                }
            }
            eventSink = container "Event Sink" "Gom lô, INSERT bảng local với quorum, công bố watermark, đếm đã ghi." "Go" {
                properties {
                    "target" "event-sink"
                }
            }
            detectionScheduler = container "Detection Scheduler" "Luật theo lịch, correlation, luật rủi ro, đối chiếu lùi IoC, API luật." "Go" {
                properties {
                    "target" "detection-scheduler"
                }
            }
            detectionMatcher = container "Detection Matcher" "Khớp luật một sự kiện trên events.norm (ADR-0006)." "Go" {
                properties {
                    "target" "detection-matcher"
                }
            }
            correlationEngine = container "Correlation Engine" "Tương quan luồng có trạng thái theo thực thể." "Go" "Sau 1.0" {
                properties {
                    "target" "correlation"
                }
            }

            // Điều khiển
            registry = container "Tenant, Source và Asset Registry" "Tenant, nguồn, danh tính nguồn, hạn mức, tài sản, sức khoẻ nguồn." "Go" {
                properties {
                    "target" "registry"
                }
            }
            contentService = container "Content Service" "Nhận, kiểm chữ ký, kích hoạt và quay lui gói nội dung." "Go" {
                properties {
                    "target" "content"
                }
            }
            identityAccess = container "Identity & Access" "Người dùng, phiên, MFA, vai trò theo tenant, token API, kiểm toán." "Go" {
                properties {
                    "target" "iam"
                }
            }
            fleetManager = container "Fleet Manager" "Máy chủ OpAMP quản lý collector." "Go" "Sau 1.0" {
                properties {
                    "target" "fleet"
                }
            }

            // Nghiệp vụ
            alertCase = container "Alert & Case Service" "Bỏ trùng cảnh báo, vụ việc, SLA, bình luận, suppression." "Go" {
                properties {
                    "target" "alert-case"
                }
            }
            eventSearch = container "Event Search" "Dịch truy vấn sang SQL an toàn, giới hạn tài nguyên, kiểm toán." "Go" {
                properties {
                    "target" "event-search"
                }
            }
            integration = container "Integration Service" "Gửi thông báo, nhận IoC, xuất sang hệ khác." "Go" {
                properties {
                    "target" "integration"
                }
            }
            archiver = container "Archiver" "Xuất phân vùng cũ ra Parquet, khôi phục theo yêu cầu." "Go" {
                properties {
                    "target" "archiver"
                }
            }
            platformMonitor = container "Platform Monitor" "Đối soát đếm đầu-cuối, canary, đo độ trễ." "Go" {
                properties {
                    "target" "platform-monitor"
                }
            }

            // Biên người dùng
            apiGateway = container "API Gateway" "TLS biên, định tuyến /v1, hỏi Identity & Access ở mỗi yêu cầu." "Envoy"
            webConsole = container "Web Console" "Giao diện cho analyst và người dùng của tenant." "Tĩnh"
        }

        // Mức 1: ngữ cảnh
        logSource -> siem "Gửi log" "syslog TLS, RELP, HTTP; UDP/TCP chỉ ở mạng riêng"
        logSource -> collector "Gửi log" "syslog, tệp"
        collector -> siem "Gửi log có số thứ tự" "HTTP NDJSON, OTLP/HTTP"
        extEdr -> siem "Gửi cảnh báo EDR" "CEF qua syslog TLS"
        tip -> siem "Cung cấp IoC" "MISP, TAXII"
        contentHub -> siem "Phát hành gói nội dung" "trực tuyến hoặc tệp"
        analyst -> siem "Tra cứu, xử lý cảnh báo và vụ việc" "Web Console, REST"
        ruleAuthor -> siem "Viết và phát hành luật" "Web Console, REST, siemctl"
        platformAdmin -> siem "Quản trị tenant, nguồn, người dùng" "Web Console, REST, siemctl"
        tenantUser -> siem "Xem cảnh báo, vụ việc, báo cáo; bình luận" "Web Console"
        siem -> notify "Gửi thông báo" "SMTP, webhook"
        siem -> objectStorage "Lưu Parquet, bản gốc gói" "S3 API"
        siem -> collector "Quản lý cấu hình (sau 1.0)" "OpAMP"

        // Mức 2: vào và ra hệ thống
        logSource -> ingestGateway "Gửi log" "syslog TLS, RELP, HTTP; UDP/TCP chỉ ở mạng riêng"
        collector -> ingestGateway "Gửi log có số thứ tự" "HTTP NDJSON, OTLP/HTTP"
        extEdr -> ingestGateway "Gửi cảnh báo EDR" "CEF qua syslog TLS"
        tip -> integration "Cung cấp IoC" "MISP, TAXII"
        contentHub -> contentService "Phát hành gói nội dung" "HTTPS hoặc tệp .siempack"
        analyst -> webConsole "Dùng" "HTTPS"
        ruleAuthor -> webConsole "Dùng" "HTTPS"
        platformAdmin -> webConsole "Dùng" "HTTPS"
        tenantUser -> webConsole "Dùng" "HTTPS"
        integration -> notify "Gửi thông báo" "email, webhook"
        archiver -> objectStorage "Ghi Parquet" "S3 API"
        contentService -> objectStorage "Lưu bản gốc gói" "S3 API"
        fleetManager -> collector "Quản lý cấu hình" "OpAMP"

        // Mức 2: bên trong
        ingestGateway -> kafka "Ghi ingest.raw, source.heartbeat, audit.counts" "Kafka, franz-go"
        ingestGateway -> registry "Tra danh tính nguồn, nhận thu hồi" "gRPC WatchSources"
        kafkaBridge -> kafka "Ghi ingest.raw" "Kafka, franz-go"
        normalizer -> kafka "Đọc ingest.raw; ghi events.norm, ingest.raw.dlq" "Kafka, franz-go"
        normalizer -> contentService "Nhận gói parser" "gRPC WatchActivations"
        normalizer -> registry "Đọc cấu hình nguồn, tài sản" "gRPC"
        eventSink -> kafka "Đọc events.norm, signals; ghi *.dlq, sink.watermark, audit.counts" "Kafka, franz-go"
        eventSink -> clickhouse "INSERT events_local, signals_local" "ClickHouse native, clickhouse-go"
        detectionMatcher -> kafka "Đọc events.norm; ghi signals, alert" "Kafka, franz-go"
        detectionMatcher -> contentService "Nhận gói luật" "gRPC WatchActivations"
        detectionScheduler -> kafka "Đọc sink.watermark; ghi signals, alert" "Kafka, franz-go"
        detectionScheduler -> clickhouse "Chạy luật theo lịch" "ClickHouse native, clickhouse-go"
        detectionScheduler -> postgres "Việc luật, vòng đời luật" "SQL, pgx"
        detectionScheduler -> contentService "Nhận gói luật" "gRPC WatchActivations"
        correlationEngine -> kafka "Đọc events.norm; ghi alert" "Kafka, franz-go"
        alertCase -> kafka "Đọc alert" "Kafka, franz-go"
        alertCase -> postgres "Cảnh báo, vụ việc, outbox" "SQL, pgx"
        alertCase -> integration "Chuyển thông báo" "outbox"
        eventSearch -> clickhouse "Truy vấn có tenant" "siem_search, row policy"
        eventSearch -> postgres "Việc chạy nền" "SQL, pgx"
        registry -> postgres "Tenant, nguồn, outbox" "SQL, pgx"
        registry -> kafka "Đọc source.heartbeat" "Kafka, franz-go"
        contentService -> postgres "Gói, kích hoạt" "SQL, pgx"
        identityAccess -> postgres "Người dùng, phiên, kiểm toán" "SQL, pgx"
        integration -> postgres "Hàng gửi" "SQL, pgx"
        archiver -> clickhouse "Đọc phân vùng cũ" "ClickHouse native, clickhouse-go"
        archiver -> postgres "Danh mục lưu trữ" "SQL, pgx"
        platformMonitor -> kafka "Đọc audit.counts" "Kafka, franz-go"
        platformMonitor -> clickhouse "Ghi pipeline_counts" "ClickHouse native, clickhouse-go"
        platformMonitor -> postgres "Kết quả đối soát" "SQL, pgx"
        fleetManager -> postgres "Collector, cấu hình" "SQL, pgx"
        webConsole -> apiGateway "Gọi API" "HTTPS"
        apiGateway -> identityAccess "Hỏi quyền" "gRPC Check"
        apiGateway -> eventSearch "Định tuyến /v1/search" "HTTP, gRPC"
        apiGateway -> alertCase "Định tuyến /v1/alerts, /v1/cases" "HTTP, gRPC"
        apiGateway -> registry "Định tuyến /v1/tenants, /v1/sources" "HTTP, gRPC"
        apiGateway -> detectionScheduler "Định tuyến /v1/rules" "HTTP, gRPC"
        apiGateway -> contentService "Định tuyến /v1/content" "HTTP, gRPC"
    }

    views {
        systemContext siem "L1" "C4 mức 1: ngữ cảnh hệ thống." {
            include *
            autoLayout lr
        }

        container siem "L2" "C4 mức 2: container. Mỗi container Go là một target của binary mini-siem." {
            include *
            autoLayout tb
        }

        styles {
            element "Person" {
                shape person
            }
            element "Bên ngoài" {
                background #999999
                color #ffffff
            }
            element "Kho" {
                shape cylinder
            }
            element "Sau 1.0" {
                border dashed
                opacity 60
            }
        }
    }
}
