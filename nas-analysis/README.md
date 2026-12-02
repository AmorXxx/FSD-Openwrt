# NAS 流量解析与查询

MU300 上传 PCAP；FSD 上传 TLS 会话密钥和轻量事件。NAS 使用 TShark 合并解析分段文件，保存连接与可识别 HTTP 请求，查询页面统一展示三种来源。解析不了的流量仍保留地址、端口、时间、双向帧字节数、重传、RST、可见 SNI/ALPN、DNS 推测关联等。DNS 关联限定同一客户端和响应 TTL，不能保证共享 IP 的域名唯一。连接上下行按首次观察到的端点方向统计；中途开始抓包时，不能据此保证哪一端是客户端。

## 组成与数据含义

- `worker.py`：扫描已封存 `.pcap/.pcapng`，忽略 `.part`；读取 `.keys/.log/.keylog`。输入只读，不删除 PCAP 或密钥。`mergecap` 按时间合并，然后 TShark 双遍解析 TCP/TLS/HTTP/HTTP2。
- `parser.py`：保留无法解密的连接；按 HTTP/2 流区分请求与响应。只有观察到完整请求结束且未发现相关截断/缺口，才标为 `complete`。这是抓包解析完整性，不代表服务端响应成功，也不代表绝对没有漏包。
- `query.py`、`web/`：独立只读页面。支持时间、IP、域名、路径、类型和状态筛选、分页、正文预览/下载、解析状态。正文预览最多 4096 字节，下载返回实际保存的字节。页面明确标注正文未保存或解析不完整。
- FSD `include_request_body: false` 为默认值：轻量上传 `event_unix_ms`、接口、计划执行动作、读取字节数和三种既有 success 状态，正文不上传。保留本地 CSV 独立开关；要求独立完整记录时开启“同时上传完整请求体”。既有上传总开关、CSV 和 TLS 密钥开关仍默认关闭。
- `planned_action` 表示命中后准备返回 JSON / 关闭 HTTP/1 / 重置 HTTP/2，不冒充客户端已经收到响应。没有命中本地路由或原站透传的数据由 PCAP 补充；原站透传的密钥不由 FSD 产生。
- FSD 事件与 PCAP 请求保留独立记录。详情按设备、源地址/端口、方法、路径和 ±2 秒时间列出候选关联，不能作为精确一一对应。设备与 NAS 应开启 NTP。

## 数据库

`schema.sql` 只新增表，不重建现有 `fsd_request_events`，不改原来的主键或清空记录：

- `fsd_event_details`：轻量事件扩展元数据，和既有事件原子写入；事件 UUID 仍用于上传重试去重。
- `fsd_traffic_records`：自增主键，连接 / HTTP 请求分行，稳定内容标识用于解析重试去重。
- `fsd_capture_files` / `fsd_capture_sets`：原始文件与解析输入集合，详情可追溯文件。
- `fsd_analysis_status`：运行 / 等待 / 错误与统计。

同一采集批次新输入到达后，会重放保留的文件。通过事务更新当前解析快照；旧输入顺序产生的过时记录标为 superseded，不在默认查询中重复显示。解析失败回滚，继续展示最后一次成功结果。新 PCAP 和晚到密钥都会触发重试。

账号权限分开：现有 `fsd_ingest` 仅 INSERT 两张 FSD 事件表；`fsd_analysis` 仅 SELECT/INSERT/UPDATE 解析相关表；`fsd_query` 仅 SELECT。查询登录使用 admin 账号和密码，首次设置令牌独立于上传令牌，不能用设备上传令牌浏览日志。数据库连接继续验证 TLS 证书和主机名。

## 首次准备 / 现有 NAS 升级顺序

以下是供后续部署执行的步骤。代码修改本身不会执行这些操作。

1. 保持现有 MySQL 数据卷和凭据。将此目录与 `nas-mysql` 一起放在 NAS，保留二者相对位置。先备份数据库；不要删除数据卷，也不要重新生成已有密码。
2. 将 `.env.example` 中的字段追加到 **`nas-mysql/.env`**，改成真实路径。PCAP_DIR 与 KEYLOG_DIR 指向现有隔离 SFTP 的落盘目录，不需要更改 MU300 上传路径。一个分析实例对应一个 DEVICE_ID，多个设备需独立输入目录、状态目录和实例，不能把无法区分来源的 PCAP 混在同一目录。
3. 创建 QUERY_AUTH_DIR（权限 700、归属 ANALYSIS_UID/GID）及 ANALYSIS_STATE_DIR，给予 ANALYSIS_UID/GID 写权限；给予分析用户对 PCAP、密钥目录的读取和目录遍历权限。不要给查询容器挂载原始抓包或密钥。既有 SFTP 新上传文件也必须对该组可读。
4. 在 NAS 上执行 `ANALYSIS_GID=1000 sh nas-analysis/prepare.sh`（按实际 GID 修改）。脚本使用现有 MySQL 容器 root secret，在标准输入中执行增量 SQL、创建专用账号并收紧权限。新 secrets 和 DB 公有 CA 设为该组可读；root 密码和服务器私钥不改变。脚本不会启动或重启服务。Docker Compose 的 secrets 用宿主文件挂载，务必保证实际 UID/GID 能读对应文件。
5. **迁移成功后再更新接收服务**，否则新接收服务缺少扩展表将返回 503、设备保留待传事件。在 `nas-mysql` 执行：

```sh
docker compose -f compose.yaml -f ../nas-analysis/compose.analysis.yaml config --quiet
docker compose -f compose.yaml -f ../nas-analysis/compose.analysis.yaml up -d --build receiver analysis query
```

6. 合并 Compose 会让接收服务在现有 HTTPS 接收域名的 `/analysis/` 下转发查询页，不需新增公网端口或证书。原有 `/v1/events` 保持不变。也可为查询服务单独配置域名，反向代理到 `http://127.0.0.1:18081` 根路径。查询端只监听本机。
7. 打开查询域名，首次使用 `nas-mysql/secrets/query_token.txt` 验证并设置 admin 的密码（至少 10 个字符）。以后使用账号密码登录，原令牌不再授权查询。登录会话有效 12 小时，刷新页面可继续使用；支持退出和修改密码，修改密码会使其他会话失效。反向代理须启用 HTTPS 并保留 Cookie / Set-Cookie。

密码以加盐 PBKDF2-SHA256 哈希保存在 `QUERY_AUTH_DIR/account.json`（默认 `nas-mysql/query-auth/account.json`），须保留该目录，归属 ANALYSIS_UID / ANALYSIS_GID，权限 700。会话仅存在服务内存，重启查询容器后须重新登录。每分钟最多 5 次失败登录。上传令牌、数据库密码不受影响。忘记密码时，由 NAS 管理员停止 query，备份并移走 account.json，再启动 query，使用首次设置令牌重新设定；不要删除数据库。
8. MU300 上独立开启所需的抓包、TLS 密钥和 NAS 事件上传开关；完整请求体默认不重复上传。修改 TLS 密钥开关后，需要客户端建立新 TLS 连接。

自启由 Compose 的 `restart: unless-stopped` 管理。不要将测试脚本连接到正式数据库；`tests/test_integration.py` 会清空测试库对应表，只能用于一次性容器。

## 容量与边界

这是可重放、保守判定的第一版解析流程，不是无限增长的实时流处理系统。

- 每 60 秒检查输入。当前批次默认最多 4 GiB PCAP、64 MiB 密钥文件、10 万连接/请求，单次解析 30 分钟超时。达到限制会明确报错、保留原文件和上次结果，不静默丢弃。扫描状态和错误在查询页面显示。
- 容器默认 2 GiB 内存；合并文件占用状态目录磁盘，至少预留一个批次大小的额外空间。TShark 对复杂/长连接可能需要更多内存和时间。输入增长后重新解析耗时会增加。
- 解出的正文使用可配置 `MAX_BODY_BYTES`（默认 64 MiB）作为单条及本次解析累计正文内存预算。超限请求**不保存截断正文**，保留元数据并标为 partial、`body_omitted=parser_body_limit`。需要无条件完整留存的关键请求应保留 FSD 完整正文上传。提高限制时同时评估容器内存及 MySQL max_allowed_packet。
- 一批采集结束且相关连接关闭后，可归档 PCAP/密钥并切换到新的 `ANALYSIS_SERIES`（字母数字、下划线或短横线）。新批次使用独立子目录和状态检查点；旧批次数据库记录仍可查。不要直接删除活跃批次原文件：发现删除会停止更新并报错，防止已解析内容被降级。跨批次长连接可能缺少握手，需要保留完整同批次抓包或在新批次重新建连。
- PCAP 必须覆盖客户端实际经过的接口。丢包、中途抓包、硬件加速绕过接口、缺失握手和分段尚未上传都可能使解析不完整。HTTP/3、WebSocket 和其他应用协议当前仅做可观察连接信息，未实现消息正文入库。
- FSD 仅能提供自己终止的 TLS 会话密钥；原站透传、其他设备的 TLS 不会因此自动解密。ECH 等情况下也可能看不到真实 SNI。
- 新事件使用 epoch 毫秒统一时间。旧记录只有设备本地时间，通过 `LEGACY_UTC_OFFSET_SECONDS`（默认 +08:00）推算；需按旧设备实际时区调整，历史夏令时无法仅凭旧字段准确恢复。时间查询和显示采用浏览器时区。

## 开发验证

`python tests/test_parser.py` 测试未知 TLS、HTTP/1 正文、HTTP/2 交错流、响应隔离、缺失 END_STREAM、丢包降级和预算限制。`tests/live_capture.py` 在一次性 Linux 容器里生成测试证书、真实 TLS 1.3 会话和 PCAP，验证晚到密钥及分段合并。需要 tshark、mergecap、editcap、tcpdump、openssl、Python h2，并仅为测试容器开放 NET_RAW。

`tests/test_integration.py` 仅用于空的一次性 MySQL 数据库，覆盖入库、重复上传、重解析去重、鉴权、正文下载、失败回滚、晚到密钥和缺失文件。测试 PCAP、测试密钥不进入源码仓库。

解析参数依据 [TShark 文档](https://www.wireshark.org/docs/man-pages/tshark.html) 与 [Wireshark TLS 密钥日志说明](https://wiki.wireshark.org/TLS/)。

### DNS 识别

普通 UDP/TCP DNS 报文按实际协议字段识别，查询列表显示 `pcap / dns`、查询域名、类型及最后一条报文的响应摘要（如 NOERROR、NXDOMAIN、REFUSED 和 A/AAAA/CNAME 结果），状态为“已识别 DNS”。只有端口 53 而无 DNS 协议字段的流量仍保留为未识别。

记录仍按传输连接归集，不把多次查询冒充单个事务；列表域名和摘要取最后观察到的 DNS 报文。详情保留最多 64 条报文及 32 个去重名称，超出显示省略数量。仅看到查询时显示“此包无响应”，不据此断言服务端超时；响应 TC 标志单独注明。DNS 是明文协议，不依赖 TLS 密钥。识别到 DNS 不代表抓包完整。

解析器升级会在下次扫描重新解析仍保留的 PCAP，原有数据库表无需迁移；原始文件已删除时无法补回历史解析信息。
