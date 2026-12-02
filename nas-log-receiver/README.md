# HTTPS 事件接收

可部署的接收服务、MySQL Compose、初始化脚本与说明位于 ../nas-mysql/。本目录 schema.sql 是表结构源文件，部署包 initdb/10-schema.sql 保持相同内容。

最终链路为 MU300 HTTPS → 群晖反向代理 → 127.0.0.1:18080 接收服务 → 127.0.0.1:13306 MySQL。两个 NAS 容器使用 host 网络；不使用 macvlan，不开公网 MySQL。

success 枚举为 TLS_HANDSHAKE_FAILED、REQUEST_INCOMPLETE、REQUEST_RECEIVED。混合模式默认不上传正文，主表 request_body 为 NULL，fsd_event_details 记录正文读取字节数及是否上传。开启完整正文后以 LONGBLOB 保存原始字节，TLS 失败时为 NULL。完整接收后主动终止流仍属于 REQUEST_RECEIVED。UUID 主键用于重传去重；写库账号仅 INSERT。

设备上传配置独立于业务 YAML：/etc/fsd/event-upload.json，启用后采用 64 MiB 内存队列，不写新的 CSV。缓存不足继续接口服务，统计丢失；未提交的内存事件不会在设备重启后保留。详细部署与状态说明见 ../nas-mysql/README.md。

已有数据库升级需先运行 ../nas-analysis/prepare.sh 的增量迁移，再更新 receiver。新数据库初始化已包含扩展表。NAS 解析及查询说明见 ../nas-analysis/README.md。
