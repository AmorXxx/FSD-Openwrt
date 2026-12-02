# NAS 合并部署

将日志接收、查询登录与 PCAP 解析放进一个 `fsd-nas` 容器，MySQL、SFTP、WireGuard 保持独立。接收端口 18080、内部查询端口 18081 和 `/analysis/` 地址不变。设备无需修改上传配置。

三个独立进程由 supervisor 管理，退出后按 1–30 秒退避单独重启；容器停止时结束三个进程及其子进程。健康检查验证进程存活及接收/登录 HTTP，不代表数据库写入或解析已完成。数据库不可用时解析仍会重试，查看查询页的解析状态判断实际进度。

## 新安装

先按 [数据库部署说明](../nas-mysql/README.md) 和 [分析服务准备步骤](../nas-analysis/README.md) 配置数据库、账号、TLS、输入目录、状态目录及查询登录目录。运行数据库迁移后，在 `nas-mysql` 目录执行：

```sh
docker compose -f compose.yaml -f ../nas-bundle/compose.integrated.yaml build receiver
docker compose -f compose.yaml -f ../nas-bundle/compose.integrated.yaml up -d
```

`mysql_ingest_password.txt`、`upload_token.txt` 与分析/查询凭据都需允许 `ANALYSIS_GID` 读取（组权限 640），CA 也需可读；状态和登录目录归属 `ANALYSIS_UID:ANALYSIS_GID`，权限 700。不要将秘密加入镜像或 Git。

## 从独立容器迁移

先备份实际 Compose、环境配置、登录目录和凭据，构建新镜像，再停止原 receiver、analysis、query；使用合并配置启动 receiver。不要同时运行两个解析进程或两个查询实例。验证上传入口、原账号登录和解析状态后，再禁用旧容器的自动重启。不要执行 `down -v`，不需要清空数据库或重新生成密码。

后续启动、更新均使用合并配置，不再叠加旧 `compose.analysis.yaml`。回退时先停止合并容器，再使用备份的原 Compose 启动三个服务。容器重启会使查询会话失效，密码和数据库记录保留。

默认非 root 运行、只读根文件系统，输入 PCAP 和密钥只读挂载。三个进程继续使用不同 SQL 权限，但共享容器用户、秘密挂载和 3 GiB 内存上限；这不是进程间的安全或内存隔离。解析负载没有减少，容器整体更新或内存耗尽仍可能影响全部进程。CPU 限额默认不设置，以兼容不支持该功能的群晖内核。
