# DNSLog-GO

使用 Go 和 SQLite 的自托管 DNS 与协议日志平台。适合在自有或已获授权的环境中集中查看多域名的 DNS 查询、HTTP 请求、RMI 连接和 LDAP 查询记录。

## 界面预览

以下截图来自使用模拟域名与记录的本地实例。

### 登录

![DNSLog-GO 登录界面](images/login.png)

### DNS 日志

![DNSLog-GO DNS 日志界面](images/dashboard.png)

后台支持浅色、深色和跟随系统主题。侧边栏可以收起，页面会记住选择。系统日志可按域名查看 DNS 查询记录，并支持分页和定时刷新。

## 功能

- **域名与解析**：统一管理多个域名，配置独立的 A、TXT 记录和默认响应。
- **协议日志**：查看 DNS、HTTP、RMI 和 LDAP 记录，包括来源 IP、归属地和时间。
- **消息通知**：支持企业微信、钉钉和飞书 Webhook，可按域名筛选通知。
- **只读查询 API**：通过独立 API Key 分页查询指定域名的 DNS 记录。
- **访问与存储**：管理员登录使用 JWT，可选 Basic Auth 和 HTTPS。SQLite 保存记录及配置，启动时自动迁移。

## 快速开始

### 1. 准备域名与配置

在域名服务商处，将待监控子域名的 NS 委派到你的 DNSLog-GO 服务器。确认服务器可接收 UDP 53 流量。

~~~bash
cp -n config.example.yaml config.yaml
~~~

编辑本地 `config.yaml`，填写 `Admin.username` 和 `Admin.password`。启用 Basic Auth 时也需填写该组账户信息。运行配置、API Key 和 Webhook 密钥均保存在部署环境中，仓库提供空白配置模板。

| 配置项 | 用途 |
| --- | --- |
| `Http.port` | 管理端端口，默认 `8010` |
| `Http.consoleDisable` | 关闭管理页面，保留 API |
| `Https.enable` | 在管理端口启用 HTTPS，证书在每次启动时生成 |
| `BasicAuth.enable` | 启用管理端额外认证 |
| `Dns.ARecord` | 配置应用到已启用域名的静态 A 记录 |
| `Dns.nameServers` | 按域名配置权威 NS，详见配置模板 |
| `MultiProtocol` | 控制 HTTP、RMI、LDAP 监听，数据库内的服务设置优先 |

### 2. 启动服务

**Go 1.24 或更高版本**

~~~bash
go build -trimpath -o dnslog-go ./cmd/server
sudo ./dnslog-go
~~~

在包含 `config.yaml` 的目录运行服务。Linux 上绑定 UDP 53 所需的权限取决于部署方式。

**Docker Compose**

~~~bash
mkdir -p data
touch data/dnslog.db
docker compose run --service-ports --rm dnslog
~~~

如果数据库里还没有域名，首次启动会在终端提示输入一个域名。完成初始化并退出交互进程后，可以用 `docker compose up -d` 后台运行。数据库由 `data/dnslog.db` 持久化。

管理端默认使用 [http://127.0.0.1:8010/login](http://127.0.0.1:8010/login)。开启 `Https.enable` 后，使用 HTTPS 并配置客户端信任的证书。

### 3. 查看记录

在「管理 → 域名管理」中添加或启用域名，在「记录配置」或「默认解析」中设置响应。通过「DNS 查询」查看对应域名的记录，在「管理 → 系统日志」中切换协议或开启自动刷新。

## DNS 查询 API

在「管理 → API Key」中创建密钥。密钥明文只显示一次，数据库保存摘要和用于识别的前缀。请求使用 `X-API-Key` 请求头，示例从本地环境变量读取密钥。

~~~bash
curl --header "X-API-Key: $DNSLOG_API_KEY" \
  'http://127.0.0.1:8010/api/v1/dns-records?domain=logs.example.com&page=1&page_size=20'
~~~

- `domain` 必填，为后台中已启用的域名。
- `query` 可选，用于精确匹配完整查询名。
- `page` 默认 1，`page_size` 默认 20，最大 100。

## 存储与维护

运行目录中的 `dnslog.db` 存放域名、解析规则和日志。数据库启用 WAL，并为 DNS 记录查询和按域名分页维护索引。仓库的 `deploy/` 提供可选的数据保留、索引维护和日志轮转配置。

## 开发验证

~~~bash
go test ./...
go vet ./...
go build -buildvcs=false ./cmd/server
~~~

## 许可证

[MIT](LICENSE)
