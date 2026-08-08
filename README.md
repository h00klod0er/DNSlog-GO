# DNSLog-GO

一个使用 Go 编写的自托管 DNSLog 与多协议回连监控平台。它面向多人协作和多项目测试场景，不仅可以记录 DNS、SSRF、RMI 和 LDAP 请求，还能统一管理多个测试域名、精细控制各域名的解析规则，并把新记录实时推送到团队通知渠道。

> 请勿将本项目用于未授权测试。直接暴露到公网前，请修改所有默认凭据，并通过防火墙限制管理端口的访问来源。

## 核心特点

- **多域名集中管理**：一套服务可以同时接入多个 DNSLog 域名，支持在线添加、启用、停用和删除，查询记录时可按域名切换，避免不同项目的数据混在一起。
- **按域名控制解析**：可以为指定域名配置独立的 A/TXT 记录和默认解析结果；未命中精确规则时也能按域名决定响应地址，适合多环境、多目标并行验证。
- **团队消息推送**：原生支持企业微信、钉钉和飞书机器人 Webhook，可分别设置检查间隔和关注域名；钉钉支持加签密钥。
- **多协议回连监控**：除标准 DNS 查询外，还能记录 SSRF HTTP 请求、Java RMI 连接和 LDAP 查询，并为各协议生成定期轮换的随机路径前缀。
- **Web 与自动化 API**：既有可视化管理后台，也能创建独立 API Key，通过分页接口查询指定域名的 DNS 回显记录，便于接入扫描器、CI 或内部平台。
- **安全与部署能力**：管理端使用 JWT 登录，可叠加 Basic Auth；可选择内存自签 HTTPS；SQLite 数据自动迁移，支持源码和 Docker 部署。

## 界面预览

![DNSLog-GO 登录界面](images/login.png)

![DNSLog-GO DNS 查询管理界面](images/dashboard.png)

## 功能清单

- 多域名管理，可分别启用、停用并筛选查询记录
- 为不同域名设置 A/TXT 记录和默认解析配置
- DNS 查询记录、来源 IP、归属地和时间展示
- SSRF HTTP、Java RMI、LDAP 回连监控
- 企业微信、钉钉、飞书 Webhook 告警，可选择关注域名和检查间隔
- 管理后台 JWT 登录，可选 Basic Auth 二次保护
- 独立 API Key，供自动化工具分页查询 DNS 回显记录
- 可选 HTTPS；每次启动生成新的内存自签名证书
- SQLite 本地存储与自动数据库迁移

## 运行要求

- Go 1.24 或更高版本，或 Docker 24+/Docker Compose v2
- 一台拥有公网 IPv4 的 Linux 主机
- 一个可以修改 NS 记录的域名
- 公网部署时至少开放 UDP `53` 和管理端口；启用多协议监控时还需开放对应 TCP 端口

默认端口如下：

| 用途 | 协议 | 端口 |
| --- | --- | ---: |
| DNS | UDP | 53 |
| Web 管理端 | HTTP/HTTPS | 8010 |
| SSRF 监控 | HTTP | 8001 |
| RMI 监控 | TCP | 1099 |
| LDAP 监控 | TCP | 389 |

## 1. 准备域名

假设待使用的域名是 `dnslog.example.com`，服务器公网 IP 是 `1.2.3.4`，需要让该域名的 NS 查询最终指向这台服务器。

一种不需要自行维护 NS 主机名 A 记录的做法，是在域名服务商处设置：

```text
dnslog.example.com  NS  ns1.1.2.3.4.nip.io
dnslog.example.com  NS  ns2.1.2.3.4.nip.io
```

也可以使用自己创建并配置了 Glue/A 记录的 NS 主机名。NS 修改通常需要一段时间传播，可先检查：

```bash
dig NS dnslog.example.com
dig @1.2.3.4 test.dnslog.example.com A
```

请确认云安全组、防火墙和主机网络均允许 UDP 53。项目当前 DNS 服务监听 UDP 53，因此在 Linux 上通常需要 root、容器特权模式或相应的低端口绑定能力。

## 2. 配置

复制或直接编辑仓库根目录的 `config.yaml`：

```yaml
Http:
  host: 0.0.0.0
  port: 8010
  consoleDisable: false

Https:
  enable: false

Admin:
  username: admin
  password: change-me-now

BasicAuth:
  enable: false
  username: gateway
  password: change-this-too

Dns:
  ARecord:
    www: 127.0.0.1

MultiProtocol:
  enable: true
  ssrfPort: 8001
  rmiPort: 1099
  ldapPort: 389
```

配置项说明：

- `Http.port`：管理页面端口。`Http.host` 当前保留用于配置兼容，服务实际监听所有网卡。
- `Http.consoleDisable`：设为 `true` 时不注册 Web 页面，仅保留 API。
- `Https.enable`：开启后，管理端在 `Http.port` 上只提供 HTTPS，不再同时提供 HTTP。
- `Admin`：管理后台登录账号。部署前务必修改示例密码。
- `BasicAuth.enable`：是否在 JWT 之外再启用 Basic Auth；旧配置未填写 `enable` 时默认为开启。
- `Dns.ARecord`：静态子域名到 IPv4 的映射，会应用到所有已启用域名。
- `MultiProtocol`：控制 SSRF、RMI、LDAP 监听及端口。

域名、解析规则、多协议设置、通知和 API Key 会保存在运行目录的 `dnslog.db` 中。首次启动且数据库内没有域名时，程序会在终端提示输入至少一个域名。

## 3. 源码启动

Linux 上的 UDP 53 是低位端口，下面以 `sudo` 为例。先构建，再从包含 `config.yaml` 的项目根目录运行：

```bash
go mod download
go test ./...
go build -trimpath -o dnslog-go ./cmd/server
sudo ./dnslog-go
```

首次启动时输入此前委派的域名，例如：

```text
请输入DNS域名: dnslog.example.com
```

然后访问 `http://服务器IP:8010/login`，使用 `Admin` 中的账号密码登录。

## 4. Docker 启动

先准备持久化数据库文件：

```bash
mkdir -p data
touch data/dnslog.db
```

首次运行需要交互式输入域名：

```bash
docker compose run --service-ports --rm dnslog
```

输入域名并确认服务正常后，可按 `Ctrl+C` 停止；数据库已保存在 `data/dnslog.db`。以后使用后台模式：

```bash
docker compose up -d
docker compose logs -f dnslog
```

更新代码后重新构建：

```bash
docker compose up -d --build
```

## 5. 基本使用

1. 登录后进入“管理 → 域名管理”，添加或启用域名。
2. 在“记录配置”中为指定域名添加 A/TXT 记录；在“默认解析”中设置未命中规则时的响应。
3. 回到“DNS 查询”，选择域名并生成随机子域名或测试载荷。
4. 让目标系统解析该子域名，再刷新页面查看记录。
5. SSRF、RMI、LDAP 页面会显示各协议当前的随机路径前缀和回连记录；前缀会定期轮换。
6. 如需告警，在“消息提醒”中配置企业微信、钉钉或飞书机器人 Webhook。

## 6. API Key 查询

在“管理 → API Key”中新建密钥。明文只显示一次，服务端仅保存 SHA-256 摘要。

查询某个已启用域名及其子域名记录：

```bash
curl "http://127.0.0.1:8010/api/v1/dns-records?domain=dnslog.example.com&page=1&page_size=20" \
  -H "X-API-Key: dlg_your_api_key"
```

按完整查询名筛选：

```bash
curl "http://127.0.0.1:8010/api/v1/dns-records?domain=dnslog.example.com&query=token.dnslog.example.com" \
  -H "Authorization: ApiKey dlg_your_api_key"
```

参数说明：

| 参数 | 必填 | 说明 |
| --- | --- | --- |
| `domain` | 是 | 必须是管理后台中已启用的域名 |
| `query` | 否 | 完整域名筛选值，必须属于 `domain` |
| `page` | 否 | 页码，默认 1 |
| `page_size` | 否 | 每页数量，默认 20，最大 100 |

该接口只校验 API Key，不需要管理端 JWT 或 Basic Auth。

## 7. HTTPS

在 `config.yaml` 中设置：

```yaml
Https:
  enable: true
```

重启后使用 `https://服务器IP:8010`。证书在内存中随机生成，每次启动都会变化，且为自签名证书；测试客户端需要显式信任它，或仅在受控环境中使用跳过校验的选项：

```bash
curl -k https://127.0.0.1:8010/login
```

生产环境建议在服务前部署可信证书的反向代理，并限制管理端来源地址。

## 常见问题

### 启动后一直等待输入

这是首次启动流程。程序检测到 `dnslog.db` 中没有任何域名时，会要求在终端输入一个域名。守护进程或容器后台启动前，请先完成一次交互式初始化。

### DNS 查询没有记录

- 使用 `dig NS 你的域名` 检查 NS 委派是否已生效。
- 检查 UDP 53 是否开放，以及是否被 systemd-resolved、named 等服务占用。
- 确认查询名属于管理后台中已启用的域名。
- NAT 环境需要把公网 UDP 53 转发到运行本项目的主机。

### 多协议端口启动失败

检查 `8001`、`1099`、`389` 是否被其他进程占用，或在管理后台修改端口并重启多协议服务。数据库中保存的多协议设置优先于 YAML 配置。

### 修改配置后没有生效

大多数 YAML 配置需要重启服务。域名、记录、告警、API Key 和多协议配置主要保存在 SQLite 中，应在管理后台修改；不要把运行时生成的 `dnslog.db` 提交到公开仓库。

## 开发验证

```bash
go test ./...
go build -buildvcs=false ./cmd/server
```

若本机某个上级目录存在无关或异常 Git 元数据，`-buildvcs=false` 可以关闭 Go 构建信息中的 VCS 注入，不影响程序功能。

## 许可证

本项目使用 MIT License，详见 `LICENSE`。
