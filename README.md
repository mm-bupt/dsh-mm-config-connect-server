# dsh-mm-config-connect-server

`dsh-mm-config` 的 Gitee OAuth 单点登录中转与鉴权服务（纯 Go 标准库零第三方依赖，Docker 部署）。

## 核心特性

- **零应用信息暴露**：Gitee 的 `Client ID` 与 `Client Secret` 仅保存在本服务端数据目录，插件侧不保存、不传输任何 Gitee 应用凭据。
- **单点登录重定向**：客户端请求 `/oauth/gitee/start` 拿到一次性本服务入口地址 → 浏览器打开后由服务端 **302 重定向**至 Gitee 授权页 → 回调后服务端换取令牌暂存内存（读后即焚）→ 客户端轮询取走令牌，支持本机桌面版与远程 Web 版无缝登录，无需本机 `53198` 回环端口。
- **Token 鉴权访问控制**：所有客户端接口（`/api/client/verify`、`/oauth/gitee/start`、`/oauth/gitee/poll`、`/oauth/gitee/refresh`）均校验 `Authorization: Bearer <token>`。
- **内置管理后台（`/admin`）**：
  - 管理员密码登录（PBKDF2-SHA256 哈希 + HttpOnly Cookie + 登录防暴力破解限流 + CSRF 校验）；
  - 在线配置 Gitee `Client ID` / `Client Secret`（只写不回显）/ `Scope` / 对外基址，一键复制 Gitee 回调地址；
  - 在线生成 / 查看 / 删除客户端访问 Token（仅存 SHA-256 哈希，明文创建时仅展示一次，删除立即失效）；
  - 在线修改管理员密码。
- **安全日志与内存读后即焚**：访问日志仅记录路径，绝不记录 `code` / `state` / `access_token` / `refresh_token` / `Bearer` Token。
- **分层请求限流**：`deploy/nginx.conf.example` 内置 Nginx 层单 IP 并发连接限制（30）与分级 `limit_req` 限流（登录接口 `5r/m`、管理后台 `10r/s`、常规接口 `15r/s`，超限返回 `429`），配合 Go 应用层登录防爆破（10 次失败 / 15 分钟）与客户端接口限流。

## 快速部署（Docker + Nginx 443）

```bash
cp .env.example .env
# 可选：编辑 .env 设置 ADMIN_PASSWORD（留空则首次启动自动生成并打印在日志里）
mkdir -p data && chown -R 10001:10001 data && chmod 700 data
docker compose up -d --build
docker compose logs -f
```

随后配置 Nginx 将 443 HTTPS 反代到 `http://127.0.0.1:8080`（模板见 `deploy/nginx.conf.example`），浏览器访问 `https://<你的域名或IP>/admin` 登录管理后台：

1. 在 **Gitee OAuth 应用配置** 中复制回调地址 `https://<你的域名或IP>/oauth/gitee/callback`，填入 Gitee 第三方应用的「应用回调地址」；
2. 将 Gitee 应用的 `Client ID` 与 `Client Secret` 填入管理后台并保存；
3. 在 **客户端访问 Token 管理** 中生成 Token，复制后填入 `dsh-mm-config` 插件的 Gitee 中转配置即可。

## API 概览

| 路径 | 方法 | 鉴权 | 说明 |
| :--- | :--- | :--- | :--- |
| `/healthz` | `GET` | 无 | 健康检查 |
| `/admin` | `GET` | 无 | 管理后台页面 |
| `/api/admin/*` | 见代码 | 管理员 Cookie + `X-Requested-With: fetch` | 登录、Gitee 配置、Token 增删查、改密 |
| `/api/client/verify` | `GET` | `Bearer <token>` | 校验 Token 与服务端 Gitee 配置就绪状态 |
| `/oauth/gitee/start` | `POST` | `Bearer <token>` | 创建登录会话，返回 `{ authorizeUrl, pollToken, expiresIn, interval }` |
| `/oauth/gitee/login?id=...` | `GET` | 一次性 `loginId` | 302 重定向到 Gitee 授权页 |
| `/oauth/gitee/callback` | `GET` | 一次性 `state` | 接收 Gitee 回调并由服务端换取令牌 |
| `/oauth/gitee/poll` | `POST` | `Bearer <token>` | 轮询并一次取走令牌（读后即焚） |
| `/oauth/gitee/refresh` | `POST` | `Bearer <token>` | 服务端注入 `client_id`/`client_secret` 转发续期 |

## 本地开发与测试

```bash
go vet ./...
go test -v ./...
```
