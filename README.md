# dida

网页版 1对1 临时端到端加密对话平台

- 只有**管理员**能创建会话，生成 **对话码（C-XXXXXXXX）**邀请对方加入
- 消息内容**端到端加密**（X25519 + HKDF + AES-256-GCM），服务端不持久化任何消息密文、从不持有密钥
- 双方均可发送**图片**（2026-12-19）：选择/粘贴 → 预览确认 → 随消息端到端加密传输（单图 ≤512KB，超限自动压缩；≤512KB 原样发送保留动图），气泡缩略图 + 点击全屏查看，服务端只见密文、零留存
- 管理员可发送**信息包**：气泡截断展示，接收方一键复制全文（适合传密码/密钥类内容）
- 管理员可为**对方页面配置水印**（聊天页/提取页，§5.7）：全屏 canvas 斜向平铺，可勾选自定义内容、访问者 IP、设备信息、时间；水印配置随端到端加密内容传输（服务端不可见）；canvas 绘制 + 防移除 + devtools 检测为浏览器内可达的对抗上限——水印是**溯源威慑而非防泄露保护**
- 管理员可创建**提取包**：生成 **提取码（E-XXXXXXXX）**，对方凭码在主页一次性提取内容（密钥从码派生，服务端只存密文），有效期/提取次数任一先到即销毁
- 管理员可创建**网页快照提取包**（2026-11-21）：上传浏览器 Cmd+S 保存的网页（HTML + `*_files/` 资源文件夹），对方凭码在提取页**原样渲染**该网页——全程客户端解密、沙箱 iframe 渲染、封死全部外联请求（提取者 IP 不泄漏给原页面）；服务端只见密文，文件路径/名称零知识；整包 ≤64MB、销毁后 R2 密文 10 分钟内清理
- 配对码按前缀路由：主页输入 `C` 开头进对话、`E` 开头进提取页；支持一键粘贴，连字符自动忽略
- **配对码可自定义**：创建会话/提取包时可填自定义码（格式同随机码 `C/E` + 8 位，不含 I/L/O/U），留空则随机生成；弱码会降低防猜测/抗离线枚举强度
- 会话在 **TTL 到期 / 任一方离开 / 管理员提前结束** 时清除痕迹
- 前端独立托管（GitHub Pages），后端为 Cloudflare Worker（Durable Objects + Hibernation WebSocket）

实现依据是 [DESIGN.md](./DESIGN.md)——它是唯一的 single source of truth，包含完整的架构、协议、状态机、部署与验收清单。

## 仓库结构

```
apps/web        前端 SPA（React + Vite），托管在 GitHub Pages
apps/worker     Cloudflare Worker + 4 个 Durable Objects（Session / Guard / Registry / Extract）+ R2（快照包密文）
packages/shared 帧协议、常量、配对码与快照包（DPK1）纯函数（前后端共用）
```

## 快速开始（本地开发）

前置：Node 22（`brew install node@22`）、pnpm（`brew install pnpm`）。

```bash
pnpm install          # 工作区：apps/web + apps/worker + packages/shared
pnpm dev:worker       # miniflare 本地模拟 Worker + Durable Objects（默认 8787）
pnpm dev:web          # Vite dev server（5173，代理 /admin/* 与 /ws 到 miniflare）
```

浏览器开两个标签页联调：一个走 `/admin`（管理员，登录走统一账号中心 OAuth，本地凭证见 `apps/worker/.dev.vars` 的 `ACCOUNT_CLIENT_ID` / `ACCOUNT_CLIENT_SECRET` / `ACCOUNT_REDIRECT_URI`，首次请自建该文件——已 gitignore；账号中心应用白名单需登记 `http://localhost:5173/admin`），一个走 `/`（对方凭码加入）。详见 DESIGN.md §16。

注意：PITR 在本地开发不可用（本地不存持久日志），属预期。

## 测试

```bash
pnpm -r test          # shared / web / worker 全量单测（vitest）
pnpm --filter web build   # tsc --noEmit + vite build
```

## 部署

**生产拓扑（§17.0，2026-09 修订）**：`*.workers.dev` 在中国大陆被 DNS 污染 + 阻断，生产**不使用** workers.dev 域名。Worker 通过 **Workers Routes** 绑定 `dida.techccy.com/admin/*`、`/extract` 与 `/ws`（见 `apps/worker/wrangler.toml` 的 `routes`），前端**同源调用**，API 与页面同域。

**前端 → GitHub Pages**：push 到 `main` 触发 `.github/workflows/deploy-web.yml`（`pnpm build` → `apps/web/dist` → Pages；构建产物含 `404.html` SPA 深链回退）。无需配置 `VITE_API_URL`/`VITE_WS_URL`（仓库 Variables 中如仍有 workers.dev 旧值，已被工作流忽略，建议删除）。

**后端 → Cloudflare Worker**：

```bash
cd apps/worker
wrangler r2 bucket create dida-packs   # 快照包密文存储（首次部署前，免费档）
wrangler deploy                        # 部署（自动创建 §17.0 的三条路由）
printf '%s' "<client_secret>" | wrangler secret put ACCOUNT_CLIENT_SECRET
printf '%s' "<32字节b64>" | wrangler secret put TOKEN_SIGNING_KEY
```

- Secret 写入用 `wrangler secret put NAME < file`（文件**不带尾部换行**），避免杂质导致线上解析异常。
- 管理员登录为统一账号中心 OAuth（account.techccy.com）：
  1. 在 account.techccy.com/admin「应用管理」创建应用，回调地址白名单填 `https://dida.techccy.com/admin`（**精确匹配**）；
  2. `apps/worker/wrangler.toml` 的 `[vars]` 填 `ACCOUNT_CLIENT_ID` 与 `ACCOUNT_REDIRECT_URI = "https://dida.techccy.com/admin"`；
  3. `client_secret` 只走 Secret，绝不入库/进前端；
  4. 管理员邮箱白名单在本地文件 `apps/worker/config/admin-emails.txt`（一行一个邮箱，构建时内联进 Worker，修改后需重新部署）。
- 本地开发凭证放 `apps/worker/.dev.vars`（`ACCOUNT_CLIENT_ID` / `ACCOUNT_CLIENT_SECRET` / `ACCOUNT_REDIRECT_URI=http://localhost:5173/admin`，已 gitignore，仅 `wrangler dev` 加载）；生产 `[vars]` 不含任何密钥类变量。

并在 CF 控制台**关闭该 Worker 的 Request Logging**。

**上线检查（§17.3）**：

- [ ] 前端 JS 确实来自 GitHub Pages 域（非 Worker 域）
- [ ] API 走 `dida.techccy.com/admin/*` 同源路由；提取 API 走 `dida.techccy.com/extract`；WS 为 `wss://dida.techccy.com/ws`，均无任何 query 参数
- [ ] CF Request Logging 已关
- [ ] Secrets 已设置、未进仓库
- [ ] 限流生效（登录失败锁定、加入/提取 IP 限速）
- [ ] grace 重连、TTL/提前结束清理均联调通过；信息包（打包发送/截断预览/一键复制）联调通过
- [ ] 水印全流程联调通过：勾选创建会话/提取包 → 对方端/提取页平铺显示 → 渲染门控与放行 → devtools 模糊/恢复
- [ ] 提取包全流程联调通过（创建 → 主页前缀路由 → 兑换解密 → 复制/只读 → 次数耗尽与到期销毁 → 提前销毁）
- [ ] 快照包全流程联调通过（§5.6.1）：html+文件夹上传 → 兑换解密 → 沙箱 iframe 原样渲染 → devtools 确认零外联请求 → 覆盖水印 → 销毁后 10min 窗口刷新可回看、超窗明确报错 → R2 无残留对象
- [ ] 图片消息全流程联调通过（§5.8，2026-12-19）：双方选择/粘贴图片 → 预览确认 → 对端缩略图/lightbox 渲染 → 大图自动压缩 ≤512KB → SVG 拒收 → 非法 img 密文被丢弃 → 含图断线重连正常

## 隐私声明

> dida 在会话销毁时删除应用层数据；**服务端不持久化任何消息密文**，也从不持有可解密密钥。**提取包**在服务端短暂保存的只有**密文**——解密密钥由提取码派生、从不存在于服务端；提取包到期或次数用尽即销毁。平台底层基础设施（含 30 天 PITR 机制）可能保留历史副本：会话至多为**无内容元数据**，提取包至多为**不可解密的密文**；无法保证物理彻底消失。
>
> 前端代码独立托管于后端之外，即使后端恶意也无法篡改前端逻辑。
>
> 传输全程加密。本方案**不提供抗主动中间人攻击的人肉校验机制**（安全指纹核对已于 2026-10-24 移除）；其防护依赖前后端分离架构与 TLS，请知悉该边界。
>
> 管理员可选择在对方页面显示**水印**（自定义内容/IP/设备信息/时间）。水印配置随端到端加密内容传输、服务端不可见；访问者的 IP 与服务端时间仅回传给访问者本人的页面展示。水印是**溯源威慑，不是防泄露保护**：对方控制自己的浏览器时，水印可被技术手段绕过或抹除（见已知限制 11）；信息包"一键复制"复制出的纯文本不含水印。
>
> 聊天**图片**（2026-12-19）与文本消息同级：base64 内嵌进加密消息随 WS 传输，服务端只见密文、零留存、**不扫描图片内容**（端到端加密的固有代价）。
>
> 托管方边缘层仍可观测到流量元数据（如 IP、时间戳）；关闭请求日志是可达的最小化边界。
>
> **网页快照包**（§5.6.1）在服务端 R2 短暂保存的只有**整包密文**——文件路径、文件名、类型全部在加密索引内，服务端零知识；解密密钥只存在于加密信封。快照包销毁后 R2 对象再存活 **10 分钟**（弱网重试宽限）即删除；R2 无文档化 PITR，删除即时生效，不承诺物理根除。快照渲染在本页沙箱 iframe 内并封死全部外联——原网页的追踪脚本不会获知提取者的访问。平台**不扫描文件内容**（服务端只见密文，端到端加密的固有代价）。

## 已知限制

1. CF 边缘层可见流量元数据（IP/时间戳）；关请求日志是最小边界，非根除
2. 同浏览器开第二个标签页会结束会话（新密钥 = 会话终止）
3. 刷新可续聊（60s grace），关标签页即全失
4. 无历史恢复：密钥丢失后，密文永久不可读
5. 断线窗口内消息可能丢失（尽力补齐，非保证）
6. 不抵抗主动中间人攻击（安全指纹核对已移除，2026-10-24 决策）
7. 配对码 40 bit 熵（前缀 C/E + 8 位）：在线暴力猜测由 CF 边缘防护 + 限流兜底；自定义码可低于此熵（对话码弱码受限流保护，提取码弱码见第 8 条）
8. 提取包密文可被离线枚举：静态密文 + 码派生密钥，若服务端存储被窃，攻击者可离线试解 2⁴⁰ 个码（40 bit 离线枚举已不划算但非零，明确接受残余风险）；自定义弱提取码会大幅降低枚举成本，敏感内容建议用随机码
9. PITR（30 天）可恢复 DO 存储历史：会话至多为无内容元数据，提取包至多为不可解密密文
10. 单管理员、1对1（v1 范围）
11. 消息样式的提取内容无复制按钮但可被截屏；水印（2026-10-24 上线）为溯源威慑而非防泄露：canvas 水印 + 防移除 + devtools 检测是浏览器内可达的对抗上限，但对方控制自己的浏览器，修改客户端代码/禁用 JS/Elements 面板/截屏后手工编辑等途径均可绕过或部分抹除；信息包"一键复制"的纯文本不含水印（密码/密钥须可直接使用），需强溯源的内容请用消息样式交付
12. 快照包密文可被离线枚举（2026-11-21）：若攻击者**同时**窃取 ExtractDO 存储（信封密文）与 R2 存储（pack 密文），可离线枚举 2⁴⁰ 个码试解信封 → 取 dataKey → 解 pack；R2 单独失窃不构成威胁；自定义弱提取码同样削弱快照包，敏感内容用随机码
13. 快照包渲染保真是尽力而为（2026-11-21）：依赖外联接口/复杂 SPA 运行时的页面可能显示不全——封外联是有意决策（保护提取者 IP 不泄漏给原页面追踪脚本）；sandbox iframe + CSP 是浏览器内可达的隔离上限
14. 快照包销毁后 R2 密文对象有 10 分钟下载宽限（弱网重试窗）；随后即时删除（R2 无文档化 PITR），不承诺物理根除
15. 快照内容可被截屏/复制，水印仅为覆盖威慑；平台不扫描上传内容（E2EE 固有），该边界由管理员自担
16. 图片消息（2026-12-19）：单图 ≤512KB，超限自动压缩为 JPEG（**动图丢失动画**、透明区变白底）；服务端 backlog 12MB/方向字节预算，断线窗口内含图消息过多时按最旧丢弃（重连显示"丢失约 N 条"）；图片可被截屏/另存，水印仅为覆盖威慑；服务端不扫描图片内容（E2EE 固有）

完整清单与决策理由见 DESIGN.md §18–§20。
