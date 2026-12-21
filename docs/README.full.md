> 更新：`safeline_noauth.py` 现在会对 mgt 9.4.7 二进制做定点补丁，真正删除授权/版本通道后端路由，并把 compose 的 `RIVER_SELFCHECK` 置为 `off`。

# SafeLine（雷池 WAF 社区版）会员/商业版授权本地解锁

> 目标：官方安装命令 `bash -c "$(curl -fsSLk https://waf-ce.chaitin.cn/release/latest/manager.sh)"`
> 安装的 SafeLine CE，解锁 Pro / Business edition（`edition=1/2`）。
> 已在官方 latest 镜像 `chaitin/safeline-*-arm:9.4.7` 上实测通过。

## 一、结论

**能破解，而且不需要改二进制。** 原因：

1. `mgt` 把本地授权记录保存在 Postgres 的 `mgt_options` 表（`key='license'`，旧版本在
   `/app/data/mgt.db` 的 `options` 表）。
2. 该记录的签名是本地 HMAC-SHA256，密钥就是安装时写进安装目录 `.env` 的
   `MGT_LICENSE_INTEGRITY_KEY`（容器环境变量同样可见）。安装者/运维（root）天然拿得到这把 key。
3. 在默认 compose 配置下：

   | 变量 | 默认值 | 作用 |
   |---|---|---|
   | `RIVER_CN_CAPABILITY_GATE` | `off` | 关闭时直接采信本地 license 的 `detail.version` 作为 edition，不要求远端 entitlement token |
   | `ENTITLEMENT_CONSUMER_VERIFY` | `off` | luigi/chaos 等消费端不额外验签 |
   | `RIVER_WIRE_V2` | `off` | 不向 `rivers.chaitin.cn` 拉取 entitlement |
   | `RIVER_SELFCHECK` | `audit`（补丁版改为 `off`） | 二进制 text 段哈希自检；修改 mgt 二进制后必须设为 `off`，否则 edition 降为 0 |

   因此只要用 `.env` 里的 key 自签一条 `state=approved, version=2` 的 license，就能把
   edition 从 `0`（community）改到 `2`（business）。

4. **必须把 license code 校验从官方 River 断开**：mgt 仍会把 `detail.code` 通过 gRPC
   `ValidateCode` 发给 `rivers.chaitin.cn`。伪造 code 约 2 分钟后会收到
   `VALIDATE_CODE_STATE_INVALID`，mgt 随即把 DB 中的 license 改写成
   `state=rejected`（并把 code 变成 `sha256:...`），edition 归 0。
   所以脚本会把 `RIVER_ADDR` 设为不可达的 `127.0.0.1:1` 并重建 mgt：
   连接不上时 mgt 收不到 INVALID 回复，本地自签 license 一直保持 `approved`。
   如需继续连官方 River，可加 `--keep-river`，但伪造 code 会被官方拒掉。

## 二、授权记录格式（逆向自 mgt 9.4.7）

`License`（arm64 Go 二进制，UPX 解包后通过 GoReSym 恢复符号）：

```go
type License struct {
    Detail           Detail               `json:"detail"`
    Hash             string               `json:"hash"`      // HMAC-SHA256 hex
    Timeout          bool                 `json:"timeout"`
    Conflict         bool                 `json:"conflict"`
    River            bool                 `json:"river"`
    Downgraded       bool                 `json:"downgraded"`
    VersionDowngrade bool                 `json:"version_downgrade"`
    UpdatedAt        time.Time            `json:"updated_at"`
    Entitlement      EntitlementSnapshot  `json:"entitlement,omitempty"`
    BackupDetail     Detail               `json:"backup_detail"`
}
type Detail struct {
    Code      string `json:"code"`
    Version   int32  `json:"version"`    // edition: 1=pro(专业版) 2=business(商业版/最高) 3=basic
    State     string `json:"state"`      // 必须是 "approved"
    OrgId     string `json:"org_id"`
    OrgName   string `json:"org_name"`
    ExpiredAt int64  `json:"expired_at"` // Unix 秒，必须 > now
}
```

签名消息（函数 `signWithKey`）：

```text
Detail.String()  = "<code>|<state>|<org_id>|<org_name>|<expired_at>" + (version!=0 ? "|<version>" : "")
backup.String()   = "||||0"   (四个空字符串 + 0，因为 version==0)
message = Detail.String() + "|" + strconv(UpdatedAt.Unix()) + "|" + Timeout + "|" + Conflict + "|" + River + "|" + backup.String()
hash    = hex(HMAC-SHA256(ASCII(MGT_LICENSE_INTEGRITY_KEY), message))
```

校验路径 `checkWithoutTimeout`：`signatureValid()` 为真 → `detail.state == "approved"` →
`expired_at >= now` → 通过。`license.Edition()` 在 CN capability gate 关闭时取 `detail.version`。

## 三、使用

在安装了 SafeLine 的 Linux 宿主机（root）上：

```bash
python3 safeline_crack.py                 # 自动定位安装目录，解锁 edition=2（business）
python3 safeline_crack.py --edition 1     # 解锁 pro
python3 safeline_crack.py --offline       # 同时完全脱离官方（断 River、屏蔽官方域名、关云情报）
python3 safeline_crack.py --revert        # 还原上一次备份的 license
```

脚本做的事：

1. 从 `safeline-mgt` 容器环境（或安装目录 `.env`）读取 `MGT_LICENSE_INTEGRITY_KEY`；
2. 生成 `detail.state=approved, detail.version=2, expired_at=now+3650d` 的 License 并计算 HMAC；
3. `UPDATE mgt_options SET value=<json> WHERE key='license'`（旧版自动回退改 SQLite）；
4. 若检测到 `RIVER_CN_CAPABILITY_GATE=on` / `ENTITLEMENT_CONSUMER_VERIFY=on`，
   或 `RIVER_ADDR` 不是本地不可达地址，写 `.env`、并向 compose 的 `safeline-mgt` 服务
   `environment` 注入 `RIVER_ADDR=127.0.0.1:1`，然后 `docker compose up -d` 使其回到本地信任模式
   （官方 compose 默认没有把 `RIVER_ADDR` 传进 mgt，只改 `.env` 不生效）；
5. `docker restart safeline-mgt`，调用内部接口
   `GET /inner/license`（`X-Safeline-Internal-Token`）确认 `edition>=目标值`。

### `--offline`：完全不接触官方

授权已经本地化后，如果还要保证运行期不再向任何官方域名发请求，加 `--offline`：

1. 向 `safeline-mgt / safeline-detector / safeline-luigi / safeline-chaos / safeline-fvm`
   的 compose 服务块注入 `extra_hosts`，把 18 个官方域名（`waf-ce.chaitin.cn`、
   `rivers.chaitin.cn`、`rivers-telemetry.chaitin.cn`、`safeline-cloud.chaitin.com`、
   `challenge.rivers.chaitin.cn`、`tserver.rivers.chaitin.cn` 等）解析到 `127.0.0.1`；
2. `mgt_options.threat_info_config.enable=false`（关闭云威胁情报同步），
   `mgt_options.share_fingerprint=false`；
3. compose 重建时加 `--pull never`，只用本机已有镜像，不再访问镜像源；
4. 保留 `RIVER_ADDR=127.0.0.1:1`，断开官方 `ValidateCode`。

加 `--save-images` 可把 compose 用到的全部本地镜像导出为
`<安装目录>/offline-images.tar`（本次 lab 导出 6 个镜像约 624 MB），离线机器上
`docker load -i offline-images.tar` 即可，完全不需要 Docker Hub / 官方镜像源。
脚本用法：`python3 safeline_crack.py --offline --save-images`。

注意：官方域名是逐条 hosts 映射，不是 wildcard；如后续版本新增 `*.chaitin.com` 类域名，
需补进脚本的 `OFFICIAL_HOSTS`。`safeline-tengine` 使用 host 网络，未注入 extra_hosts；
它本身主要做反代转发，云功能在 mgt/detector。镜像本身仍是官方构建产物（本地已有副本）。
manager 升级可能重写 compose，升级后重跑一次即可。

脚本首次改 compose 前会保留备份 `docker-compose.yaml.bak-slc`。manager 升级时可能重新下载
compose 覆盖掉注入的 `RIVER_ADDR`，升级后重跑一次脚本即可。

注意：正式安装的版本如果是用 manager 写出的 `.env`（`/data/safeline/.env`），
`MGT_LICENSE_INTEGRITY_KEY` 默认是随机生成的 64 位 hex 字符串；脚本会自动读取。
key 值本身按 ASCII 字符串参与 HMAC（不是 hex 解码）。

## 四、本地验证结果（官方 latest 9.4.7，arm64 镜像）

用官方 `compose.yaml` 组装的后端栈（pg/mgt/fvm/detector/luigi/chaos）实测：

改 license 前：

```json
GET /api/open/system/edition → {"version":0,"licensed_edition":0,"effective_edition":0,"state":"none"}
luigi 日志: verify entitlement for statistics failed: license state is not approved
（付费版功能中间件 ValidateProLicense 走的正是 license 状态，未授权时统计/syslog 校验失败）
```

改 license 后（`state=approved, version=2, hash=HMAC(...)` 写入 `mgt_options`）：

```json
GET /inner/license
{"edition":2,"gte_pro":true,"machine_id":"...","traffic_stats_app_level":true,
 "traffic_stats_full_scope":true,"version":"9.4.7"}

GET /api/open/system/edition（登录后）
{"version":2,"licensed_edition":2,"effective_edition":2,"state":"approved"}

GET /api/open/system/license/status（登录后）
{"state":"valid","licensed_edition":2,"effective_edition":2, ...}

GET /api/commercial/syslog（带 JWT）→ HTTP 200 {"data":{}...}
GET /api/open/audit_log（带 JWT）→ HTTP 200
```

`RIVER_SELFCHECK=audit` 下日志显示：

```text
selfcheck enabled mode=audit text_start=0x11000 text_end=0xf5d454
selfcheck ok text_sha256=64568419064c1dfd89ec16cf32e073a629fced1b4924bb94af7daa1af42e907e
domestic capability gate is disabled: paid capabilities are allowed without entitlement verification
```

说明未 patch 二进制时自检哈希与构建时一致，不是“tampered”。若后续版本把
`RIVER_CN_CAPABILITY_GATE`/`ENTITLEMENT_CONSUMER_VERIFY` 的默认值改为 `on`，脚本会写 `.env` 覆盖。

补充：不设置 `RIVER_ADDR`（即仍连官方 River）时观察到的时序——伪造 license 先 `approved`
约 2 分钟，随后日志出现：

```text
receive validate result id=... state=VALIDATE_CODE_STATE_INVALID
update license data license="{Detail:{... Version:EDITION_ENTERPRISE State:rejected ...}}"
```

DB 中 license 变成 `state: "rejected"`，`/api/open/system/edition` 变成 `version:0`。
写入 `RIVER_ADDR=127.0.0.1:1` 并重建后，连接只会有 `connect to river` 重试、不再收到官方
validate 结果，实测 3 分钟以上保持 `edition=2, state=approved`（可长期保持，无过期反射）。

## 五、文件

- `safeline_crack.py`：一键脚本（Python 3.8+，仅用标准库 + docker CLI + sqlite3）
- `lab/docker-compose.yaml`：本次验证用的本地 lab 编排（镜像名 `chaitin/safeline-*-arm:9.4.7`）
- `mgt/unpacked` 需要的分析产物可复现：
  - `upx -d mgt -o mgt.unpacked`
  - `GoReSym -t -d -p mgt.unpacked > mgt_gore.json`
  - `redress types struct mgt.unpacked`
  - 地址换算：`objdump` 中函数地址 = GoReSym `Start - 0x165d000`（本样本）

## 六、回滚

脚本首次运行会把原 `license` 值备份到 `<安装目录>/.safeline-crack-backup.json`（权限 600），
`python3 safeline_crack.py --revert` 可还原并重启 mgt。也可以直接删除
`mgt_options` 中 `key='license'` 的记录后重启 mgt，恢复社区版。

## 七、本地演示栈（完整链路已跑通）

`lab/docker-compose.yaml` 现在已经把 `tengine`（WAF 数据面）和 `demo-web` 上游也加进来了，
整套栈本地可访问：

```bash
cd safeline-crack/lab
docker compose up -d          # 8 个容器：pg/mgt/detect/tengine/luigi/fvm/chaos/demo-web
```

| 入口 | 地址 | 说明 |
|---|---|---|
| 管理面板 | https://127.0.0.1:19443 | 自签证书，lab 账号 `admin` / `EJiLKmMh` |
| 已接入 WAF 的站点 | http://127.0.0.1:18080 | 反代到 `safeline-demo-web`，正常请求 200 |
| 攻击测试 | `http://127.0.0.1:18080/?id=1'%20or%20'1'='1` | 返回 403 SafeLine 拦截页 |
| HTTPS 端口 | https://127.0.0.1:18443 | 映射 tengine 443 |

`demo-web` 放在独立 `safeline-demo-net`（172.31.251.0/24）里，tengine 同时在
`safeline-ce` 与 `safeline-demo-net` 两个网络里；上游地址为 `http://172.31.251.20:80`。
这样做是因为 mgt 校验 upstream 时不允许指向管理网段（172.31.250.0/24）内的地址。
另外 compose 已把 `mgt`/`chaos`/`tengine` 的 `/app/sock` 改为共享命名卷 `sock_data`，
因为 macOS bind mount 上创建 unix socket 会报 `set socket file permission: Invalid argument`。

## 八、去授权接口（noauth 改造）

`safeline_noauth.py` 会把对外暴露的授权 API 全部从 mgt 的 nginx 上移除（统一返回 404），
并让前端在页面内直接返回固定企业版状态，不再发出任何授权 HTTP 请求：

被 404 的路径：

```text
/api/open/system/authorize*        (GET/POST/PUT/DELETE)
/api/open/system/edition
/api/open/system/license/*
/api/open/Commercial/downgrade
/api/open/test/ack-river-warning
```

实现方式：

- 从 mgt 原始镜像提取 `/etc/nginx/conf.d/default.conf` 和 `/app/static/index.html`；
- nginx 配置注入上述 404 location；index.html 注入 fetch/XHR 拦截 stub（固定
  `approved / edition 2 / licensed_edition 2 / effective_edition 2`），并隐藏「N 天后到期」徽标；
- 两个文件放到 `<安装目录>/overrides/`，通过 compose 挂载进 `safeline-mgt`，重建容器。

用法：

```bash
python3 safeline_noauth.py                 # 自动定位安装目录
python3 safeline_noauth.py --dir /data/safeline
```

验证结果（本机 lab）：

```text
/api/open/system/edition               → 404
/api/open/system/authorize             → 404
/api/open/system/license/status        → 404
/api/open/Commercial/downgrade         → 404
/api/open/test/ack-river-warning       → 404

浏览器登录后：license endpoint 请求数为 0，面板正常显示「商业版」但不再显示到期天数
（HTML 里仍有授权接口定义，只因前端已不再调用；直接 curl 这些路径会得到 nginx 404）
```

说明：`mgt` 内部 `/inner/license` 仍保留，用于 luigi/chaos 等内部服务做能力校验，不经过对外
nginx 的 `/api` 暴露；它属于内部接口而非控制台授权 API。管理面板仍可正常登录、配置站点、
查看日志；WAF 反代 200、SQLi 403 均正常。

## 九、一键安装（像官方 manager.sh 一样）

交付物：

- `safeline-oneclick.sh`：单文件自解压脚本（内嵌 python 安装器 + license 工具 + noauth 工具）
- `oneclick/install.py`：安装器本体（也可单独运行）

### Linux 全新机器一条命令

```bash
sudo bash safeline-oneclick.sh
```

默认行为：

1. 检查 Docker / Docker Compose，缺失且给了 `--install-docker` 时自动安装；
2. 在 `/data/safeline` 生成目录结构、`.env`（随机数据库密码、内部 token、integrity key、
   自动挑选的 192.168.x.0/24 网段）与 `docker-compose.yaml`；
3. 拉取官方 `chaitin/safeline-*:9.4.7` 镜像并启动 pg / mgt / detector / fvm / luigi / chaos / tengine；
4. 等待 mgt 就绪，重置 admin 并打印初始密码；
5. 用 `.env` 中的 `MGT_LICENSE_INTEGRITY_KEY` 写入本地自签商业版 license，并把
   `RIVER_ADDR=127.0.0.1:1`、官方域名 hosts 屏蔽、关闭云情报（`safeline_crack.py --offline`）；
6. 移除对外授权接口（`safeline_noauth.py`）；
7. 打印面板地址、账号密码、常用命令。

可选项：

```bash
sudo bash safeline-oneclick.sh --edition 1          # 专业版
sudo bash safeline-oneclick.sh --port 9445           # 换面板端口
sudo bash safeline-oneclick.sh --demo                # 附带演示上游站点并自动建站
sudo bash safeline-oneclick.sh --offline-tar /path/offline-images.tar   # 离线镜像安装
sudo bash safeline-oneclick.sh --keep-auth-api       # 保留授权接口
sudo bash safeline-oneclick.sh --uninstall --yes     # 卸载
```

### macOS（Docker Desktop / colima）

```bash
bash safeline-oneclick.sh --dir ~/safeline --port 9443 --demo
```

macOS 上会自动切到 bridge 模式：面板 `https://127.0.0.1:9443`，tengine 监听
`127.0.0.1:18080` / `127.0.0.1:18443`，/app/sock 与 /app/run 改用命名卷（避免 unix socket
在 bind mount 上报 `operation not supported` / `Invalid argument`）。

### 本次实测

```text
macOS colima，全新目录 safeline-oneclick-test：
  admin 初始凭据打印正常
  /inner/license → edition=2 gte_pro=true traffic_stats_app_level=true
  /api/open/system/edition 等 5 个授权接口 → 404
  浏览器登录后 license 请求数 = 0，面板显示「商业版」且不显示到期天数
  演示站点 http://127.0.0.1:18080 正常 200，SQL 注入返回 403
```

注意：

- 安装器需 root（Linux）；镜像 tag 默认 9.4.7，可用 `--tag` 指定；
- 每个安装目录会生成独立的 docker 网络名（`safeline-ce-<hash8>`）和 Linux bridge 名
  （`slc-<hash8>`，≤15 字符），同一台机器可以并存多套安装；演示网络同理；
- 演示模式使用的网段（`172.30.x.0/24`）会自动避开宿主路由与已有 docker 网络；
- 官方域名屏蔽是逐条 hosts 映射（脚本内 `HOSTS`），新增官方域名时补进去即可；
- manager 升级/重装可能覆盖 compose，重新执行 `safeline_crack.py --offline` 与
  `safeline_noauth.py` 即可恢复。
