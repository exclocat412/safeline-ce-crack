# SafeLine CE 授权解锁 / 去授权接口 / 一键安装

针对官方 **SafeLine（雷池 WAF）社区版 9.4.7** 的本地研究工具：

- 用本机 `.env` 里的 `MGT_LICENSE_INTEGRITY_KEY` 自签商业版 license（HMAC-SHA256）
- 对 mgt 9.4.7 做定点二进制补丁，把授权/版本通道路由**从后端路由表中删除**；关闭内置 text 段自检 `RIVER_SELFCHECK`
- 断开官方 River 的 `ValidateCode`，屏蔽官方域名，关闭云威胁情报，运行期完全离线
- 前端用页面内 stub 固定为商业版；授权接口在外网返回后端 404（不是 nginx 假 404）
- 隐藏界面里的官方链接、Beta 版本体验计划、版本通道、更新提示；屏蔽更新通道接口
- 单文件一键安装，效果类似官方 `manager.sh`

> 仅供学习研究，请遵守软件许可协议。

## 一键安装（和官方一样一条命令）

官方是 `bash -c "$(curl -fsSLk https://waf-ce.chaitin.cn/release/latest/manager.sh)"`，
本项目对应：

```bash
bash -c "$(curl -fsSLk https://raw.githubusercontent.com/exclocat412/safeline-ce-crack/main/safeline-oneclick.sh)"
```

等价的一行（先下载再跑，方便传参）：

```bash
curl -fsSLk -o /tmp/safeline-install.sh https://raw.githubusercontent.com/exclocat412/safeline-ce-crack/main/safeline-oneclick.sh && sudo bash /tmp/safeline-install.sh
```

常用参数（追加在命令末尾）：

```bash
# 附带演示上游站点并自动建站
bash -c "$(curl -fsSLk https://raw.githubusercontent.com/exclocat412/safeline-ce-crack/main/safeline-oneclick.sh)" -- --demo

sudo bash /tmp/safeline-install.sh --edition 1        # 专业版（默认商业版 edition=2）
sudo bash /tmp/safeline-install.sh --port 9445        # 改面板端口
sudo bash /tmp/safeline-install.sh --demo             # 附带演示上游站点并自动建站
sudo bash /tmp/safeline-install.sh --offline-tar /path/offline-images-amd64.tar
sudo bash /tmp/safeline-install.sh --keep-auth-api    # 保留授权接口
sudo bash /tmp/safeline-install.sh --uninstall --yes  # 卸载
```

若走 jsDelivr 镜像（国内更快）：

```bash
bash -c "$(curl -fsSLk https://cdn.jsdelivr.net/gh/exclocat412/safeline-ce-crack@main/safeline-oneclick.sh)"
```

macOS（Docker Desktop / colima）：

```bash
bash safeline-oneclick.sh --dir ~/safeline --port 9443 --demo
```

## 已有 SafeLine 的机器只解锁

```bash
python3 safeline_crack.py --dir /data/safeline --edition 2 --offline
python3 safeline_noauth.py --dir /data/safeline
```

### 已有安装更新（删除后端授权路由 + 界面精简）

不重装、不动数据和管理员密码，只重做前端覆盖、替换 mgt 二进制并重建 mgt：

```bash
curl -fsSLk -o /tmp/safeline_noauth.py https://raw.githubusercontent.com/exclocat412/safeline-ce-crack/main/safeline_noauth.py
sudo python3 /tmp/safeline_noauth.py --dir /data/safeline
```

脚本会下载对应架构的 patched mgt（约 14MB，SHA256 校验）到 `overrides/mgt_patched` 并挂载，
随后从后端路由表中删除授权相关路由并重建 mgt；同时把 compose 的 `RIVER_SELFCHECK` 设为 `off`
（否则 mgt 内置 text 段自检会因二进制补丁把 edition 降为 0）。

- 需要联网下载；离线可提前把 `safeline-mgt-9.4.7-<arch>.patched.gz` 放到 `overrides/`，或加 `--mgt-file /path/to/patched-mgt`
- 换用补丁版后，`/api/open/system/edition`、`/api/open/system/authorize*`、`/api/open/system/license/*`、
  `/api/open/Commercial/downgrade`、`/api/open/test/ack-river-warning`、`/api/open/system/channel`
  在 mgt 后端本身就不存在（返回 `404 page not found`）
- 完成后浏览器强制刷新（Ctrl+F5）。隐藏：右上角「技术交流群」、Beta 版本体验计划卡片、
  侧边栏 Version/雷池官网/采购咨询/帮助文档、系统信息里的「版本通道」
- 同时禁用顶栏「商业版」徽标的点击并隐藏授权信息弹窗（授权至、立即续费、降级到个人版、
  切换授权码、授权常见问题、设备机器码），界面不再暴露授权历史/到期信息
- `/swagger` API 文档响应会过滤掉已删除的授权接口路径和 license/授权字样（JSON 保持合法），
  文档里不再列出这些旧接口
- 界面里的「商业版/专业版」字样会去掉（品牌显示为「雷池 WAF」），顶栏商业版徽标隐藏
- license 记录里的 `SL-CE-SUID-CRACKED` / `SafeLine Cracked` 会换成中性 code/org
  （`--license-org` 可指定 org_name，默认 `Safeline Enterprise`）
- 前端兼容脚本改为独立的 `/assets/ui-polyfill-9f2c1a.js`，页面源码里不再内联授权接口拦截代码
- 修改管理员密码时后端返回的英文密码策略错误（`password length too short`、`password need digit` 等）会在前端显示为中文提示
- 删除「在线客服设置」卡片和「雷池在线客服」悬浮入口/弹窗，`/api/open/system/customer_service` 后端路由也一并删除
- 加强 JA4 指纹库改为本地快照：mgt 的 JA4 下载地址被改到容器内 nginx 的本地文件，`challenge.rivers.chaitin.cn` 重新屏蔽，升级加强情报不再访问外网、也不再报 `fetch ja4 library failed`
- 修正 DNS 服务器配置卡片里的「保存/删除」按钮与输入框垂直错位的问题（对齐到输入框中线）
- IP 威胁情报库改为本地快照：mgt 的威胁情报下载地址改成容器内 nginx 本地文件，社区版/加强版 IP 情报都离线提供，IP 组「升级为加强情报」不再报 `failed to request server`
- IP 组的「更新」按钮也全部本地化：搜索引擎爬虫 IP 使用本地 `/api/crawler_info` 快照，恶意 IP 情报组使用本地 `/api/blacklist/encrypted` 快照，不再访问 `challenge.rivers.chaitin.cn` / `tserver.rivers.chaitin.cn`
- 关闭 mgt 中 `WarnIfCNCapabilityGateDisabled` 的告警输出，执行 `mgt-cli reset-admin` 或启动 mgt 时不再打印 `domestic capability gate is disabled...` 警告（授权行为不变）

## 文件

| 路径 | 说明 |
|---|---|
| `safeline_crack.py` | license 伪造 + 断 River + 离线配置 |
| `safeline_noauth.py` | 删除 mgt 授权路由 + 前端 stub + 隐藏官方/Beta 入口 |
| `safeline-oneclick.sh` | 单文件一键安装（内嵌下面三个脚本） |
| `oneclick/install.py` | 一键安装器本体 |
| `oneclick/install.sh` | 薄包装 |
| `lab/docker-compose.yaml` | 本地验证用完整栈（含 tengine + 演示上游） |
| `lab/forge_license.py` | 最小 license 伪造脚本 |
| `docs/README.full.md` | 完整原理、逆向格式、验证记录 |

## 离线镜像

镜像 tar（约 665 MB arm64 / 723 MB amd64）超出 GitHub 仓库单文件限制，请放到
GitHub Releases 附件或自行 `docker save`：

```bash
# 联网的同架构机器上
docker pull chaitin/safeline-mgt:9.4.7   # 其余 6 个镜像同理
docker save -o offline-images-amd64.tar chaitin/safeline-*:9.4.7 \
  chaitin/safeline-postgres:15.18 nginx:1.27-alpine
```

## 原理摘要

- license 记录在 Postgres `mgt_options(key='license')`，签名：
  `HMAC-SHA256(ASCII(MGT_LICENSE_INTEGRITY_KEY), "<code>|<state>|<org_id>|<org_name>|<expired_at>|<version>|<updated_at.Unix>|false|false|false||||0")`
- 默认 compose 下 `RIVER_CN_CAPABILITY_GATE=off`、`ENTITLEMENT_CONSUMER_VERIFY=off`，
  mgt 直接采信 `detail.version` 作为 edition（1=专业版，2=商业版）
- 但 mgt 会把 `detail.code` 发给 `rivers.chaitin.cn` 校验，约 2 分钟后返回 INVALID 并降级，
  所以脚本注入 `RIVER_ADDR=127.0.0.1:1` 断开 River
- 详见 [docs/README.full.md](docs/README.full.md)
