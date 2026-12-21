# SafeLine CE 授权解锁 / 去授权接口 / 一键安装

针对官方 **SafeLine（雷池 WAF）社区版 9.4.7** 的本地研究工具：

- 用本机 `.env` 里的 `MGT_LICENSE_INTEGRITY_KEY` 自签商业版 license（HMAC-SHA256），不改二进制
- 断开官方 River 的 `ValidateCode`，屏蔽官方域名，关闭云威胁情报，运行期完全离线
- 把对外 `/api` 的授权接口全部移除（404），前端用页面内 stub 固定为商业版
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

### 已有安装更新界面精简（去掉 Beta/更新/官方链接）

不重装、不动数据和管理员密码，只重做前端覆盖并重建 mgt：

```bash
curl -fsSLk -o /tmp/safeline_noauth.py https://raw.githubusercontent.com/exclocat412/safeline-ce-crack/main/safeline_noauth.py
sudo python3 /tmp/safeline_noauth.py --dir /data/safeline
```

完成后浏览器强制刷新（Ctrl+F5）。会隐藏：右上角「技术交流群」、Beta 版本体验计划卡片、
侧边栏 Version/雷池官网/采购咨询/帮助文档、系统信息里的「版本通道」；
`/api/open/system/channel` 返回 404，`/api/open/system` 的更新字段被前端清零。

## 文件

| 路径 | 说明 |
|---|---|
| `safeline_crack.py` | license 伪造 + 断 River + 离线配置 |
| `safeline_noauth.py` | 移除对外授权接口 |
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
