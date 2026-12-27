# SafeLine CE 9.4.7 本地化破解 / 一键安装

当前稳定版本：**v2.0.1**

针对 SafeLine（雷池 WAF）社区版 9.4.7 的本地化部署脚本：

- 本地生成商业版/专业版 license，不依赖官方授权服务
- 对 mgt 二进制做定点补丁，删除授权、版本通道、在线客服等接口
- 断开 River 授权校验，屏蔽官方域名，运行期不访问官方云端
- 前端隐藏授权历史、商业版标识、在线客服、Beta 入口、版本通道等
- JA4 指纹库、IP 威胁情报、搜索引擎爬虫 IP、恶意 IP 情报组改用本地快照
- 隐藏页面刷新/路由切换时的全局圆形加载动画（修复原 LoadingFallBack 小圆点错位）
- 单文件一键安装，近似官方 `manager.sh` 的使用方式

支持 Linux x86_64 / arm64，仅适配 SafeLine 9.4.7。

## 全新安装

```bash
sudo bash -c "$(curl -fsSLk https://github.com/exclocat412/safeline-ce-crack/releases/latest/download/safeline-oneclick.sh)"
```

带参数推荐先下载再执行：

```bash
curl -fsSLk -o /tmp/safeline-install.sh \
  https://github.com/exclocat412/safeline-ce-crack/releases/latest/download/safeline-oneclick.sh

sudo bash /tmp/safeline-install.sh                # 默认商业版 edition=2
sudo bash /tmp/safeline-install.sh --demo         # 附带演示站点
sudo bash /tmp/safeline-install.sh --edition 1    # 专业版
sudo bash /tmp/safeline-install.sh --port 9445    # 修改面板端口
sudo bash /tmp/safeline-install.sh --install-docker
```

安装需要能访问 Docker Hub 和 GitHub Release；全新安装完成后，运行期面板不再请求官方域名。

## 已有安装更新

不重装、不动数据和管理员密码，只替换 mgt 补丁和覆盖文件：

```bash
curl -fsSLk -o /tmp/safeline_noauth.py \
  https://raw.githubusercontent.com/exclocat412/safeline-ce-crack/main/safeline_noauth.py

sudo python3 /tmp/safeline_noauth.py --dir /data/safeline
```

更新后强制刷新浏览器 `Ctrl+F5`。

## 卸载

```bash
curl -fsSLk -o /tmp/safeline-install.sh \
  https://github.com/exclocat412/safeline-ce-crack/releases/latest/download/safeline-oneclick.sh

sudo bash /tmp/safeline-install.sh --uninstall --yes --dir /data/safeline
```

## 与官方断联说明

- 核心服务（mgt / detector / luigi / chaos / fvm / tengine，含 Linux host 模式 tengine）均通过
  `extra_hosts` 将 21 个官方及相关域名指向 `127.0.0.1`，包含：
  `waf-ce.chaitin.cn`、`waf.chaitin.com`、`wdocs.waf.chaitin.com`、`docs.waf.chaitin.com`、
  `rivers.chaitin.cn`、`rivers-telemetry.chaitin.cn`、`challenge.rivers.chaitin.cn`、
  `namechallenge.rivers.chaitin.cn`、`tserver.rivers.chaitin.cn`、
  `safeline-square-0.rivers.chaitin.cn`、`safeline-square-0.dev.rivers.ctopt.cn`、
  `dev.rivers.ctopt.cn`、`safeline-cloud.chaitin.com`、`injectionwaf.chaitin.com`、
  `demo.waf.chaitin.com`、`help.waf-ce.chaitin.cn`、`web2gpt.chaitin.cn`、`chuangx.chaitin.cn`、
  `leads.chaitin.net`、`www.chaitin.cn`、`chaitin.cn`
- mgt 设置 `RIVER_ADDR=127.0.0.1:1`，关闭 `RIVER_SELFCHECK` / `RIVER_CN_CAPABILITY_GATE` /
  `RIVER_WIRE_V2` / `RIVER_HEARTBEAT_EVIDENCE`；`share_fingerprint=false`
- 面板前端拦截官方域名的 fetch/XHR、`window.open` 与 `<a>` 跳转；运行期不加载在线客服脚本
- 官方版本检查、遥测、shared-plan 上传等域名均解析到本地回环，无法建立外网连接

## 本地数据快照

安装后位于 `/data/safeline/overrides/`：

| 文件 | 用途 |
|---|---|
| `ja4_library` | 加强 JA4 指纹库 |
| `threat_info` | 社区版 IP 威胁情报 |
| `threat_info_pro` | 加强版 IP 威胁情报 |
| `crawler_info` | 搜索引擎爬虫 IP |
| `tserver_blacklist` | 恶意 IP 情报组 |

这些数据由 mgt 容器内 nginx 通过 `127.0.0.1` 提供，mgt 不再访问
`challenge.rivers.chaitin.cn` / `tserver.rivers.chaitin.cn`。

需要更新数据时替换对应文件并重启 mgt：

```bash
docker restart safeline-mgt
```

## 离线安装

离线服务器需要：

1. 提前准备离线镜像 tar；
2. 把对应架构的 `safeline-mgt-9.4.7-amd64.patched.gz` 或
   `safeline-mgt-9.4.7-arm64.patched.gz` 放到 `/data/safeline/overrides/`；
3. 执行：

```bash
sudo bash /tmp/safeline-install.sh \
  --offline-tar /root/offline-images-amd64.tar --yes
```

离线镜像导出示例：

```bash
docker save -o offline-images-amd64.tar chaitin/safeline-*:9.4.7 \
  chaitin/safeline-postgres:15.18 nginx:1.27-alpine
```

## 从源码构建 oneclick

```bash
python3 build-oneclick.py
```

输出为 `safeline-oneclick.sh`，会嵌入 `oneclick/install.py`、`safeline_crack.py`、
`safeline_noauth.py`。

## 文件说明

| 路径 | 说明 |
|---|---|
| `safeline-oneclick.sh` | 单文件一键安装脚本（发布用） |
| `safeline_crack.py` | license 伪造、断 River、离线 hosts |
| `safeline_noauth.py` | 后端路由补丁、前端清理、本地数据快照 |
| `oneclick/install.py` | 安装器本体 |
| `oneclick/install.sh` | 源码目录直接执行用薄包装 |
| `build-oneclick.py` | 从源码打包 oneclick |

## 说明

- 仅支持 SafeLine 9.4.7；换版本需要重新分析二进制补丁。
- 安装过程需要网络，运行期本地数据快照不访问官方域名；本地快照不会自动联网更新。
- 仅用于本地研究，请遵守软件许可协议。
