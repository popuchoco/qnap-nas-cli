# qnap-nas-cli

[![CI](https://github.com/popuchoco/qnap-nas-cli/actions/workflows/ci.yml/badge.svg)](https://github.com/popuchoco/qnap-nas-cli/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

[繁體中文](README.md) | [English](README.en.md)

> **支持范围：**只读 QTS 诊断 CLI 与 MCP；已审查基线为 TS-431K / QTS 5.2.8，其他机型／固件可能报告 unknown。请见[兼容性表](COMPATIBILITY.md)与[观察数据契约](docs/OBSERVATION_CONTRACT.md)。
>
> **支持政策：**仅支持最新的 `main` 与最新 release。
>
> **Mutation 尚未启用：**没有生产用 mutation adapter；MCP 不提供通用 shell 或任意 QTS API 工具。最新已发布版本为 `0.4.0`，可用 pipx 或 pip 安装。`main` 另含尚未发布的 Plex2Shell／legacy ransomware audit 与定时报告；它们尚未完成公开 fixture review，不属于 `0.4.0` 支持契约，也未打 `0.5.0`。安装方式见[安装指南](docs/INSTALL.md)。

安全优先、零第三方 Python 依赖的 QNAP QTS 诊断 CLI 与只读 MCP Server。目标是让人与 AI agent 都能取得可审计的 NAS 健康证据，而不是在缺乏真实设备验证时直接修改 RAID、磁盘或网络服务。

最新已发布版本为 `0.4.0`；主要兼容目标为 QTS 5.x 与 TS-431K。QTS CGI 字段会因机型、固件及安装软件包而异；请使用 `qts dump` 提供已脱敏的兼容性样本。

## 目前状态

- 初始只读诊断版本已于 2026-11-03 发布到 `main`。
- CI 运行离线测试、Python bytecode compilation 与 CLI smoke test。TS-431K 的 File Station reviewed fixture，以及 QTS web `status`／`health` 与 `repair plan`／`apply` 返回 `refused`，已于 2026-11-06 完成验证；第二管理账户仍未验证，因此 mutation gate 仍关闭，详见 [`docs/LIVE-DRY-RUN-TS431K.md`](docs/LIVE-DRY-RUN-TS431K.md)。
- TS-431K 也已于 2026-11-06 完成定时健康报告、HTTPS Webhook 成功／失败隔离，以及 Evidence Capsule v2 的真实设备验证：manifest hash/size 均吻合、重复目录 fail closed、Webhook 只含 allowlisted codes，且本次 10,000-item 扫描因 coverage partial/truncated、没有 IOC examples 而未导出样本。
- GitHub Actions 在 Python 3.8、3.12、3.13 验证：[CI workflow](https://github.com/popuchoco/qnap-nas-cli/actions/workflows/ci.yml)。
- Linux Python matrix 固定使用 Ubuntu 22.04，因为 GitHub 的 Ubuntu 26 runner 不再提供 Python 3.8；另有 Windows 2022 atomic report/evidence tests。这是为了保留较旧 NAS／管理环境的兼容性，不是测试降级。
- 已用 TS-431K、QTS 5.2.8 build 20251216 完成 2FA 与只读 SSH live smoke test，并纳入人工审查的 system／volume／SMART、`mdstat` 与物理磁盘拓扑 fixture。QTS 在此机型报告的内部 model 是 `TS-X41`。
- `0.4.0` 包含 opt-in HTTPS webhook、`qts report health`（外部 cron／systemd timer，无守护进程）与 atomic Evidence Capsule，并已完成 TS-431K 真实设备验证与 Windows atomic 兼容修正。mutation gate 仍关闭；第二管理账户与第二机型仍未验证。

维护者：`popuchoco <p.choco@daum.net>`

## 功能

- `setup`：保存 HTTPS、账户与选用的 SSH 主机；不保存密码。
- `doctor`／`whoami`：检查本机条件并验证 QTS 登录。
- `status`：型号、固件、CPU、内存、温度与 uptime。
- `health`：只读汇总磁盘、Volume、已知异常 finding 与数据不足 unknown；`healthy`、`unhealthy`、`indeterminate` 不混为一谈，报告使用中的通用温度门槛。
- `report health`：将同一份只读 health observation 脱敏后写入新／空的本地目录，包含时间戳记 JSON、只列 codes 的 Markdown 摘要与 SHA-256 manifest；可由外部 cron 或 systemd timer 调用。
- `report plex2shell`（main 未发布）：以相同的 atomic/redacted bundle 方式调度输出 Plex 修补状态，可带入 operator exposure／IOC 字段；已知进程名称探针需明确 opt-in。
- `report legacy-ransomware`（main 未发布）：可调度输出 Qlocker／DeadBolt／QSnatch posture capsule；SSH collection failure 会明确记录为 unknown／`collection_errors`，并停止后续探针。
- `storage`／`disks`／`volumes`：合并 Volume、sysinfo bay 与 `qsmart.cgi` SMART 摘要；可重复指定 `--volume-index N`，但尚无 endpoint 可证明全部 index 已查齐。
- `network`：接口、IP、速度与 DNS。
- `tailscale`：从已验证的 QPKG 安装路径运行固定的 `tailscale status --json`。
- `raid`：直接读取并解析 `/proc/mdstat`，标示 degraded、member state 与 recovery/resync 进度；QNAP 128-wide bitmap 保守标为未知语义。
- `disk-topology`：用 `qcli_storage -d` 读取实体 bay、data/spare 角色、容量与型号。
- `smart-details DISK`：以已验证的 bay 编号读取 QNAP SMART attributes；固件空响应会明确标为 unavailable。
- `services`：只读观察 Container Station／Tailscale QPKG metadata，不把 `Status=complete` 误称为 daemon 正常运行。
- `security audit plex2shell`（main 未发布）：比较 Plex QPKG 版本与 QNAP 修补基线；可选择用固定进程名称查三个已知 IOC，其他指针由管理者报告；不是完整入侵扫描，也不会修改 NAS。
- `security audit legacy-ransomware`（main 未发布）：以固定 QPKG metadata 比对已公布的 HBS 3／Photo Station 修补基线，并提供 QSnatch 安全控制的人工确认字段；固件基线未知、定义新鲜度、扫描完成状态与感染状态一律不猜测。细节见[旧版勒索软件与 QSnatch 审计](docs/LEGACY-RANSOMWARE.md)。
- `dump`：导出已脱敏 hostname、序号、IP 与 DNS 的兼容性样本。
- `fixture validate`：不连 NAS，离线检查 dump 能否解析及是否存在未知字段／状态码。
- `incident scan`：有上限地递归扫描 File Station 可见共享文件夹的文件名，检查 Qlocker／DeadBolt 已知指针，并汇总 health、RAID 与软件包 observation；报告会标记 `truncated`、`depth_limited` 与截断原因。
- Webhook 通知：可选择以 HTTPS 将 `health` 异常、选用的 indeterminate 结果与疑似 incident 通知至 operator-configured endpoint；默认停用、失败不影响观察结果，payload 只含脱敏后的 allowlisted 字段。
- `incident contain`：由 report 产生人工网络隔离／取证清单；不改 NAS 防火墙或停止进程。
- `incident evidence`：以 private staging 和 atomic directory publish 保存递归脱敏后的 report、codes-only `summary.md` 与 format v2 SHA-256 manifest；可重复指定最多 100 个 `--attach-candidate`，但每个路径都必须精确出现在 report 的 indicator examples，并受 `--max-bytes` 合计上限限制。
- `incident rescue`：输出离线备份恢复步骤；也可将 report 已列出的可疑文件只读串流导出到新的本地 case directory，产生 SHA-256，不会解密、运行或回写 NAS。
- `repair plan`／`repair apply`：具备确认码、短效 plan、设备身份／前置条件／before-state／readback 验证的 fail-closed 框架；目前没有生产用 QTS mutation adapter，所有 CLI plan 都会明确拒绝运行，apply 不会改 NAS。
- `mcp`：main 提供十二个只读 stdio MCP tools；其中 Plex／legacy audit tools 尚未纳入最新发布的 `0.4.0`。
- 全部数据命令支持 `--json`。

Evidence capsule 仅是本地有限摘要，不是完整取证；不保证涵盖 NAS 原始日志，也不包含 disk image。附件是只读样本导出，不会写回、运行或解密 NAS 文件；rescue／`--attach-candidate` 导出的样本一律存成安全文件名 `samples/sample-NNN.bin`（非原始 NAS 路径），原始 File Station 路径保留在 manifest／receipt 的 `source` 字段。capsule 输出目录必须是新的或空目录，拒绝 symlink、非空目录、root、目前工作目录与 home 目录。

本版不提供 RAID 重建、SMART 修复、Container Station 停止、Tailscale 重启、恶意进程 suspend/kill、QTS 防火墙修改、恶意文件删除或 NAS 上直接还原。通用 plan/apply 运行引擎可由测试用 adapter 验证，但正式 adapter 必须先有指定机型／固件的真实设备契约测试、前置条件与第二管理路径、before/after readback、失败中止与恢复流程。

## 安装

需求为 Python 3.8 以上，运行时不需要第三方软件包。PyPI 提供 `py3-none-any` 通用 wheel，可用于 Windows、macOS Intel／Apple silicon 与 Linux；目前不提供独立 `.exe`／`.dmg`。pipx、PowerShell、macOS、venv/pip、Git checkout 与离线 wheel 的安装方式见[安装指南](docs/INSTALL.md)。

```bash
pipx install qnap-nas-cli
qts --help
qts --version
```

也可在虚拟环境中用 pip 安装，或直接从 checkout 运行。完整步骤见[安装指南](docs/INSTALL.md)：

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install qnap-nas-cli

# 从 checkout 开发安装
git clone https://github.com/popuchoco/qnap-nas-cli.git
cd qnap-nas-cli
python -m pip install -e .

# 或不安装，直接运行
python -m qnap_nas_cli --help
```

## 快速开始

QTS 应使用有效 HTTPS 凭证。`--insecure` 只适合受信任区网内的暂时测试。

```bash
qts setup --origin https://192.0.2.10 --user ops \
  --ssh-host 192.0.2.10 --ssh-user ops \
  --ssh-identity-file ~/.ssh/qnap_ops

# 交互式输入密码；若账户激活 2FA，CLI 会接着提示 TOTP
qts status
qts health
qts report health --directory qts-health-report
qts storage --json
qts storage --volume-index 1 --volume-index 2 --json
qts network
qts raid --json
qts disk-topology --json
qts smart-details 2 --json
qts services --json
qts security audit plex2shell --json
qts security audit plex2shell --exposure-during-vulnerable-version yes --current-exposure no --json
qts security audit plex2shell --ioc-malware-remover-detection yes --json
qts security audit plex2shell --check-known-process-iocs --json
qts security audit legacy-ransomware --json
qts security audit legacy-ransomware --qsnatch-control qts_latest=yes \
  --qsnatch-control malware_remover_updated_and_scan_run=yes --json
qts report legacy-ransomware --directory ./legacy-security-once --json

# 勒索事件：有限扫描，创建 atomic 本机 evidence capsule
qts incident scan --max-items 10000 --evidence-dir case-2026-01 --json
qts incident contain case-2026-01/incident.json --json
qts incident rescue case-2026-01/incident.json --json
# 后续可将 report 中精确列出的 IOC 范例附加到同一 capsule；合计上限默认 100 MiB。
qts incident evidence case-2026-01/incident.json case-with-sample \
  --attach-candidate '/Public/!!!READ_ME.txt' --max-bytes 104857600
# Rescue 同样只接受 report 已列出的 IOC 范例，并存成 samples/sample-NNN.bin；不是 NAS restore。
qts incident rescue case-2026-01/incident.json --candidate-path '/Public/!!!READ_ME.txt' --directory case-sample

# 一般修复流程目前只会创建明确拒绝运行的计划，不会修改 NAS
qts repair plan --action service-stop --output qts-repair-plan.json --json
qts repair apply qts-repair-plan.json --confirm '<plan_id>' --json

# 自动化或 MCP；不要把密码写进 shell history
QTS_PASSWORD='...' qts --json health
QTS_PASSWORD='...' qts mcp

# 激活 2FA 的账户：验证码只存在当次 process environment
QTS_PASSWORD='...' QTS_SECURITY_CODE='…' qts --json health

# 产生已脱敏的兼容性数据
qts dump qts-dump
# 可选：额外截取已脱敏 File Station；提交前仍须逐次人工审阅
qts dump --filestation qts-dump
qts fixture validate qts-dump --json
```

若 stdin 不是终端，CLI 也能从 stdin 第一行读取密码。交互终端在 QTS 报告需要 2FA 时才提示 TOTP；非交互与 MCP 必须注入 `QTS_SECURITY_CODE`。密码与验证码不接受命令行参数，也不会写入配置文件。自动化注入与 shell history 安全说明见[凭证注入指南](docs/SECRETS.md)。

调度请由外部 cron 或 systemd timer 调用 `qts report health`，并为每次运行提供新的输出目录。范例与 webhook 调度政策见[定时健康报告](docs/SCHEDULE.md)。

## MCP

```json
{
  "mcpServers": {
    "qnap-nas": {
      "command": "qts",
      "args": ["mcp"],
      "env": {"QTS_PASSWORD": "由安全的秘密管理工具注入"}
    }
  }
}
```

提供的 tools：

- `qts_status`
- `qts_health`
- `qts_storage`
- `qts_network`
- `qts_tailscale`
- `qts_raid`
- `qts_smart_details`
- `qts_disk_topology`
- `qts_services`
- `qts_plex_security` (QPKG version posture plus optional operator-reported exposure; not an incident/compromise scan)
- [Plex2Shell audit scope, version rule, and operator response](docs/PLEX2SHELL.md)
- `qts_incident`（有限名称 IOC 扫描；assessment 不会报告 clean）
- `qts_legacy_ransomware_security`（Qlocker／DeadBolt／QSnatch posture 与人工 QSnatch control confirmation）

MCP 目前刻意只读，不提供通用 shell 或任意 QTS API 调用。

## Health 语义

`health` 不把「没有发现异常」直接等同「已证明健康」：

- `status: healthy`／`healthy: true`：必要状态完整，而且观察值没有已知异常。
- `status: unhealthy`／`healthy: false`：存在已知异常，例如 degraded Volume、明确 SMART warning 或过热。
- `status: indeterminate`／`healthy: null`：数据缺少、`vol_status=0`、未知状态码，或 parser 没找到必要记录。

当结果为 `indeterminate` 时也会输出 `healthy_claim: not_permitted`；这不是「可能健康」的捷径，而是明确表示目前证据不足、不能声明 healthy。Storage 的 `limitations` 会列出未验证的 volume coverage 与 SMART 深度限制。

已知异常放在 `findings`；数据不足放在 `unknowns`。两者不互相替代。原始 `status_code` 仍保留，方便用真实 fixture 校准新固件。

## 安全公告覆盖

旧版 Qlocker、DeadBolt、QSnatch 的只读查核范围、版本基线、人工确认限制与官方参考来源列于[旧版勒索软件与 QSnatch 审计](docs/LEGACY-RANSOMWARE.md)。程序不会把软件包版本或无命中扫描解读成「干净」，也不会自动安装更新、启动扫描或更改 NAS 设置。

- [QNAP QSA-21-13：HBS 3 弱点公告](https://www.qnap.com/en-as/security-advisory/qsa-21-13)；[Qlocker 官方处置指引](https://www.qnap.com/static/landing/2021/qlocker/response/zh-hk/)；[NTHU ESS Qlocker 通知](https://ess.site.nthu.edu.tw/p/406-1351-205347,r1602.php?Lang=zh-tw)。
- [QNAP QSA-22-24：DeadBolt／Photo Station 公告](https://www.qnap.com/zh-tw/security-advisory/qsa-22-24)；[2022 年 DeadBolt 事件说明](https://www.qnap.com/zh-tw/security-news/2022/%E9%87%9D%E5%B0%8D-9-%E6%9C%88%E4%BB%BD-deadbolt-%E4%BA%8B%E4%BB%B6%E7%9A%84%E8%AA%AA%E6%98%8E)。
- [QNAP NAS-201911-01：QSnatch 公告](https://www.qnap.com/zh-tw/security-advisory/nas-201911-01)；[QNAP 2020 QSnatch 后续说明](https://www.qnap.com/zh-tw/security-news/2020/%E5%9B%9E%E6%87%89-qsnatch-%E6%94%BB%E6%93%8A%E4%BA%8B%E4%BB%B6%E6%83%A1%E6%84%8F%E8%BB%9F%E9%AB%94%E7%84%A1%E8%AE%8A%E7%A8%AE%E5%8F%97%E5%BD%B1%E9%9F%BF%E7%94%A8%E6%88%B6%E6%95%B8%E6%8C%81%E7%BA%8C%E7%B8%AE%E6%B8%9B)。
- [QNAP File Station API v5](https://download.qnap.com/dev/QNAP_QTS_File_Station_API_v5.pdf)（只读共享文件夹扫描接口）。

Volume 可用 `--volume-index` 重复指定，也可在 MCP `qts_storage`／`qts_health` 传 `volume_indices`；默认仍为 index 1。没有经真实设备核对的 index discovery API，因此即使查了多个 index，coverage 一样是 `unverified`。系统 70°C、磁盘 55°C 是报告揭露的 generic default，不是经各机型校正的安全界线。

Volume 查找目前固定使用 `func=extra_get&extra_vol_index=1`，响应仍标记 `source.coverage: unverified`。磁盘则合并 `manaRequest.cgi` 的 bay／温度与 `qsmart.cgi?func=all_hd_data` 的型号、容量、序号脱敏值与顶层 Health。TS-431K 真实设备的 `vol_status=0` 尚未有足够证据映射成 healthy，因此整体仍为 `indeterminate`。

注意：`qsmart.cgi` 的顶层 `Health=OK/Normal` 不代表所有 SMART attribute、历史 I/O 错误或 QTS 告警都正常。例如真实设备 HDD2 曾由 QTS UI 报告健康度不佳，但此次顶层字段为 `Normal`；CLI 不会用它覆盖或否定较具体的告警。

## Webhook 通知

Webhook 只在设置 `QTS_WEBHOOK_URL` 时激活；URL 是 operator-local secret，仅接受 HTTPS，并使用默认 TLS 凭证验证。`health` 的 `unhealthy` 及 `incident scan` 的 `suspected` 会通知；Health `indeterminate` 可用 `QTS_WEBHOOK_ON_INDETERMINATE` 选择激活。main 未发布的 Plex／legacy reports 使用各自的 `QTS_WEBHOOK_ON_PLEX_INDETERMINATE` 与 `QTS_WEBHOOK_ON_LEGACY_RANSOMWARE_INDETERMINATE`，避免一个常年未知的旧固件 posture 产生大量通知。通知只会送出型号、固件、build、有限 finding／unknown 摘要；findings 只含 code 与选用的 severity，unknowns 只含 code，不会送出自由文本消息。Payload 不含凭证、hostname、序号、IP、share 名称或 evidence 路径。Scheduled reports 先原子发布 bundle，再尝试 webhook；送达结果只在 CLI receipt，不回写观察 bundle。Delivery 使用短 timeout、不跟随 redirect、不重试；错误不改变成功 observation 的 exit code。环境变量与秘密管理方式见[凭证注入指南](docs/SECRETS.md)。Mutation gate 仍关闭。

TS-431K 的 `/sbin/get_hd_smartinfo -d 1..4` 实测皆为空，而且系统未安装 `smartctl`；因此 `smart-details` 返回 `data_status: unavailable_on_firmware`，不会假造 attributes。`md9`／`md13` 的 `[128/3]` QNAP wide bitmap 也不套用一般 Linux md 的下划线规则，`degraded` 会是 `null`。

## 真实 dump 与 fixture 流程

```bash
# 在受信任管理电脑上连接 NAS，输出已脱敏数据
qts dump qts-dump-ts431k

# 离线确认 XML 可解析，并列出未知状态
qts fixture validate qts-dump-ts431k --json
```

`dump` v2 会保存 `sysinfo.xml`、`storage.xml`、`smart.xml` 与版本化 manifest。提交 fixture 前仍应人工检查内容；验证通过只代表结构可解析，不代表 NAS 健康。已审查的真实设备数据位于 `tests/fixtures/ts431k-qts-5.2.8-build-20251216`，手写 XML 只用于 edge cases。

## Incident / repair 工作流（目前为受限 v1）

`qts incident scan` 使用 QNAP File Station API 的 `get_tree`／`get_list` 做 bounded read-only inventory：最多扫描 100,000 个项目、深度 12；默认 10,000。仅扫描登录账户可见的共享文件夹名称，不读内容、不扫进程／行为／系统日志，也不代表完整 filesystem coverage。报告的 `coverage.truncated`、`coverage.depth_limited` 与 `coverage.truncation_reasons` 会明确标示项目数或深度上限造成的覆盖缺口；`partial`／截断扫描的无命中尤其不能解读为干净。已知规则包含 `.deadbolt`、Qlocker 的 `!!!READ_ME.txt`，以及大量 `.7z` 的低信心聚集；`.7z` 聚集可能是正常备份，单独不会升级成 `suspected`，需搭配勒索字条、DeadBolt 指针、QTS 告警或其他独立异常证据。无命中永远回 `indeterminate`，不回 `clean`；命中代表疑似而非确诊。官方事件说明、公告与 API 规格列于下方参考资料。

应变分工：

1. **scan**：保存有限扫描、health、可用的 RAID/QPKG observation 与 coverage gaps。
2. **contain**：只输出人工步骤，建议从 router/switch 限制外部与不必要用户端流量，同时保留受控管理／取证路径；不自动更改 NAS firewall 或 stop process。
3. **evidence**：创建全新本地目录、保存 JSON report、codes-only `summary.md` 和 SHA-256 manifest。`rescue --candidate-path`／`--attach-candidate` 只可导出 report 已列出的 IOC 范例，使用串流与大小上限，另算 SHA-256，并写入 `samples/sample-NNN.bin`（`source` 留在 receipt）；不运行文件、不传回 NAS。
4. **rescue**：全量数据恢复仍需先遏止、可信任重建与修补，再由离线／不可变备份恢复至新位置、验证后切换；本 CLI 不会在疑似受感染 NAS 上覆写还原。若疑似正在进行 Qlocker 活动，请依 QNAP 对应事件指引处理；家族与固件不同时应以对应官方公告为准。

### QNAP 官方事件与 API 参考

- [Qlocker 说明与处置指引](https://www.qnap.com/static/landing/2021/qlocker/response/en/)：Qlocker 事件响应信息与官方建议。
- [DeadBolt 安全公告（QSA-22-02）](https://www.qnap.com/en-us/security-advisory/qsa-22-02)：DeadBolt 事件与受影响产品／处置信息。
- [QTS File Station HTTP API v5（PDF）](https://download.qnap.com/dev/QNAP_QTS_File_Station_API_v5.pdf)：`incident scan` 使用之 File Station API 契约参考。

一般 `repair plan/apply` 的 code contract 已定义：计划有 15 分钟有效期与 hash `plan_id`；apply 要求逐字确认、设备身份相同、前置条件已核对，每一步重新读取 before state，操作后 readback 验证，失败即停止后续步骤。CLI 目前只输出 `refused` plan，因为 QNAP 写入 API/SSH 动作尚未通过真实设备测试；因此这不是可以改 NAS 的功能预告，而是安全框架先行。

## 内部架构

```text
CLI / JSON / MCP
       |
       +-- commands.py ------- 纯读诊断与 finding
       |       |
       |       +-- client.py -------- HTTPS + SID + QTS CGI
       |       +-- parsers.py ------- 固件差异容错解析
       |       +-- ssh_backend.py --- 固定 allowlist 命令，无任意 shell API
       |
       +-- config.py --------- 原子设置写入，不保存密码
       +-- redaction.py ------ dump 与支持数据脱敏
```

Web 后端适合 QTS 通用数据；SSH 后端只用于 Web API 无法可靠提供、且命令已列入 allowlist 的深度诊断。未来 local backend 会在 NAS 本机运行相同 allowlist，而不是开放任意命令。

## 安全模型

- 远程连接强制 HTTPS，只有 `localhost`／`127.0.0.1` 可使用 HTTP。
- 默认验证 TLS；`--insecure` 不会写成隐性默认值。
- 密码不放 CLI argument、不保存于 JSON config、不写入错误。
- SID 只存于 process memory，命令结束会尝试 logout。
- SSH 使用 `BatchMode=yes`，只运行程序内固定 allowlist。
- SSH probe 直接组合 argv，不经 `/bin/sh -c`；SMART bay 仅接受 `1..64`，没有任意 package 或命令参数。
- `dump` 默认脱敏 hostname、序号、接口 IP、netmask、MAC 与 DNS。
- MCP 无通用 `api_call`、shell、删除或修复工具。

详见 [SECURITY.md](SECURITY.md)、[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) 与 [docs/RESPONSE-WORKFLOWS.md](docs/RESPONSE-WORKFLOWS.md)。

## 测试

```bash
python -m unittest discover -s tests -v
python -m compileall -q qnap_nas_cli
```

CI 在 Ubuntu 22.04 上以 Python 3.8、3.12 与 3.13 运行测试，并在 Windows Server 2022、macOS 15 Apple silicon 与 Intel 上运行完整测试、建置／安装通用 wheel 及 `qts` CLI smoke test。正式 release 发布前，也会在上述三种平台安装同一个 release wheel。固定 Linux runner 的理由是 Ubuntu 26 已无 Python 3.8 toolcache。Live smoke test 不会在公开 CI 使用真实 NAS credential。

## Roadmap

1. 已完成：以 TS-431K/QTS 5.2.8 真实 fixture 固化 system、disk、volume 与 SMART summary parsing。
2. 已完成／有已知 unknown：以 TS-431K 真实 SSH fixture 与 live smoke 固化 RAID `/proc/mdstat`、物理磁盘拓扑、Container Station／Tailscale QPKG metadata；`smart-details` 在此固件仍为 `unavailable_on_firmware`（空 `get_hd_smartinfo`、无 `smartctl`），不宣称 SMART attributes 已齐；`md9`／`md13` QNAP 128-wide bitmap 语义仍 unknown。
3. 完成只读面与依赖图后，只挑 1～2 个低风险、可逆操作；每项强制 plan、dry-run、明确确认、post-verify 与 rescue steps。
4. 只有在确认第二管理账户、SSH／本地恢复路径与失联处置后，才评估更高风险操作。
5. RAID rebuild、SMART repair、磁盘写入与大幅防火墙修改不列入早期版本。
6. 已完成：Webhook 告警、定时健康报告与 Evidence Capsule（纳入 `0.4.0`）。

## 授权与商标

本项目采 [MIT License](LICENSE)，研究来源与授权记录于 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。本项目不隶属 QNAP Systems, Inc.；QNAP、QTS、QuTS hero 与其产品名称为各自权利人的商标。
