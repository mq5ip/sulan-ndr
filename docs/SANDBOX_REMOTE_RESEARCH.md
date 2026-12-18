# 沙箱动态执行能力与远端沙箱合规调研（t9）

> 调研日期：2026-12-18（Asia/Shanghai）。范围：本地代码审计 + 截至当日可读取的厂商官方公开资料。未联系任何厂商、未使用真实账号/密钥、未提交任何样本，未对公网沙箱发起调用。本文是工程选型记录，不是法律意见，也不构成对任何厂商服务现状或价格的长期保证。

## 1. 结论（先看边界）

- **当前产品没有隔离动态执行引擎。** 本地 `local_static` 只解析文件字节，`simulated` 只是确定性演示数据；两者都不运行样本。`GET /api/v1/system/info` 的 `features.sandbox_dynamic` 固定为 `false`。
- **“动态沙箱默认开启”未执行、未完成。** 本轮没有把任何能力开关改成 `true`，没有把远程 API 设为默认引擎，也没有新增可自动外传样本的适配器。现有默认保持 `engine=local_static`。
- **本轮未找到可直接启用的免费动态远端**：在可读取的官方材料中，免费/公开档存在商业使用限制或公开样本、无法删除等保密冲突；自托管的 CAPEv2 需要自行准备隔离虚拟化与受控网络，不能在当前应用主机上直接安全运行。此结论不代表市场上不存在其他可签约服务。
- **`is_simulated=false` 不等于“已动态执行”。** 对 `local_static` 它只表示结果非演示模拟；对 `remote_api` 它只表示不是本地生成模拟报告，实际是远端返回的声明。现有本地流程没有验证远端是否执行样本，不能把其报告写成“本系统真机动态验证通过”。

## 2. 代码现状与证据等级

| 能力/项目 | 现状 | 本轮证据等级 | 能说明什么 / 不能说明什么 |
|---|---|---|---|
| `local_static` | 默认引擎；只读静态特征分析 | 代码审计 + 自动化测试 | 报告带 `limitations="静态分析，未执行样本"`；没有本地执行闭环，不是动态分析器 |
| `simulated` | 显式演示引擎；正式版禁用 | 代码审计 + 自动化测试 | `is_simulated=true` 且明确未执行；不是真实检测结果 |
| `remote_api` | 仅运维显式配置后可用，须显式选择 `engine=remote_api` | 仅协议级本地桩验证 | 仅发 JSON 元数据并解析远端返回；没有与任何真实沙箱服务互通、没有真实凭据/样本上传或端到端动态分析通过证据 |
| VirusTotal / Triage / Hybrid Analysis / ANY.RUN / CAPEv2 | 未接入、未开户、未上传样本 | 仅官方公开资料调研（可读取部分） | 用于说明未启用原因；不构成价格、SLA、API 兼容性或合规认证结论 |

### 2.1 本服务实际边界（实现事实）

1. `src/backend/app/domains/system/info.py` 的 `features.sandbox_dynamic` 是固定 `false`，不是环境变量开关。
2. `src/backend/app/domains/intel/sandbox.py` 的引擎只有 `local_static`、`simulated`、`remote_api`；缺省为 `local_static`。`local_static` 是纯 Python 静态解析，不调用样本解释器、子进程或本地沙箱。
3. `remote_api` 需显式指定，且运维预先设置 `NDR_SANDBOX_API_URL`（或兼容变量 `NDR_REMOTE_SANDBOX_URL`）；可选 `NDR_SANDBOX_API_KEY`、`NDR_SANDBOX_API_TIMEOUT`。它不会因为配置了 URL 或凭据而自动替换默认引擎，也不会在 `local_static` / `simulated` 路径发请求。
4. 当前 `remote_api` 的请求体是 JSON，字段白名单恰为 `sha256`、`md5`、`sha1`、`filename`、`file_size`；不发送 `content` / 原始文件字节 / multipart 表单。返回的 `report.remote` 是远端输入（≤16KB）；`report.limitations` 可由远端返回覆盖，属于外部声明，本系统未独立核验。
5. 只在本地测试中用 `providers.http_request` 的替身验证了协议形状、缺省不外出、元数据白名单、失败记录与人工显式选择。**没有通过真实远端 API 进行动态分析，也没有真实厂商设备/租户凭据可做验证。**

## 3. 官方资料调研（截至 2026-12-18）

### 3.1 VirusTotal Public API

- [Public API vs Premium API](https://docs.virustotal.com/reference/public-vs-premium-api.md) 说明 Public API 有免费配额与严格用途限制（约 500 请求/天、4 请求/分钟），并明确不得用于商业产品或商业服务，也不得用于不贡献新文件的业务工作流；Premium 的配额、行为虚拟化等能力需按许可获取。
- [Files and scan](https://docs.virustotal.com/reference/files-scan.md) 说明通过 API 提交或查询的 IoC 会进入 VirusTotal 数据集并对社区可见，不能提交敏感、保密或个人信息。
- **结论：** 免费 Public API 不能作为商业 NDR 默认自动化动态分析依赖；对从客户流量还原的样本进行查询/上传也有数据外传与保密风险。未使用任何 key，未向 VirusTotal 发送请求。

### 3.2 Triage（tria.ge，Recorded Future Sandbox）

- [FAQ](https://tria.ge/docs/faq/) 说明免费公共 Sandbox 的提交对所有用户可见且不能删除；私有分析属于付费的 Enterprise Sandbox。
- [Cloud API Submit](https://tria.ge/docs/cloud-api/submit/) 描述通过 Bearer 凭据 multipart 上传样本（`POST /samples`）及行为分析；[API/用户权限](https://tria.ge/docs/cloud-api/users/) 描述组织角色与 API 访问权限。
- **结论：** API 可以接收样本，但公开免费档与“不自动外传客户样本/默认可保密”的边界冲突；采用私有、可删除、合同约束的分析需商务采购与用户授权，本轮未接入、未开户、未上传。

### 3.3 Hybrid Analysis / VxAPI

- Hybrid Analysis 的官方 [VxAPI README](https://raw.githubusercontent.com/hybrid-analysis/VxAPI/master/README.md) 提到有限的免费 key，以及文件提交、系统状态相关等部分操作仅在使用 Premium API key 时可用。
- 官网 API 参考/条款页面本次只得到需脚本执行的页面壳，无法独立核验完整条款、公开性和数据保留政策。
- **结论：** 仅能确认“部分自动提交/系统状态能力归 Premium”的官方连接器说明，不能把免费 key 当作完整、免费、可保密自动提样通道。未使用账号或样本测试。

### 3.4 ANY.RUN

- 官方 [API 页面 https://any.run/api/](https://any.run/api/) 与 [套餐页面 https://any.run/plans](https://any.run/plans) 本次返回反自动化验证页，未能核验 API 权益、价格和数据处理条款；未尝试绕过，也未使用第三方转述代替官方条款。
- **结论：** 需要采购/合规确认，证据不足，不接入、不声称已有免费 API。

### 3.5 CAPEv2（自托管候选）

- 官方仓库的 [LICENSE](https://raw.githubusercontent.com/kevoreilly/CAPEv2/master/LICENSE) 为 GPLv3；[README](https://raw.githubusercontent.com/kevoreilly/CAPEv2/master/README.md) 说明它运行在隔离环境，依赖受控 guest VM、hypervisor、guest 代理/监控、快照和网络隔离等组件。
- **结论：** 可以作为未来的自托管研究方向，但不是零基础设施的库，不能在当前应用主机或未隔离环境直接执行不可信样本；本轮没有安装、启动、下载 guest 镜像或声称完成部署。许可证与产品分发需另做合规审查。

## 4. 为何不新增自动远端适配器

- 没有已确认的私有/商业授权、预算或数据保护协议，也没有用户对具体样本外传的明确同意。
- 现有 `remote_api` 是运维控制的通用 JSON 接口，只做元数据发送和结果归一；不能把它包装成“免费动态沙箱已默认开启”。
- 若后续引入真实动态远端，至少需要单独评审：许可与地域、数据处理协议和保留/删除策略、样本上传是否显式逐次授权、默认不发送文件、目标域名白名单、凭据从受限环境注入且不落库、请求预算/超时/取消、审计脱敏、网络隔离与最小权限。
- 若选择自托管，需要在独立隔离网络部署，包含快照回滚、隔离网卡/无外网或受控模拟互联网、guest 监控与主机加固；不能与应用主进程共用凭据或直接挂载生产数据目录。

## 5. 回归测试与完成口径

- `src/backend/tests/domains/test_intel_sandbox.py::test_sandbox_dynamic_disabled_and_default_engine_never_sends_remote`：即使远程 URL 已配置，`/system/info.features.sandbox_dynamic` 仍为 `false`；默认静态分析与模拟引擎标注真实边界，且不调用 `providers.http_request`。
- `src/backend/tests/domains/test_intel_sandbox.py::test_remote_api_sends_metadata_allowlist_only`：显式选择远程引擎时只发送五个元数据字段，不上传样本标记、文件字节或表单，并保留“未在本地上传或执行样本”的限制说明。
- 本次完成的是“无合规可用远端引擎时的诚实降级、文档订正与回归测试”；**不是动态沙箱部署完成**。没有真实动态引擎、没有真实厂商对接、没有真机动态验证；默认开启一项明确未完成。
