# 项目二:基于 LangGraph 的智能安全告警研判 Agent

独立的下游项目:读取**项目一**(Linux 主机安全巡检与应急排查系统)产出的 `output/alert.json`,
用 **LangGraph + 大模型** 完成 **调查 → 分析 → 研判 → 处置建议**,输出结构化 JSON 与 Markdown 研判报告,
与项目一构成完整的「安全检测 + 智能研判」链路。

## 它做什么(与"普通 LLM 总结"的区别)

- **不是我替你走固定流程**:Agent 根据当前调查结果**自己决定**下一步调用哪个工具、何时结束(LangGraph 条件边 + 控制器 + 循环上限)。
- Agent 可**自主选择**的调查工具:`check_ip_reputation`、`search_security_knowledge`、`analyze_login_pattern`。
- 解析校验、最终报告生成是**固定流程节点**(不由 Agent 决定)。
- 结论必须**引用证据**(结构化 claims + evidence_refs),由 **Python 确定性校验**(引用存在 / 数值一致 / 证据支持结论),**不编造情报**。
- 证据校验不通过会把**可用证据键清单**回喂给模型令其自我修正;步数耗尽或模型不可用则**规则降级**,永远有输出。
- **只给建议,不自动处置**(不封 IP / 不改防火墙 / 不改 SSH)。

## 图结构

```
ingest → initial_assess → planner ⇄ tools → assess → grounding →(未过回 planner)→ finalize → render
                                        └─(API 失败 / grounding 耗尽)→ rule_fallback → finalize
        (输入无效 / no_alerts)→ finalize
```

- `planner`:大模型决定下一步(调用工具 / 转入结构化研判)。
- `tools`:经**守卫**执行(白名单 / 参数校验 / 单轮+全程上限 / 超时 / 去重 / 未知拒绝)。
- `assess`:结构化输出 `claims + evidence_refs + final_risk + recommended_actions`。
- `grounding`:纯 Python 校验;未过则把"问题 + 可用证据键 + 允许的数值键"回喂给 planner。
- `rule_fallback`:模型不可用/校验耗尽时的**规则降级研判**(保留上游等级,仅凭证据升级)。

## 环境与部署

- 运行环境:VMware VM 内 Ubuntu(复用一台 Ubuntu 24.04 VM)。
- Python:**VM 内系统自带 Python 3.12** 建 `.venv`(不用 3.14)。
- 代码通道:`D:\proj2` 经 VMware 共享文件夹映射为 VM 内 `/mnt/hgfs/proj2`。
- 密钥:`~/.proj2.env`(仅放 VM 家目录,不进共享盘)。
- 依赖:`langgraph==1.3.0`、`langchain-core==1.9.2`、`langchain-openai==1.8.8`、`python-dotenv`、`PyYAML`。

## 快速开始(在 VM 内)

```bash
python3 -m venv ~/proj2venv && source ~/proj2venv/bin/activate
pip install -r /mnt/hgfs/proj2/requirements.txt

cp /mnt/hgfs/proj2/.env.example ~/.proj2.env && chmod 600 ~/.proj2.env
#   编辑 ~/.proj2.env 填 BASE_URL / API_KEY / MODEL_NAME

cd /mnt/hgfs/proj2
bash scripts/run_tests.sh                                   # 跑单测(89)
python scripts/run_agent.py \
  --input /mnt/hgfs/proj1/output/alert.json --out output --print-md
```

产物:`output/triage.json`、`triage.md`、`triage_trace.json`、`usage.json`。

## 目录结构

```
proj2/
├─ README.md / requirements.txt / .env.example / config/config.yaml
├─ src/
│  ├─ common/     io.py(JSON 多态加载)、llm_loader.py、usage.py(MeteredLLM)、config.py
│  ├─ ingest/     alert_ingest.py(7 态输入状态机、多告警展开)
│  ├─ tools/      ip_reputation / knowledge / login_pattern(3 个调查工具)、guard.py、registry.py
│  ├─ graph/      state / conditions / nodes / builder / prompts / schema
│  ├─ rules/      grounding.py(claims 校验)、fallback.py(规则降级)
│  └─ report/     render_report.py(JSON + Markdown)
├─ scripts/       check_env.py、run_agent.py、run_tests.sh
├─ data/          ip_intel.jsonl(模拟情报)、knowledge_base.jsonl
├─ tests/         unittest + fixtures/ + fake_llms/(FakeLLM 驱动,零 API 成本)
├─ output/        triage.json、triage.md、triage_trace.json、usage.json
└─ docs/          项目规划.md、工具契约.md、演示记录.md
```

## 已验证结果(真实环境)

- 单测 **89** 项全绿(阶段 1–7;零 API 成本,FakeLLM 驱动)。
- **真机端到端**(VM 内真实 `deepseek-flash` 经中转站):
  读项目一真实 `alert.json` → Agent **4 步**决策、调用 3 个调查工具 → 结构化研判 → `status=ok`、`final_risk=medium`(与上游一致),
  4 条结论全部**带精确证据引用**,并主动声明数据边界(基于上游证据、非原始日志分析)。
  用量:7 次 API 调用 / 14048 tokens(`usage.json`)。

## 安全边界

- **只输出调查结论与建议,不自动执行任何处置**(不封禁 IP、不改防火墙/SSH/文件/服务)。
- 告警与知识库文本视为**不可信输入**(防 Prompt Injection);模型**只能调用白名单工具**(纯 Python,不能执行 shell/任意代码)。
- API Key 仅在 VM 家目录 `.env`;API 请求遵循最小必要数据;记录调用次数/失败数/Token。
- 本地情报为**模拟数据**(`source=simulated`),保留地址段仅作示例;未命中情报 ≠ 安全。

## 文档

- `docs/项目规划.md` —— 阶段规划与验收结论
- `docs/工具契约.md` —— 调查工具的输入输出契约与 evidence_key 规范
- `docs/演示记录.md` —— 真机端到端演示记录