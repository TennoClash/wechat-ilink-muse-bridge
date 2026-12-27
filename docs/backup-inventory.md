# 状态目录备份归属与恢复核查清单（A7）

> 本清单覆盖 Muse 云 VM 上微信桥的全部状态文件（`$ILINK_DATA_DIR` / `BRIDGE` 与 `$ILINK_HOOK_STATE_DIR` / `STATE_DIR`），
> 供 Muse 安装前对接每日 `age` 加密备份策略时逐项定案。
>
> **默认原则**：凭据文件（`session.json`）与会话令牌（`contacts.json` 中的 `context_token`）**默认排除出备份**（代价：云 VM 彻底丢失重建后重新扫码一次即可恢复，换取零旧令牌泄露面与零旧白名单回放风险）。

---

## 1. 数据目录（`$ILINK_DATA_DIR` / `BRIDGE`，目录权限 `0700`）

| 文件 / 目录 | 权限 | 内容与敏感度 | 默认备份归属 | 理由与恢复方式 |
| --- | --- | --- | --- | --- |
| `session.json` | `0600` | **最高危凭据**：`bot_token` + 轮询 `cursor` + `login_at` | **排除（默认）** | 泄露等同接管机器人；VM 丢失后重新 `qrcode` + `login` 扫码重建，成本极低。若特批纳入加密备份，须严格执行第 3 节恢复复核。 |
| `contacts.json` | `0600` | 敏感令牌：各账号 `context_token`（约 4.5h~24h 过期）+ `typing_ticket`（9m 过期） | **排除（默认）** | 强时效易过期，备份恢复时大概率已失效；任何白名单账号发一条微信即自动重建。 |
| `owner.json` | `0600` | **关键授权配置**：`owner_id`、`owner_ids`、`member_ids`、`roles`、`approval_audit` | **加密保留（age）** | 承载角色分级与批准审计；**恢复时必须执行第 3 节白名单复核**，防止旧备份复活已撤销账号。 |
| `send_ledger.json` | `0600` | 发送幂等账本（key → `client_id` / 状态 / 哈希，无正文，保留 7~30 天） | **加密保留（age）** | 防止恢复后重放旧 key 导致重复投递；不含聊天正文。 |
| `send_audit.jsonl` | `0600` | 发送审计流水（时间戳/方向/收件人/结果/错误类，无正文，上限 1000 行） | **加密保留（age）** | 排障与对账依据，不含正文与 token；与 `send_ledger.json` 同步备份可避免 `health` 报“有审计无账本”告警。 |
| `seen_ids.json` | `0600` | 最近 2000 条已投递入站 `message_id` 去重表（无正文） | **加密保留（age）** | 降低游标重置后旧消息重放概率；体积小、无明文。 |
| `unknown_senders.json` | `0600` | 待批准陌生人 ID、次数、过期时间与加盐核验词哈希（无明文） | **排除** | 7 天自动过期；VM 重建后对方重新发送核验词即可，避免陈旧待批项复活。 |
| `quote_cache.json` | `0600` | 引用消息缓存（含对话正文摘要与媒体路径，A3 默认 7 天裁剪） | **排除** | 含聊天明文面，遵循「不在备份留存微信对话明文」原则；缺失仅影响旧消息引用还原，不影响收发。 |
| `media/` | `0700` / `0600` | 已下载解密的微信图片/文件/视频（A3 默认保留 7 天 + 500MB） | **排除** | 明文附件面且体积大，属于可弃缓存，不进每日备份。 |
| `proactive_retry_queue.json` | `0600` | B1 主动推送补发队列（含非敏感推送正文，上限 24 小时） | **排除** | 强时效（24h 过期）且含推送正文；回滚基线 `30e9a25` 时直接丢弃并记日志。 |
| `chatlog.md` / `chatlog-*.md` | `0600` | 明文聊天记录（A2 默认关闭，生产环境**不应存在**） | **排除** | A2 明确默认关闭；即使临时开启调试也绝不进长期备份。 |
| `delivery_pending.json` | `0600` | 已发待回声确认追踪表（120 秒窗口） | **排除（可恢复）** | 瞬时运行态，2 分钟即过期。 |
| `prune_audit.jsonl` | `0600` | A3/B1 清理与过期丢弃元数据审计（无正文，上限 500 行） | **加密保留（可选）** | 仅含文件名/ID/耗时元数据，不含正文。 |
| `poll.log` / `alert-state.json` / `rescan_notified` / `token_stale.json` / `ledger_corrupt.json` | `0600` | 运行日志与告警状态机 | **排除（可恢复）** | 瞬时故障态；恢复旧告警态反而误报。 |
| `bind_state.json` / `bind.lock` / `*.lock` / `*.tmp-*` | `0600` | 临时锁文件与绑定瞬时状态 | **排除（可恢复）** | 严禁备份锁文件，避免恢复后死锁或误续旧绑定。 |
| `version_notify.json` / `version_check_cache.json` / `update_offer.json` / `subscribe_ask.json` | `0600` | A1 已默认禁用的更新/订阅遗留文件 | **排除** | 改造版默认不生成、不依赖。 |
| `update_manifest.json` / `*.bak-*` | `0600` | 升级备份清单与 `.bak` 副本 | **排除** | 代码由 Git 仓库（`TennoClash/wechat-ilink-muse-bridge`）单一真相管理。 |
| `ilink-daemon.service`（home 备份） | `0644` | 本机路径化的 systemd unit 备份（`ilink-keeper.sh` 依赖） | **加密保留（age）** | `/etc` 不随云 VM 持久化，保留此备份可自动拉起 daemon。 |

---

## 2. Hook 状态目录（`$ILINK_HOOK_STATE_DIR` / `STATE_DIR`，目录权限 `0700`）

| 文件 | 权限 | 内容与敏感度 | 默认备份归属 | 理由与恢复方式 |
| --- | --- | --- | --- | --- |
| `shared-context.md` / `shared-context.household.md` | `0600` | A5 跨旁聊近况摘要快照（小时级生成，6h 失效） | **排除（可恢复）** | 由 Muse 侧每小时 `context-refresh` 自动重新生成，恢复旧快照反而触发过期跳过。 |
| `memory-events.jsonl` | `0600` | A5 微信侧提议事件队列（固定 `status=proposed`，最多 200 行） | **加密保留（age）** | 尚未经指挥官主窗确认沉淀的提议事件，备份防丢；恢复后仍需人工确认，绝不自动合并。 |
| `ilink-pending.json` / `ilink-processing.json` | `0600` | 在途入站消息批次（含明文与 `context_token`） | **排除** | 含明文且强瞬时，成功 ack 后即删；备份恢复旧批次会导致重复回复。 |
| `ilink-pending.json.corrupt-*` / `ilink-commit-pending.json.corrupt-*` | `0600` | 损坏隔离队列（A3 超过 7 天自动清理） | **排除** | 排障现场，不进长期备份。 |
| `ilink-commit-pending.json` | `0600` | 两段式提交暂存游标 | **排除（可恢复）** | 瞬时态，与 `session.json` 强绑定，单独备份无意义。 |
| `ilink-warm.json` / `ilink-heartbeat` / `ilink-daemon-heartbeat` / `ilink-daemon-status.json` / `ilink-daemon.log` | `0600` | 热态标记、心跳与守护进程状态 | **排除（可恢复）** | 进程运行即自动刷新。 |
| `ilink-dispatch-state.json` / `ilink-keeper-*-state.json` / `ilink-watchdog-state.json` | `0600` | 定时分发与看门狗时间戳状态 | **排除（可恢复）** | 文件缺失时各子任务幂等重跑一次即自动重建。 |
| `*.lock` / `ilink-daemon-off` / `ilink-watchdog-off` | `0600` | 锁与人工维护开关 | **排除** | 严禁备份锁与静默开关。 |

---

## 3. 恢复后强制复核流程（防旧备份复活已撤销白名单）

1. **恢复 `owner.json` 后（无论是否备份 `session.json`）**：
   - 启动 `ilink-daemon` 和 hook **之前**，必须先检查 `owner.json` 中的 `owner_id`、`owner_ids`、`member_ids`、`roles` 及 `approval_audit`；
   - 核对每一条白名单 ID 与当前有效成员一致，确认**不存在已被撤销但被旧备份“复活”的账号**；
   - 如有已撤销账号，立刻运行 `python3 ilink.py revoke-sender <id> --by commander --channel main_chat` 清除。
2. **若特批将 `session.json` / `contacts.json` 纳入 `age` 加密备份（非默认）**：
   - 必须先核对备份时间戳与 `session.json` 的 `login_at` 年龄，确认未触发过主动吊销或换号；
   - 恢复后立即删除旧 `contacts.json`（或等待白名单成员发消息自然刷新 `context_token`），严禁拿陈旧 `context_token` 批量推送；
   - 运行 `python3 ilink.py health` 确认 token 有效性；若已吊销或有泄露疑虑，立刻在微信端退出该机器人授权并重新 `qrcode` + `login`，覆盖旧 `session.json`。
3. **每日备份排除参数示例（供 Muse 备份脚本参考）**：
   ```text
   # 明确排除清单（相对桥目录与状态目录）
   session.json
   contacts.json
   unknown_senders.json
   quote_cache.json
   proactive_retry_queue.json
   chatlog*.md
   media/
   *.lock
   *.tmp-*
   *.bak-*
   ilink-pending.json*
   ilink-processing.json
   ilink-commit-pending.json*
   ilink-warm.json
   ilink-heartbeat
   ilink-daemon-heartbeat
   ilink-daemon-status.json
   ilink-daemon.log
   poll.log
   shared-context*.md
   ```
