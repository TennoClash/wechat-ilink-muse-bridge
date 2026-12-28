# 上游主仓更新兼容与同步 SOP（Upstream Sync & Rollback）

本仓库为 `gfydfhcf/wechat-ilink-muse-bridge` 的 Muse 精简加固 Fork（`TennoClash/wechat-ilink-muse-bridge`），
初版基线 `30e9a25`（2026-12-24），当前已合并同步至上游 `v1.3.4` (`ebf7766`) 及后续主干 **`203aab1`**（2026-12-29，含 #23 下行连续 `app_error` `downlink_dead` 告警闭环、欢迎语发送审计、#29 `release_fetch_failed` 区分与 #25 systemd 代理文档；`v1.3.4` 前回滚点：`7f83bae`，`v1.3.4` 节点：`aafbc4f`）。

---

## 1. 分支与代码隔离架构（为什么后续好合并）

1. **双分支隔离**
   - `main`：**100% 干净镜像上游 `upstream/main`**，永不直接提交任何定制改动。
   - `muse-hardened`（Fork 默认分支）：存放全部 Muse 精简改造与安全加固提交。
   - 任意时刻执行 `git diff main...muse-hardened` 即可复现相对上游基线的完整 diff。

2. **Sidecar 外挂模块隔离**
   - 全部新增策略、角色分级、带外核验、8 态快照读写与自检、`append-memory-event`、状态清理与 B1 补发队列均集中在独立文件 **`muse_ext.py`**（以及 `docs/` 与 `tests/test_muse_*.py`），上游不会触碰这些文件，**冲突面积为 0**。
   - 7,554 行的 `ilink.py` 内仅保留约 80 行带 `# MUSE_EXT:` 注释锚点的薄入口调用。上游修复 iLink 协议、CDN 下载、重定向安全等代码时，绝大部分提交均可无冲突自动合并。

3. **自动安全不变量回归门禁（`tests/test_muse_invariants.py`）**
   - 每次合并上游更新后，运行单测会自动扫描并阻断以下静默回归：
     - A1：任何脚本/代码重新引入 `version-check --notify` / `update-to` / `subscribe` 自动调用点，或默认开关被打开；
     - A2：`append-chatlog` 默认拒写被破坏，`ilink-dispatch.sh` 恢复调度 `chatlog-rotate`；
     - A3：`ilink-dispatch.sh` 丢失 `media-prune` 调度或保留期被改回 30 天；
     - A4：入站批次丢失 `sender_id`/`role`、`member_ids` 被误写进 `owner_ids`、`ilink-warm-wait.sh` 丢失 `ROLE_SWITCH`；
     - A5：`memory-merge` DUE 复活、快照 8 态校验被削弱、`append-memory-event` 放行 secret 或非 `proposed` 状态；
     - A6：欢迎语或文档重新混入订阅/求 star 推广话术；
     - A7：上游安全单测（无重定向、上传 URL SSRF 校验、原子写 fsync、0600/0700 权限）回退。

---

## 2. 跟进上游更新的标准步骤（人工审 diff，严禁自动升级）

```bash
# 1. 拉取上游最新提交并快进镜像分支 main
git fetch upstream
git checkout main
git merge --ff-only upstream/main

# 2. 审查上游新增提交，特别留意安全修复与协议变更
git log --oneline muse-hardened..main
git diff --stat muse-hardened..main

# 3. 切回加固分支并合并（保留清晰合并历史，不强推已部署提交）
git checkout muse-hardened
git merge main

# 4. 如有冲突：优先保留上游协议/安全修复，保留所有 # MUSE_EXT: 锚点；
#    特别核查 AGENTS.md（上游契约变化需人工对照同步，不盲目覆盖 A1-A6 条款）

# 5. 在 Linux 环境运行全量单测 + 不变量门禁 + 凭据扫描
python3 -m py_compile ilink.py muse_ext.py daemon.py port_from_repo.py
for s in examples/muse-hook/*.sh; do bash -n "$s"; done
python3 -m unittest discover -s tests -v
gitleaks git --no-banner --redact .

# 6. 全绿通过后推送至 Fork
git push origin main muse-hardened
```

---

## 3. 回滚到上游基线 `30e9a25` 的标准流程（免重扫）

如果改造版在 Muse 云 VM 运行期间出现问题，可直接切回上游基线 `30e9a25` 原样部署：

1. **状态文件向后兼容性保证**：
   - `session.json`、`contacts.json`、`seen_ids.json`、`send_ledger.json`、`send_audit.jsonl`、`quote_cache.json` 格式均**未破坏性修改**，切回 `30e9a25` 无需重新扫码。
   - **`owner.json` 防提权回滚设计**：指挥官在 `owner_id`/`owner_ids` 中，妻子（`member`）仅存于新增字段 `member_ids` 与 `roles` 中。切回 `30e9a25` 时，基线代码忽略未知字段——**指挥官无缝续用，妻子账号自动 fail-closed 暂停收信，绝不会静默提权成完整 Owner**。
   - **B1 补发队列处置**：`proactive_retry_queue.json` 为独立新文件，基线代码自动忽略它。回滚时按工单约定将其归档或删除并记录一条丢弃日志（不回放旧积压），例如：
     ```bash
     if [ -f "$ILINK_DATA_DIR/proactive_retry_queue.json" ]; then
       echo "[$(date '+%F %T')] ROLLBACK_DISCARD: proactive_retry_queue.json dropped on rollback to 30e9a25" >> "$ILINK_DATA_DIR/poll.log"
       rm -f "$ILINK_DATA_DIR/proactive_retry_queue.json" "$ILINK_DATA_DIR/proactive_retry_queue.lock"
     fi
     ```
2. **代码与 Hook 副本同步切换（Muse 云 VM 安装步骤）**：
   - 停止 `ilink-daemon`；
   - 切出 `30e9a25` 代码并同步替换 `~/hooks/scripts/` 下全部 5 个 hook 脚本副本（`ilink-watch.sh`、`ilink-warm-wait.sh`、`ilink-dispatch.sh`、`ilink-keeper.sh`、`ilink-pending-watchdog.sh`）；
   - 在基线模式下通过配置/cron 临时关闭自动更新调用与 `memory-merge`/`chatlog` 调度；
   - 重新启动 `ilink-daemon` 并运行 `python3 ilink.py health --offline` 验证。
