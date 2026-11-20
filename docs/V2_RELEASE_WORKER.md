# V2 释放 Worker 契约

`ReleaseWorker(connect, storage, lease_seconds=60, retry_delay_seconds=10)` 提供
一次执行的 `run_once()`。它只领取 release job，仅处理 `pending_release`，
返回 `released`、`quarantined`、`pending_release`、`lease_lost` 或无任务时的
`None`。数据库故障抛出脱敏 `ReleaseWorkerUnavailable`。调度和重试调用由调用方
负责；此模块没有生产常驻进程、真实扫描器或部署功能。

## 资格与事务

最小链路为上传隔离文件 → 必需扫描通过 → 无需审批的释放。释放读取传输封存的
历史 policy_version，当前 channel.active_policy_id 的变化不会替换它。必须覆盖
历史策略全部 required_scanners；每个对应证据绑定当前 transfer、artifact、摘要、
policy，具有非空合法规则版本、integrity_verified=true 和 passed 结果。同扫描器
另一规则版本存在 failed/error/unknown，也不能以其中一条 passed 掩盖。无扫描器
要求、缺证据或不可信证据均隔离。

**approval_required 策略只接受受信 V2 审批回执。** 迁移 004 及审批适配器见
[V2_APPROVAL_RELAY.md](V2_APPROVAL_RELAY.md)：决策必须与不可变 request/receipt 完整
绑定；仅手填 approved 行、改变传输状态或补 release job 均不能跳过此边界。
未配置或未登记受信 request 时继续失败关闭；真实企业审批提交尚未接线。

开始和最终发布分别读取当前主体、区域、通道、send/receive 授权、有效期以及上传/
artifact 绑定。锁序与扫描/上传保持一致：job → 排序区域 → principal → transfer →
channel/grants/policy → upload/artifact → scan evidence。文件复制和完整摘要校验
在事务外；最终发布重新锁定和比较快照，持通道 SHARE 锁到提交。因此通道停用先
提交则释放拒绝；释放先取得 SHARE 则停用 UPDATE 等待该发布事务结束。

最终事务在证据锁和候选身份检查之后再次读取数据库时钟验证传输 TTL，避免等待
锁跨过有效期。设置 artifact.released_ref 必须更新恰好一行。released_ref、
transfer.released、完成审计和 job ack 共同提交或共同回滚；最后确认仍校验 owner、
generation 和租约有效期。不会把一个零行 artifact 更新记为释放成功。

## 文件准备与信任边界

`LocalBlobStore.prepare_release(StoredBlob)` 只接受严格服务器 UUID 格式的
quarantine 引用。它使用安全目录 fd、NOFOLLOW、独占创建、fsync、只读模式和
不覆盖发布，将源内容复制到独立 inode 的 `released/<server UUID>` 候选；不会
硬链接隔离源。复制中验证完整大小/摘要及源 fd 和命名文件身份，之后重开候选完整
校验。源和候选互不共享 inode，候选文件权限为 0400、目录为 0700。

`verify_blob` 返回完整核验后的身份（设备、inode、大小、mtime_ns、ctime_ns、
链接数）。Worker 在事务外记录候选身份，最终授权锁取得后、紧邻数据库发布前，
通过 `check_identity` 重开候选并比较 fd 与命名文件身份，发现锁等待期间的修改或
替换则隔离；这里不会在锁内再次完整散列大文件。

存储根和服务 UID 必须受信。只读权限与身份复查不能阻止有权限的恶意写者在最终
检查之后修改文件，也不构成恶意文件沙箱或操作系统不可变保证。下载必须独立复查
当前授权、状态、证据和释放文件完整性，不能仅凭 released 路径或 Worker 返回值
发送内容。本模块本身不提供下载接口或直链。

候选创建后发生授权撤销、完整性失败、数据库/审计失败、租约丢失或提交结果未知，
均不立即删除候选。只有数据库引用已发布的对象才可由下载服务授权访问。引用和
宽限期感知的孤儿清理由后续维护流程负责，当前没有自动清理器。

存储 IO 错误有界重试；耗尽则隔离并将 job 标记 failed。最后一次执行崩溃后，
claim 将过期耗尽 job 标记 failed；无可领取 job 时，每次 reconcile 一个仍处于
pending_release 的遗留传输并审计隔离。持续有任务时 reconciliation 可延后。

## 验证

```sh
PYTHONPATH=src:tests /tmp/sfss-v2-venv/bin/python -m unittest test_v2_storage test_pg_release_worker -q
```

专项在独立 Python 3.12 / PostgreSQL 16.2 下实际运行。覆盖独立副本、摘要/身份与
篡改、缺失/错误/部分证据、审批失败关闭、当前授权和历史策略、两种通道停用顺序、
审计及零行更新回滚、最终 ack fencing、旧 generation、TTL 越界、重试耗尽及崩溃
恢复。受控故障注入不代表生产权限、真实扫描器、审批流程或目标环境部署已验收。
