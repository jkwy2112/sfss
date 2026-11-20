# V2 扫描 Worker 契约

`sfss.pg_scan_worker.ScanWorker` 是一次执行的 PostgreSQL 编排器，使用迁移
001、002、`PostgresJobs` 和 `LocalBlobStore`。调用方提供新的数据库连接工厂、
存储实例及扫描器名称到回调的映射，按调度调用 `run_once()`；目前没有常驻进程、
CLI、生产扫描器接入或发布下载链路。

## 输入与扫描器信任边界

扫描输入来自已完成上传的隔离 artifact。Worker 校验传输、上传会话、artifact
的 owner、区域、大小、SHA-256 和策略绑定，校验双方区域、通道、主体和
send/receive 授权及传输有效期。传输创建时封存的 policy_version 决定必需扫描器
与审批要求；通道后来选择的新 active policy 不替换这一快照。

每个回调接收独立打开的只读二进制文件流，返回
`ScanOutcome(scanner, rule_version, outcome)`。名称必须匹配配置，规则版本为
1–255 字符非空字符串，结果为 `passed`、`failed` 或 `error`。回调是受信任的、
同步的、有执行时限的适配器，必须自行实现超时和资源约束。只读文件描述符不等于
沙箱；本模块不隔离恶意扫描器，不停止阻塞回调，也没有后台 heartbeat。
租约在调用前后续期，过期后不能复活。配置的租期必须容纳单次回调和整次散列读取。

扫描前后分别完整计算 SHA-256，并检查设备、inode、大小及纳秒 mtime/ctime；
回调前后也检查文件身份。大小和摘要必须同时匹配数据库封存值。扫描器异常、缺少
适配器、错误返回或无效返回均为执行错误，不能当成通过。必需列表为空也拒绝通过。

存储根必须仅允许受信服务写入。这些检查能发现扫描期间的变化，不能阻止最终检查
之后的特权写入。后续 release worker 必须再次独立核验内容、授权、策略证据及审批。

## 状态与事务

- 领取 scan job 使用 owner、generation 和未过期租约 fencing；开始事务写入
  `scanning` 与 `scan.started` 审计，扫描文件和执行回调不持有该数据库事务。
- 所有必需扫描器通过后，在最终事务重读并锁定授权和绑定，写入证据，转为
  `pending_release` 或 `pending_approval`，原子创建对应 Job/Outbox、写审计并确认
  scan job。这里没有签发审批、复制 released blob 或开启下载。
- 可信 `failed` 结果转为 `quarantined`；即使另一个适配器执行失败，也保留完整性
  已核验的明确失败证据。只有 passed 加执行错误时，不发布局部通过证据。
- 内容篡改、绑定变化或当前授权撤销直接隔离。最终授权撤销可以保留真实扫描证据，
  但不能创建 release/approval job。`released_ref` 始终不由扫描 worker 设置。
- 执行错误在次数未耗尽时回到 `pending_scan`，按 retry_delay_seconds 重试；耗尽
  则隔离并将 scan job 标记 failed。完整扫描结果和最终发布必须同一事务提交。
- 最终证据、状态、后续任务、Outbox、完成审计与 scan 确认共同提交或回滚。审计故障
  不确认任务；最终 ack 前过期也回滚已准备的发布。
- 崩溃后可重新领取过期租约，generation 递增，旧租约不能提交。当最后一次尝试
  崩溃，claim 将耗尽 job 标记 failed；没有可领取 scan job 时，reconcile 每次处理
  一个遗留 pending_scan/scanning 传输，将其隔离并审计。持续有可领取任务时该
  reconciliation 可能延后；调度方应安排队列清空或后续维护调用，当前没有独立维护循环。

`run_once()` 返回传输状态、`lease_lost` 或无任务时的 `None`。数据库操作失败抛出
脱敏的 `ScanWorkerUnavailable`，不包含路径、文件名、扫描器输出或原始异常文本。
调用方负责重新调度；不能据该返回值推断文件已经发布。

## 验证范围

`tests/test_pg_scan_worker.py` 复用上传集成 fixture，实际运行 PostgreSQL 16.2、
上传服务与 LocalBlobStore，覆盖通过/审批、失败隔离、多扫描器、执行错误/缺适配器
耗尽、内容篡改、授权撤销、策略快照、租约回收/最终 ack fencing、审计事务回滚和
崩溃耗尽 reconciliation。扫描回调是确定性的测试适配器，验证的是编排契约，
不代表真实 AV、DLP、恶意文件沙箱、生产权限或下载发布已验收。

```sh
PYTHONPATH=src:tests /tmp/sfss-v2-venv/bin/python -m unittest test_pg_scan_worker -q
```
