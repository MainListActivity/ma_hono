# Security scan 检查点

每个排程或认可的 main 手工/变更验收继续真扫依赖、增量 Git、Actions 日志、
Actions artifacts。发现问题仍发公司告警并保持作业失败。仓库权限是
`contents: read`、`actions: read`，没有 Cloudflare 凭据或部署步骤。
扫描代码变更的 PR 只跑离线测试；合入 main 后才在变更验收中跑一次真实扫描。

运行进度是普通 GitHub Actions artifact，保留 30 天，只含 Git SHA、
日志与 artifact 的进度游标、待复查 ID 和已记录的永久缺口 ID。没有原始日志、
发现内容、邮件地址、令牌或密钥。只恢复同仓这个工作流在 main 的已完成运行的
对应尝试文件；拒绝未信任的来源、损坏的归档、校验值不一致和无效 schema。
同组作业串行，开始后 main 若前移，旧作业不发布检查点。

首次从已核对的历史 Git blob **只读**继承进度，校验 Git blob SHA、schema，
并确认记录的 Git SHA 是当前扫描的祖先。已删除或过期的 artifact 不作已扫证据；
从较早可信 checkpoint 或旧已核状态尽量补扫，已有过期缺口仍记录。恢复暂时
不可访问或校验异常时，从安全旧状态/仓库审计基线重扫、报告告警、不覆盖较新
游标。outcome 或缺口仍按原规则处理，不把局部失败当作已覆盖。

旧 `security-scan-state` 分支只留历史。它含过时的 Worker 配置，**不要推送、
更新或重跑旧版有 Git 写入的 Security scan 工作流**，否则仍可能触发
Workers Builds 的生产 Worker 版本上传。本修复不改变其他分支的 Workers
Builds 策略。
