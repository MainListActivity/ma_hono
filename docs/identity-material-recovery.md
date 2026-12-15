# IdP 离线身份材料恢复集

此功能不备份会话、不改钥、不在生产自动运行。正常部署默认关闭。只把匹配 D1
的签名私钥（active、prepublished、尚未到期的 overlap）和现有 TOTP 解密键封装成
标准 age 密文。Worker 不落明文、不出站传给外部服务、不接受请求里指定收件人、
不初始化或修改 R2。签名材料缺失、公钥对不上、备份过程中 D1 清单/R2 代际变化、
超过 16 把或已有 TOTP 凭据却缺键，一律拒绝，不返回部分结果。已撤销/退役材料不会导出。

## 生产一次人工导出

1. 在离线受控机执行 `age-keygen -o recovery.agekey`，权限 0600。仅把
   `age-keygen -y recovery.agekey` 的 **X25519 公钥** 给部署管理员。私钥不进
   Worker、日常备份主机、Git、聊天或 CI；分开保管，并用合成密文演练解密。
2. 选取刚成功的 IdP D1 快照。用独立持有的回执核对对象名、字节数、密文 SHA-256；
   本端点不会读取 D1 备份桶，不能替操作者验证所填的归档摘要。固定同一工作窗口；
   自 D1 快照起至导出结束不换签名钥、不改 TOTP 根键。若授权变更发生过，重新配对和对账。
3. 由运维在实际 ma-auth 版本临时配置 `IDENTITY_EXPORT_AGE_RECIPIENT=<age1 公钥>`
   与 `IDENTITY_EXPORT_ENABLED=true`。两项先核对配对公钥及本地保管方，再确认当前
   Worker 活动版本、整个窗口无并行 deploy。关闭用 `IDENTITY_EXPORT_ENABLED=false`
   或移除变量；只配公钥不启用。检查 GET `/api/admin/identity-material/export`
   返回的布尔值（这是唯一公开状态，不带标识、配置值、钥或对象）。
4. 由人类管理员通过正常管理登录取得自己的新管理会话（5 分钟内），不使用服务主体或管理 API
   token。用只供本次调用的受限请求头文件（0600，内容一行 Authorization bearer）；
   不开 HTTP verbose/trace、不放 shell 参数或历史。如下在受限目录操作，勿覆盖旧密文：

   ```sh
   umask 077
   set +x
   test ! -e identity-material.json.age || exit 1
   # snapshot-ref.json 只放 {"object":"<已验证的 D1 文件名>","sha256":"<D1 密文 SHA-256>"}
   tmp="$(mktemp .identity-material.XXXXXXXX)"
   trap 'rm -f -- "$tmp"' EXIT
   curl --silent --show-error --fail --max-time 40 \
     --header "@$ADMIN_HEADER_FILE" --header 'Content-Type: application/json' \
     --data-binary @snapshot-ref.json \
     "$AUTH_BASE/api/admin/identity-material/export" --output "$tmp" || exit 1
   test "$(head -n 1 "$tmp")" = age-encryption.org/v1 || exit 1
   ln "$tmp" identity-material.json.age || exit 1
   shasum -a 256 identity-material.json.age
   ```

   应返回 200 和 age 密文。服务主体、非管理员和无会话统一 403。管理员在关闭时
   得到 404；当前管理员名单在每次导出时重新检查。认证正常但审计/材料校验失败时 503，不靠重试凑成功。Workers Free
   对 CPU 与每请求子请求有上限；收到 1102 或资源上限错误先关入口、保留上一个完整
   恢复集，不放宽权限、不反复重试。测试不等于实测生产 CPU 配额。
5. **先关入口**，读回 `{"enabled":false}`，再把密文放在与生产 R2 故障域独立的私有
   异地存储；整件读回核哈希。把材料密文与 D1 密文的对象名、长度、SHA、UTC、来源
   与保管责任人写入独立可信回执，不要只和两个归档一起存同一个桶。Age 防内容被篡改，
   不证明来源；知道公钥的人也能另造密文。核对 started/completed 审计仅记录人类管理员
   和操作结果；不要提交密文、令牌、实际清单或钥到公开仓库或日志。

## 恢复和隔离验收

先在离线私有目录按 D1 备份的独立可信回执核验、解密、导入新的本地数据库并运行
快照校验器（逐表行数、DDL 摘要、序列、完整性、外键）。不让在线 Worker 连接真实恢复库。
用合成快照和合成材料测试隔离 Worker，给它新 D1/R2 和三个空 KV，无生产绑定、域名、
邮件、告警、外部 hook、定时任务。离线受限目录最好位于内存盘。

将两个独立可信 SHA 从回执填入，下面命令只准备本机新目录，不接触任何 Cloudflare 资源：

```sh
node scripts/identity-material/restore-local.mjs \
  "$ABSOLUTE_AGE" "$OFFLINE_AGE_IDENTITY" "$MATERIALS_AGE" "$TRUSTED_MATERIALS_SHA256" \
  "$D1_ARCHIVE" "$TRUSTED_D1_SHA256" "$VERIFIED_RESTORED_SQLITE" "$NEW_PRIVATE_R2_STAGING"
```

脚本核对两个实际密文摘要、材料内绑定、已恢复 D1 的当期签名元数据和真实
RSA 公私钥签验，并逐条认证 D1 中 TOTP 密文的 AES-GCM 标签。成功后仅在新 0700 目录写入 0600 的 R2 材料，保留原对象名，绝不
重写现有目录。那是 **明文**，只在受控离线机或合成隔离中使用；不打包上传、不要分享。
生产灾难恢复把材料导入新的受限 R2 之前，须另有授权并复核凭据回退、撤销、禁用和
刷新令牌，不直接对恢复库切生产流量。

隔离 Worker 装入材料后读回：
- 原先独立钉住的公开指纹、kid、issuer、audience 不变；恢复前的有效票仍可验，恢复后新签发票也可用同一原公钥验证。
- 原有 TOTP 合成账号，密码正确但未完成二因子时不发票；原种子能完成第二因子。空或错误 TOTP 根键不是恢复成功，绝不静默降级。
- 三份 KV 均不回灌：旧浏览器/后台会话及注册管理令牌不恢复。用空 KV 证明旧浏览器会话不能免登，正常重新登录能工作。D1 中已撤销/停用状态仍需对账，旧票也不靠换 KV 立即失效。

回退：关闭开关并撤入口临时配置，不删可信密文。代码回退不会修改 D1、R2 或 KV，
也不需要运行迁移。若材料已泄露，另按 [签名钥紧急吊销](signing-key-rotation.md) 处置；
恢复不能复活已撤销钥。
