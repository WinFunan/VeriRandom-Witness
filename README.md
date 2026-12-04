# VeriRandom Witness

最小可用的 VeriRandom 重放存证服务。服务端接收客户端导出的 `DrawProof`，用与客户端相同的 C# 验证内核重放，检查 proof 自洽性，然后用 ECDSA P-256 签发回执，并为每个客户端维护一个只追加的链锚。

## 当前范围

已实现：

- `POST /v1/proofs/attest`：普通 `OfflineReproducible` 证明的重放、校验、签名、链锚
- `POST /v1/own-proofs/attest`：Own 参考链节点锚定，要求对应的 Up 证明已锚定
- `POST /v1/online-draws`：在线抽取，服务端用本地 CSPRNG 产生熵、计算结果并返回 `OnlineWitnessed` proof 和熵
- `POST /v1/notarizations`：旧路径别名，处理逻辑与 `/v1/online-draws` 相同，但请求体仍需新字段
- `GET /v1/chains/head`、`GET /v1/chains/{clientId}`：显式查询 Up / Own 链头
- `GET /v1/keys`：`keyId` 和 SPKI 公钥（用于填进客户端）
- `GET /healthz`：数据库和密钥健康检查
- SQLite 幂等存储：`proofId` 重复提交返回原回执
- 链状态：`genesis` / `continuous` / `duplicate` / `behind` / `gap` / `broken` / `conflict` / `unchained`
- xUnit 测试：内核重放、结果一致性、回执签名与绑定、链锚、在线抽取

暂不包含：

- 正式公证语义的独立账本：`/v1/notarizations` 只是在线抽取的兼容别名
- RFC 3161 TSA（客户端自己申请，服务端不需要）
- 透明度日志 / Merkle root 发布
- 限流、配额、管理后台
- Windows 证书库 / CNG 非导出密钥（当前是 PFX）

## 前置

- 开发机：.NET 10 SDK
- 部署：Windows Server + IIS + .NET 10 Hosting Bundle（Hosting Bundle 已包含 .NET Runtime、ASP.NET Core Runtime 和 ANCM，不需要再单独装运行时）
- 环境变量 `WITNESS_KEY_PASSWORD`，至少 12 个字符

## 本地运行

```powershell
$env:WITNESS_KEY_PASSWORD = "change-me-please-12345"
dotnet run --project src/VeriRandom.Witness
```

开发环境 `appsettings.Development.json` 打开了 `AutoGenerateKey`，首次启动会在 `data/keys/witness.pfx` 生成 P-256 密钥。生产默认 `AutoGenerateKey=false`，请显式提供 PFX。

获取公钥：

```powershell
Invoke-RestMethod http://localhost:5080/v1/keys
```

把返回的 `publicKey` 原样填入客户端 `WitnessClient.WitnessPublicKey` 常量，把 `WitnessServiceUrl` 指向服务根地址（例如 `https://witness.example.com/`）。

## 构建与 CI

```powershell
dotnet build VeriRandom.Witness.sln -c Release
dotnet test VeriRandom.Witness.sln -c Release
```

`.github/workflows/build.yml` 会：

1. checkout 本仓库
2. 按 `VERIRANDOM_KERNEL_SHA` 把主仓库 checkout 到 `.deps/verirandom`
3. 只 sparse-checkout 三个 Verification 目录
4. build / test / publish

如果主仓库是私有的，在 workflow 的 checkout 步骤加 `token: ${{ secrets.VERIRANDOM_READ_TOKEN }}`。`NuGet.config` 只使用 nuget.org，不依赖 Visual Studio 的 fallback 目录。

> **Visual Studio 版本要求**：项目目标是 `net10.0`，需要 **Visual Studio 2026（18.0+）** 或 `dotnet` CLI；Visual Studio 2022 不支持 `net10.0`。

## 推送到 GitHub

把仓库推送到 GitHub：

```powershell
git remote add origin https://github.com/<你的账号>/VeriRandom-Witness.git
git push -u origin main
```

推送后 workflow 会自动跑。建议在仓库的 **Settings → Secrets and variables → Actions → Variables** 里设置 `VERIRANDOM_KERNEL_SHA`，以后升级内核只改变量，不改 workflow；未设置时使用 workflow 里的固定 SHA 兜底。

## 验证内核同步

服务端不引用整个 `SecRandom.Core`（会带入 Avalonia 等 UI 依赖），只链接验证相关源文件。

- 固定提交记录在 `kernel.lock.json`
- 本地开发：运行 `.\scripts\fetch-kernel.ps1`，按 `kernel.lock.json` 拉取固定提交
- CI：签出 `WinFunan/VeriRandom` 到 `.deps/verirandom`，只拉三个 Verification 目录
- 升级：修改 `kernel.lock.json` 和 CI 的 `VERIRANDOM_KERNEL_SHA`，跑完整测试

文件清单在 `src/VeriRandom.Witness.Kernel/VeriRandom.Witness.Kernel.csproj`，保持显式列表，不要改成 glob。当前固定提交：`ede117e57f55fed33d07805d1713ecee35c050bc`。

## 版本兼容

服务端当前接受：

- proof 格式：`v1` / `v2` / `v3`
- `algorithmEngineVersion`：`3.3.0` / `3.4.0` / `3.5.0` / `3.6.0` / `3.7.0`
- 新抽样模式：`SequentialOrder`（3.6.0）、`GroupUniform`（3.7.0）
- `NumberUniformPermutation` 数字抽取（3.5.0）

兼容策略：

- 旧的 v1 / 3.3.0 证明继续按旧 canonical hash 验签，不要求 context
- v2 / v3 证明把 `context` 追加进 canonical hash；服务端逐字段复制客户端逻辑
- 新证明如果带 `algorithmSpecId` / `algorithmSpecHash`，服务端按客户端注册表重新解析并校验
- 新证明如果带 `candidatePoolCommitment`，服务端用 payload 里的候选池重算比对
- 旧版本证明的 `inputHash` 仍由服务端重算；不依赖 `ProofConsistency` 的“仅当前版本可检查”判断

## R2 归档与压力保护

配置 `Archive:Enabled=true` 后，服务会定期把新增的 Up/Own 行导出为 gzip JSONL 分片，上传到 Cloudflare R2。达到 `TriggerBytes`（默认 500 MiB 未归档数据）才执行归档；每个分片默认 64 MiB，最后上传 `manifest.json` 和 detached `manifest.sig`。

归档完成后会回读 `manifest.json` 校验 SHA-256，然后在**同一个 SQLite 事务**里：

- 删除已归档的 `proofs` / `own_proofs` 行
- 推进每个客户端的 `retained_from_index`
- 更新 `archive_state.last_up_rowid` / `last_own_rowid` / `archived_bytes`
- 把 `archive_batches` 标记为 `committed`

任何中断都只会留下 `uploading` 批次和原数据；重试会复用同一个确定性 batch key，重新上传、校验、再提交，不会出现“上传成功但本地已删、状态没写”的情况。

必要配置：

```text
Archive__Enabled=true
Archive__Endpoint=https://<account-id>.r2.cloudflarestorage.com
Archive__Bucket=<bucket>
R2_ACCESS_KEY_ID=<access-key>
R2_SECRET_ACCESS_KEY=<secret-key>
```

凭据只从环境变量读取，不写入 `appsettings.json`，也不进日志。

保护阈值：

- `SlowAtBytes` 默认 4.5 GiB：开始延迟每次存证请求
- `HaltAtBytes` 默认 5 GiB：返回 503 `storage_exhausted`
- `FreeClassALimit` / `FreeClassBLimit`：R2 免费操作数
- `SlowAtOperationRatio` 默认 0.8：达到 80% 操作额度开始减速
- `SlowDelaySeconds`：每次慢速请求的延迟，默认 30 秒
- `TriggerBytes`：未归档数据达到多少字节才归档，默认 500 MiB
- `RowsPerBatch` / `MaxBatchesPerRun`：单批行数和单轮最多批次，默认 5000 / 100

慢速/停止影响 `POST /v1/proofs/attest`、`POST /v1/own-proofs/attest` 和 `POST /v1/online-draws`；链头查询、`/v1/storage` 和 `/healthz` 仍然可用，便于人工处理。

R2 桶已有历史对象时，设置 `Archive:InitialArchivedBytes` 作为初始占用；本地 `storage-usage.json` 记录已上传字节和 Class A/B 计数，归档提交后会和 `archive_state` 对账。校验 manifest 的 `GetObject` 会计入 Class B 操作。

归档失败不会推进 `LastUpRowId`/`LastOwnRowId`，也不会删除本地行；会按下一个间隔重试。删除时会保留每张表当前最大 `rowid` 的一行，避免 SQLite 在空表后复用 rowid、导致后续新行落到归档水位以下。

已删除的旧 `proofId` 不再参与幂等判断，旧证明被重新提交时可能被重新签名；链头查询会通过 `retainedFromIndex` 标明已归档范围。

## API

### `POST /v1/proofs/attest`

请求头：

```text
X-SecRandom-Client-Id: <guid>
Content-Type: application/json
```

请求体：客户端原样发送的 `DrawProof` JSON。

成功响应：

```json
{
  "token": "<base64url-payload>.<base64url-der-signature>",
  "keyId": "p256-...",
  "chain": {
    "status": "continuous",
    "headIndex": 2,
    "headHash": "...",
    "breaks": 0
  }
}
```

失败响应：

```json
{ "error": "proof_inconsistent", "detail": "..." }
```

### `POST /v1/online-draws`

在线抽取：客户端提交一个**零种子**的请求帧和匿名审计数据，服务端锁定请求、用自己的 CSPRNG 生成熵、计算结果并返回完整的 `OnlineWitnessed` proof。旧路径 `POST /v1/notarizations` 保留为同一处理逻辑的路径别名；它不兼容旧版缺少 context、算法规格和候选池承诺的请求体。

请求头：

```text
X-SecRandom-Client-Id: <guid>
Content-Type: application/json
```

请求体：

```json
{
  "proofId": "<guid>",
  "parentProofId": "<guid-or-null>",
  "inputHash": "<base64url>",
  "zeroSeedRequest": "<base64url>",
  "auditPayload": "<base64url>",
  "clientNonce": "<base64url-32-bytes>",
  "algorithmSpecId": "secrandom-spec/...",
  "algorithmSpecHash": "<hex>",
  "algorithmEngineVersion": "3.6.0",
  "algorithmId": "secrandom-...",
  "candidatePoolCommitment": "<base64url>",
  "rosterDigest": "<optional>",
  "context": { "...": "DrawProofContext" },
  "entropySource": "server-csprng"
}
```

约束：

- `zeroSeedRequest` 必须是规范编码的单个 `SRDQ` 请求帧，种子 32 字节全零；服务端会重新编码并逐字节比对
- `inputHash` 必须由请求帧 + `auditPayload` 重算一致
- `candidatePoolCommitment` 必须同时匹配请求帧和 `context.candidatePoolCommitment`
- `context.roster.digest` 必须与 `rosterDigest` 一致
- 只接受 `entropySource = "server-csprng"`。信标熵由客户端自己获取和验证，本接口不会请求 NIST Beacon、drand 或 random.org
- 只支持采样类模式（`HistoryBalancedWeighted`、`WeightedWithoutReplacement`、`InventoryPermutation`、`GroupUniform`）；`SequentialOrder` 不消耗随机数，不属于在线抽取
- 引擎版本按正式 v3 规则：普通采样 `3.6.0`，`GroupUniform` 为 `3.7.0`
- `algorithmSpecId` / `algorithmSpecHash` 必须能在当前内核的规格注册表中解析

服务端先写入 `online_draws` 锁定行（包含 `ticketId`、服务端 nonce 和请求哈希），再计算结果。进程在计算中途退出时，用相同 `proofId` 和相同请求重试会复用原来的熵和 ticket，不会重新抽取；相同 `proofId` 携带不同请求返回 `409 proof_id_conflict`。

成功响应：

```json
{
  "proof": { "...": "OnlineWitnessed DrawProof (format v3)" },
  "ticketId": "<32-hex>",
  "keyId": "p256-...",
  "entropy": "<base64url-32-bytes>",
  "seed": "<base64url-32-bytes>",
  "entropySource": "server-csprng"
}
```

`entropy` 是服务端 CSPRNG 产生的 32 字节贡献，同时写入签名后的 lock receipt（`serverNonce`）。`seed` 是真正传给抽取内核的种子，由 `inputHash`、`ticketId`、`clientNonce` 和 `entropy` 一起通过 `VerificationSeedDerivation.DeriveOnline` 派生；客户端可以从 `proof.witness.challenge` 的 lock receipt 独立重算并核对。proof payload 里的种子保持全零，种子和熵不重复写入 payload。

proof 中：

- `proof.witness.challenge`：签名的在线抽取 lock receipt（`role = "server-notary-lock"`）
- `proof.witness.receipt`：最终回执（`role = "server-notary"`）
- `proof.context`：请求中的上下文，已纳入 v3 canonical proof hash

常见错误：`entropy_source_not_supported`、`seed_not_zero`、`request_not_canonical`、`input_hash_mismatch`、`algorithm_engine_mismatch`、`algorithm_specification_mismatch`、`candidate_pool_commitment_mismatch`、`proof_id_conflict`、`online_orchestrated_not_supported`。

### `POST /v1/own-proofs/attest`

请求头与普通存证相同：

```text
X-SecRandom-Client-Id: <guid>
Content-Type: application/json
```

请求体：客户端导出的 `*.ownproof.json` 内容（`OwnProof`）。

服务端会：

1. 重算 `own.chain.selfHash`
2. 确认同一个 `clientId` 下的 Up 证明已经锚定
3. 校验 `own.up.chainIndex` / `own.up.chainHash` / `own.up.proofHash` 与已存储的 Up 节点一致
4. 推进 Own 链头，并返回签名回执（`role = "server-own-anchor"`）

响应：

```json
{
  "token": "<base64url-payload>.<base64url-der-signature>",
  "keyId": "p256-...",
  "chain": {
    "status": "continuous",
    "headIndex": 2,
    "headHash": "...",
    "breaks": 0
  }
}
```

常见错误：`up_not_anchored`、`up_reference_mismatch`、`own_chain_hash_mismatch`、`own_proof_id_conflict`。

> Own 链是参考链，不是公平性输入。它只声明“这一轮的种子可以用外部信标核对”，不能替代 Up 证明的重放。

### `GET /v1/chains/head`

请求头：

```text
X-SecRandom-Client-Id: <guid>
```

也可以按客户端 ID 查询：`GET /v1/chains/{clientId}`。

响应：

```json
{
  "clientId": "...",
  "up": {
    "headIndex": 2,
    "headHash": "...",
    "breaks": 0,
    "retainedFromIndex": 0,
    "updatedAtUtc": "2026-11-11T..."
  },
  "own": {
    "headIndex": 2,
    "headHash": "...",
    "breaks": 0,
    "retainedFromIndex": 0,
    "updatedAtUtc": "2026-11-11T..."
  }
}
```

没有对应链时该字段为 `null`。

### `GET /v1/keys`

```json
{
  "keyId": "p256-...",
  "algorithm": "ECDSA-P256-SHA256",
  "publicKey": "<SPKI base64>",
  "publicKeyFormat": "spki-base64",
  "tokenFormat": "base64url(json-payload).base64url(der-signature)",
  "attestationUrl": "/v1/proofs/attest",
  "onlineDrawUrl": "/v1/online-draws"
}
```

### `GET /healthz`

数据库可读且密钥已加载时返回 200；否则返回 503。

### `GET /v1/storage`

返回 R2 归档占用、A/B 操作计数和当前压力级别：

```json
{
  "enabled": true,
  "level": "normal",
  "month": "2026-11",
  "archivedBytes": 123456789,
  "slowAtBytes": 4831838208,
  "haltAtBytes": 5368709120,
  "classA": 42,
  "classALimit": 1000000,
  "classB": 0,
  "classBLimit": 10000000,
  "slowAtOperationRatio": 0.8,
  "lastUpRowId": 1000,
  "lastOwnRowId": 1000,
  "updatedAtUtc": "2026-11-27T..."
}
```

`level` 为 `normal` / `slow` / `halt`。

## 客户端如何提交 Own 证明

客户端正常调用 `POST /v1/proofs/attest` 提交 Up 证明；成功后，如果同一个证明存在同名的 `*.ownproof.json`，再把它 POST 到：

```text
POST /v1/own-proofs/attest
X-SecRandom-Client-Id: <同一个 client id>
```

顺序很重要：Own 证明必须在对应的 Up 证明锚定之后提交。Up 还在重试队列里时，Own 会返回 `up_not_anchored`，客户端应稍后重试，而不是把它当成永久失败。

手工验证示例：

```powershell
$clientId = "<device-uuid>"
$own = Get-Content "C:\path\to\proof.ownproof.json" -Raw
Invoke-RestMethod -Method Post `
  -Uri "https://witness.example.com/v1/own-proofs/attest" `
  -Headers @{ "X-SecRandom-Client-Id" = $clientId } `
  -ContentType "application/json" `
  -Body $own
```

## IIS 发布

```powershell
dotnet publish src/VeriRandom.Witness/VeriRandom.Witness.csproj `
  -c Release -r win-x64 --self-contained false -o artifacts/publish
```

部署要点：

1. 新建独立站点和独立应用池，不要挂在现有 Web 应用下。
2. 应用池：**No Managed Code**、**1 个 worker**、关闭 Web Garden、关闭 **Overlapped Recycle**。
3. 给应用池身份：
   - 发布目录：读/执行
   - `data` 目录：修改
   - PFX 文件：读
4. `web.config` 已包含 `hostingModel="inprocess"` 和 `maxAllowedContentLength=8MB`。
5. 通过 IIS 应用池环境变量或机器级环境变量设置 `WITNESS_KEY_PASSWORD`。不要把密码写进 `appsettings.json`。
6. 必须只开 HTTPS。如果前面有 Cloudflare，用 Full (strict)，并限制源站只接受 Cloudflare IP 或走 Cloudflare Tunnel。
7. 备份 `data/keys/witness.pfx` 和 `data/witness.db`。PFX 丢了就没法继续用同一把钥匙签名。

## 与客户端的契约

服务端签名的 canonical hash 是 `AttestedProofHash.Compute`，它逐字段复制了客户端 `WitnessClient.ComputeAttestedProofHash`：

- 字段顺序不能变
- `null` 写成 `-1`
- 字符串长度、`int32`、`int64` 都用小端
- 时间用 `CreatedAtUtc.UtcDateTime.Ticks`
- 只要 `algorithmSpecId` / `algorithmSpecHash` / `candidatePoolCommitment` 任一非空，就在 `algorithmEngineVersion` 后写入 marker `0x53504543` 和这三个字段
- `v2` / `v3` 在 `witness.keyId` 后追加完整 `context`；`context` 为 null 时写 `-1`
- `context` 内部字段顺序、pool/scope/orchestration/roster/environment 的零值规则必须与客户端一致
- `chain`、`beacon`、`witness.receipt`、`witness.timestampToken` 不参与该 hash

Own 链节点的 hash 由 `WitnessOwnChain.ComputeSelfHash` 计算，逐字段复制客户端 `OwnProofChainStore.ComputeSelfHash`：

- 域分隔符 `SecRandomProof/v3/own-chain`
- 字段顺序：`index`、`prevHash`、`upChainIndex`、`upChainHash`、`pulseIndex`、`sequence`
- 字符串按 UTF-8 长度前缀写入；`null` 按空字符串处理（不是 `-1`）
- `int64` 全部小端

改动这里同样必须同时改客户端并跑跨端测试。

## 安全边界

- 当前服务是单机 SQLite；不要开 Web Garden，也不要在多台机器上同时写同一个数据库。
- 服务是“你自己运营的见证”，不是独立第三方。它能证明“服务端在某时刻签收了这份 proof”，不能替代独立运营者或本地重放。
- 生产环境建议把 PFX 换成 Windows 证书库/CNG 非导出密钥，并制定轮换与备份方案。
- 公网部署前至少加限流（ASP.NET Core RateLimiter 或 Cloudflare WAF），避免签名接口被滥用。

## 测试

```powershell
dotnet test VeriRandom.Witness.sln -c Release
```

## License

GPL-3.0-only，因为链接了 VeriRandom / SecRandom 的验证源码。见 `LICENSE` 和 `THIRD_PARTY_NOTICES.md`。
