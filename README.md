增量吊销包先到、全量包后到，分发端直接覆盖，被吊销的证书又从名单里消失了：本仓库给出一份可直接运行的吊销包分发实现，用于复现和定位这类合并与分发事故。全量与增量必须按版本合并；增量必须基于正确基线；合并结果不得丢失条目；版本必须单调；分发前必须校验签名；批量分发各节点独立。两条不变量贯穿全部函数：合并后条目集合只增不减，仅显式移除除外；任何节点拿到的都是同一版本。

## 包格式

包是普通字典，字段为 kind、version、base_version、entries 与 signature。kind 取 full 或 delta。version 与 base_version 是十进制版本号，解析后为整数。entries 是条目列表，每条包含 serial、reason 与 action；action 缺省为 revoke，显式移除记为 remove。signature 是包体签名，issuer 记录签发者。

## 接口

parse_package(doc) 解析全量或增量包，返回规范化字典。

check_signature(package, key) 判断签名是否由 key 签发且覆盖整个包体。

check_baseline(delta, current) 判断增量基线是否与当前版本一致。

merge(full, delta) 按版本把增量合并进全量，返回新的全量状态。

check_monotonic_version(a, b) 判断版本 b 是否严格新于版本 a。

check_no_loss(before, after) 返回 before 有而 after 缺失的序列号列表。

validate_package(package) 返回问题列表，取值为 missing_version、missing_baseline、missing_signature。

distribute(nodes, package, policy) 向每个节点分发同一个包，逐节点独立判定并返回结果。

## 运行方式

在仓库根目录执行：

    python -m pytest tests -q

当前为待修复状态，预期输出尾部为 5 failed。

## 字段表

| 字段 | 取值 |
| --- | --- |
| 所属领域 | 安全 |
| 子方向 | 密码协议与密钥管理 |
| 任务类型 | Bugfix |
| 语言/框架 | Python 3, pytest |
| 环境可复现等级 | 无外部依赖 |

## 约束与说明

- tests 目录内的测试是验收测试，不得修改；需要改动的是实现代码。
- 实现只使用标准库，全程离线，不读取时钟、不访问网络、不使用随机源，因此结果可复现。
- 包的序列号按十六进制字符串保存，大小写不敏感，解析后统一为大写。
- 版本号由调用方以整数或十进制字符串给出，解析后统一为整数。
- 签名函数与校验函数必须对同一份包体给出相同结论。