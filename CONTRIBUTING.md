# 贡献指南

## 运行时依赖

Python 3.11+ 标准库是唯一运行时依赖。`pytest` 和 `pytest-xdist` 仅用于开发测试。
请勿引入第三方运行时依赖。

## PR 提交与协作

- 一个 PR 聚焦一个独立问题或 Issue，并围绕可复现的协作场景描述改动。
- 未完工或仅供讨论的 PR 标为 **Draft**，就绪后转为 **Ready for review**。
  仓库每 15 分钟自动巡检非 Draft PR。
- 从 Fork 提交 PR 时保持勾选 **Allow edits by maintainers**，便于维护者处理小冲突。

### PR 标题

强烈推荐使用 `<type>(<scope>): <简短说明>`，便于识别涉及模块和潜在冲突。是否采用由作者自行决定。

- `type` 可用 `feat` / `fix` / `docs` / `test` / `ci` / `refactor`。
- 常用 `scope` 有 `service` / `rpc` / `verifier` / `guard` / `merger` / `gateway` /
  `dashboard` / `cli` / `stdio` / `reflector` / `docs`。
- 简短说明尽量使用中文（技术术语除外）

### 关联 Issue

- PR 完整覆盖某个 Issue 的全部需求时，必须在 PR 正文写 `Closes #XX`（也可写 `close #XX`）。
  合并到默认分支后，GitHub 会自动关闭该 Issue。
- PR 只覆盖部分需求或只完成子项时，写 `Refs #XX`（也可写“关联 #XX”），并注明仍待完成的需求。
- 涉及多个 Issue 时，逐个填写编号和对应关键词。

## 测试与接口契约

本地提交前，在仓库根目录执行以下命令，并在 PR 正文记录结果。

```sh
pytest -q
python3 examples/run_demo.py
python3 -m proofmesh.cli smoke-test --backend mock
```

- 调整 MCP 参数、节点状态或证明格式时，同步更新相关测试和[接口契约](docs/ARCHITECTURE.md)。
- 测试角色工具目录时，基于 `proofmesh.rpc` 的契约集合校验，避免硬编码工具总数。
- 工具 JSON Schema 遵循 OpenAI / Moonshot 兼容子集。每个 property 显式声明单一 `type`，
  禁止使用类型数组，`enum` 与 `type` 一致。新增或修改 schema 时同步更新 `tests/test_tool_schemas.py`。

## Windows 兼容性

- 调用 `os.fchmod` 等 POSIX 专属函数前，先检查平台或函数是否可用。
- 清理目录时显式处理 `.git` 对象等只读文件，避免用 `ignore_errors=True` 掩盖失败。
- 写出 JSON 配置统一使用无 BOM 的 UTF-8。

## macOS 兼容性

- 进程组清理要同时容忍 `ProcessLookupError`（Linux ESRCH）与 `PermissionError`（macOS EPERM）：
  两者都表示进程组里已没有可回收的成员。
- 测试夹具不要硬编码 `/usr/bin`：系统工具可能位于 `/bin`，按实际路径查找。
- 平台相关分支用模拟平台参数覆盖，使每个 CI 主机都能验证 macOS/Windows 行为。

## 工单与验证材料

工单、截图、日志和测试夹具只使用公开玩具题。
真实未核验源码、编译日志、SQLite 黑板、KProof、官方租约与凭据留在团队私有环境。
涉及平台权限、租约或提交方式的变化，应先与唯一网关管理员核对。
