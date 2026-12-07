# 接入与部署

## 一、配置前置通道

Dot4QQ 需要一个现成的消息运行环境。按所用通道先在它自己的管理界面完成登录和收发自测。

| 通道 | 需要的能力 |
| --- | --- |
| QQ | 提供 `aiocqhttp` 事件类型的 OneBot v11 适配器、反向 WebSocket、`send_private_msg`。图片、语音和文件需要消息端提供对应动作。 |
| 微信 | 支持官方个人微信扫码的 `weixin_oc` 适配器，能读取经过核验的账号与私聊身份，并提供发送回复和附件的能力。 |

消息运行环境的 Python SDK 需提供 `api.logger`、`api.event.filter` 和 `api.star.Context/Star`，以及就绪回调注册器。微信附件需提供 `api.message_components` 的 `Image`、`Record`、`File` 类型。通过运行环境自己的插件安装入口载入所需目录。

- QQ 组件位于 `integration/production/dot4qq_qq_gateway`。
- 微信组件位于 `integration/production/dot4qq_weixin_gateway`。
- 将此仓库的绝对路径加入运行环境的 `PYTHONPATH`，供组件加载通用 SDK 接口和桥接模块。
- 在运行环境设置 `DOT4QQ_GATEWAY_MODULE` 为其 SDK 的 Python 包名，`DOT4QQ_GATEWAY_READY_HOOK` 为其 `filter` 上的就绪注册器名。两项使用本机安装版本的 SDK 文档所列值。
- `DOT4QQ_GATEWAY_DATA_DIR` 指向可写的绝对路径。接收微信附件时，用 `DOT4QQ_GATEWAY_MEDIA_DIR` 指定该适配器的私有下载目录。

使用 Docker 时，把两侧加入 `dot4qq` 网络。桥接组件通过 `http://mcp:8000` 和通道对应的网络别名访问 Dot4QQ。桥接接口和数据目录保持在内部网络。

## 二、启动 QQ 与 MCP

以实际 QQ 账号和你的 HTTPS 域名替换下列值。主人账号和消息端账号应为两个不同账号。

```bash
STATE="$(pwd)/../dot4qq-private"
python scripts/init_config.py --state-dir "$STATE" \
  --qq-owner YOUR_OWNER_NUMBER --qq-bot YOUR_BOT_NUMBER \
  --public-origin https://dot4qq.example.test
docker compose --env-file "$STATE/mcp.env" up -d --build
```

把 `gateway-qq.env` 的值加入消息运行环境的私有配置，与上一节的 SDK 设置一起生效。服务端和 QQ 桥接组件使用同一个随机桥接令牌。重新加载 QQ 组件，再从主人私聊发一条测试消息。

HTTPS 反向代理将主域名的 `/mcp`、`/oauth/*` 和 `/.well-known/*` 转到 `127.0.0.1:8765`，保留 Authorization 和 MCP 请求头。使用原有助手中的自定义 MCP 连接入口，填写 `https://你的主域名/mcp`。授权密码来自私有 `mcp.env` 中的 `OAUTH_LOGIN_PASSWORD`。从当前连接订阅 `qq.message.received` 时选择已绑定的主人私聊。

### 主人 QQ 回合

使用事件的 `chat_id`、`message_id` 和稳定 `request_id` 调用 `prepare_qq_turn`。回合就绪后交给当前助手处理，并通过 `commit_qq_turn` 提交最终答复。文件和阶段进度工具按已配置的权限查找。长任务使用同一回合并核对状态。

## 三、同时启用微信

以三个不同的 HTTPS 域名部署合并模式。使用上面的主入口存放主人和家人连接，另外两个域名分别对应主人微信与家人兼容入口。

```bash
python scripts/prepare_weixin_profiles.py --state-dir "$STATE" \
  --owner-weixin-origin https://wx-owner.example.test \
  --family-origin https://wx-family.example.test \
  --family-slots parent-a parent-b --media
```

将 `$STATE/gateway` 映射为消息运行环境中 `DOT4QQ_GATEWAY_DATA_DIR` 指定的目录。微信组件读取这里的 `weixin/gateway.private.json` 和家人槽位配置。主人适配器 ID 用 `ruby-weixin`。家人样例用 `ruby-weixin-family-parent-a` 和 `ruby-weixin-family-parent-b`。按实际启用的槽位为每个账号分别完成官方扫码。

使用运行环境保存的本地配置路径启动配对。以主人为例，在自己的终端操作。

```bash
python scripts/weixin_binding.py begin --directory "$STATE/gateway/weixin/binding" \
  --gateway-config /path/to/gateway-config.json --adapter-id ruby-weixin
python scripts/weixin_binding.py inspect --directory "$STATE/gateway/weixin/binding"
python scripts/weixin_binding.py confirm --directory "$STATE/gateway/weixin/binding" \
  --gateway-config /path/to/gateway-config.json --fingerprint YOUR_OBSERVED_FINGERPRINT
```

在 `begin` 和 `inspect` 之间，将生成的 `pairing-message.private.txt` 内容发到对应已扫码账号的私聊。用 `inspect` 看到的核验结果填入 `confirm`。家人使用各自的 `gateway/weixin/family/槽位/binding` 目录和适配器 ID。配对短句和候选身份留在本地。

家人转发默认关闭。只为你已批准且信任的私聊启用共用助手试用。在该家人的绑定目录写入私有 `shared-ruby-trial.private.json`，内容含 `generation`（取自该会话刚生成的绑定）及 `enabled: true`。再把该家人的 `gateway.private.json` 里的 `enabled` 改为 `true`。同一个助手可能拥有自己的长期记忆和其他工具，桥接侧家人授权本身只能限制 Dot4QQ 提供的数据与动作。

在生成配置时选择 `--media` 后，可分别批准每个私聊所需的附件类型。

```bash
python scripts/weixin_permissions.py set \
  --directory "$STATE/gateway/weixin/family/parent-a/binding" \
  --receive image voice file --send image file
```

让容器内 UID 10001 能读取挂载的私有配置、绑定和权限文件。消息运行环境需要对自己的桥接状态目录有写权限。保持这些目录只对相应服务和操作者开放。启动合并服务时继续使用原有数据卷。

```bash
docker compose --env-file "$STATE/mcp.env" \
  -f compose.yaml -f compose.unified.yaml up -d --build
```

另外两个 HTTPS 域名的 MCP 和 OAuth 路由分别转到 `127.0.0.1:8766` 与 `127.0.0.1:8767`。这些端口默认只绑定回环。生产反代按需配置，授权申请和后续工具调用应使用相同的资源地址。

从同一个 Dot4QQ MCP 应用连接主人和家人账号。家人授权密码来自私有 `unified.private.json` 中首个家人槽位。用每次确认得到的 `chat_id` 分别订阅该家人的 `weixin.message.received`，并选择对应的家人连接。

### 家人微信回合

1. 用 `prepare_family_weixin_turn` 处理事件中的 `chat_id`、`message_id`、`event_token` 和稳定的 `request_id`。只处理就绪回合。
2. 图片和语音使用 `read_family_weixin_attachment`，文档使用 `read_weixin_document`。回传图片和新文档分别使用 `import_family_weixin_reply_file`、`create_weixin_reply_document`。
3. 用 `commit_family_weixin_turn` 提交回复。用 `get_family_weixin_turn_status` 查进度。保留同一回合的事件凭证和重试标识，凭证只传给工具。

## 验收与排查

- `/healthz` 返回成功表示 MCP 服务已启动。用绑定的手机发送一条新消息验证实际收发。
- 先看事件是否到达助手，再核对回复是否入队、发送接口是否接受，最后检查手机。
- 合并版从两个连接都能刷新到家人工具定义。实际调用应选家人连接。新版家人工具要求 `event_token`，其值来自当次事件。
- 本地回归使用合成账号和模拟消息接口。换用自己的外部运行环境时，按当前适配器支持的文字、媒体和文件类型逐项测试。
