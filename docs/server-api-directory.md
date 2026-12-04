# Supabase 服务 API 导航

每个项目拥有独立的 API 基址、数据模型和权限。先在对应项目的 Dashboard 打开 **API Docs** 查看该项目的表、视图和 RPC，再按下表查协议和字段。表和 RPC 的可见范围取决于调用角色。

| 服务 | 相对网关路径 | 接口参考 |
| --- | --- | --- |
| 项目数据和数据库函数 | `/rest/v1/`、`/rest/v1/rpc/{function}` | [Data REST API](https://supabase.com/docs/guides/api) |
| 注册、登录、会话和用户管理 | `/auth/v1/` | [Auth](https://supabase.com/docs/guides/auth) |
| 存储桶和对象 | `/storage/v1/` | [Storage](https://supabase.com/docs/guides/storage) |
| 实时订阅 | `/realtime/v1/` | [Realtime 协议](https://supabase.com/docs/guides/realtime/protocol) |
| 项目函数 | `/functions/v1/{function}` | [Edge Functions](https://supabase.com/docs/guides/functions) |

[WatcheRobot 区域部署说明](../deployments/watcherobot/README.md) · [账号绑定说明](../deployments/watcherobot/ACCOUNT_BINDING.md)。各环境实际启用的组件以部署配置为准。
