# KuroHead

基于 [Nuono](https://github.com/xinxiuzhu/nuono) 框架开发的库洛账号基础服务插件，使用 Rust 编写。

为 `WuWaNN` 等库洛系插件提供统一的国服库街区 / 国际服登录托管、凭据加密存储与共享请求限流，同时提供跨游戏统一签到能力。

## 主要功能

- **账号托管**：一次性网页登录、凭据加密保存、多账号管理与令牌自动维护
- **共享服务总线**：供上游插件统一调用库洛接口，集中控制限流、重试与上游地址
- **统一签到**：一键执行名下库洛游戏（鸣潮等）与库街区社区签到、补签及每日定时自动签到

## 常用指令

默认指令前缀为 `kuro`（可在 Nuono Web 控制台修改）：

```text
kuro登录 / kuro账号 / kuro退出 [账号ID]
kuro签到 / kuro补签
kuro开启自动签到 / kuro关闭自动签到
kuro全部签到                     # 仅管理员
```

## 许可证

本项目基于 [GNU General Public License v3.0](LICENSE) 开源，与 Nuono 框架保持一致。
