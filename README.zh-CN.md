<p align="center"><a href="README.md">English</a> · <a href="README.ar.md">العربية</a> · <a href="README.tr.md">Türkçe</a> · <b>简体中文</b></p>

# Windows 版 PWF Auth · C++ 1.9.0

用测试许可证密钥登录，再到[开发者控制台](https://pwfauth.com/)暂停该许可证。下次心跳检查时，应用会返回登录页并说明原因。你还可以试用客户账户、附加功能和受保护文件。

![选择密钥登录或账户登录](docs/login.png)

## 重置客户密码 (1.9.0)

使用用户名和在客户门户验证过的邮箱申请验证码。在 15 分钟内提交一次性验证码和新密码。启用双重验证时，请使用第三个方法代替第二个方法，并以字符串形式传入六位动态口令。成功后请重新登录。

~~~text
ForgotPassword(username, email)
ResetPassword(code, newPassword)
ResetPasswordWithOtp(code, newPassword, otp)
~~~

## 运行示例

1. 下载 [1.9.0 源码压缩包](https://github.com/pwfauth/pwfauth-cpp-client/releases/tag/v1.9.0)，用 `Get-FileHash` 将文件的 SHA-256 与发布页提供的校验值进行比对，然后解压。
2. 安装 Visual Studio 2026，勾选“使用 C++ 的桌面开发”、Windows SDK 和 vcpkg。打开 `PWFAuthCpp.slnx`，选择 **Release / x64**，按 **Ctrl+F5**。首次构建时 vcpkg 会自动安装 nlohmann-json。
3. 在测试应用的 **App settings** 中复制 64 位应用密钥，粘贴到掩码输入框。也可以通过环境变量 `PWFAUTH_SECRET` 传入。示例读取一次后会从当前进程环境中移除该变量，不写入配置文件。
4. 首次登录可能会绑定这台电脑，请使用测试许可证。选择 **Account** 登录或注册。用许可证注册会消耗该密钥。如果应用允许试用，**Start a free trial** 会使用本设备的试用机会。

![使用测试数据的账户概览](docs/dashboard.png)

## 试用各项功能

- **Overview** 显示套餐、剩余时间和 UTC 到期时间。联系客服时可复制八位支持编号。**Diagnostics** 只复制客户端版本、登录方式、心跳间隔和响应协议。
- **Add-ons** 显示已授权的附加功能。在控制台授予权限后，下一次心跳会更新列表。也可手动刷新或兑换一次性密钥。
- 在 **Protected files** 中选择文件并指定新路径。应用先验证响应签名和 SHA-256，再保存文件。示例跳过模块，不会执行下载的文件。
- 在 **User variables** 中将 `theme` 设为 `dark`。试着列出变量名、读取、修改和删除变量。名称可包含 1 至 64 个 ASCII 字母、数字、点、下划线或连字符。值按 UTF-8 编码，最多 4096 字节。请勿存储机密信息。
- **Change password** 会让该账户在所有设备上退出登录。**Check for updates** 将应用稳定通道的版本与 1.9.0 比较，不会安装更新。
- **Customer portal** 在浏览器中打开客户门户。**Sign out** 结束本地会话并向服务器发送登出请求。

## 迁移许可证

达到设备上限后，密钥登录页会显示迁移选项。确认后会解除**所有设备**的绑定并结束现有会话。重置成功后，应用会在本机重新登录。开发者设置的重置策略和冷却时间仍然有效。

![许可证迁移选项](docs/move-license.png)

## 集成和测试

一起复制 `PwfClient.cpp`、`PwfClient.h`、`ProductionPolicy.h` 和 `ServerPublicKey.h`。使用 C++17 和 `PWFAuthCpp.vcxproj` 中的链接设置。调用 `CheckUpdate` 时传入自己的应用版本。在 `StartHeartbeat` 前注册 `SetSessionEndedCallback`。会话结束时，在界面线程更新视图。退出时调用 `Logout`。读取结果前先检查 `Success()`。不要记录原始响应、凭据或设备标识符。

客户端通过固定的 HTTPS 地址验证 V2 响应签名。密钥登录和心跳还使用加密封装。收到 `CLIENT_TOO_OLD` 后需要更新应用。请将管理密钥保留在服务端。

在项目目录中用 PowerShell 7 运行以下命令。

```powershell
pwsh -File .\tests\test.ps1
.\bin\Release\PWFAuthCpp.exe
```

脚本构建 Debug 和 Release 版本，并离线检查启动、加密、界面和文件摘要。加上 `-Screenshots` 可用测试数据更新截图。实际登录需要你自己的应用和测试密钥或客户账户。

[Customer portal](https://pwfauth.com/customer) · [Documentation](https://pwfauth.com/docs) · [YouTube](https://www.youtube.com/@pwfauth) · [1.7.1](https://github.com/pwfauth/pwfauth-cpp-client/tree/v1.7.1)
