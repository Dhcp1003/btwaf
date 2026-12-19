# btwaf.sh —— 堡塔云WAF 授权注入（学习用）

一条命令把堡塔云WAF 的授权状态改成**企业版**、解开「地区限制 / 智能CC / 站点数」等付费开关，并伪造一个已绑定的宝塔账号，去掉「绑定账号」弹窗。

- 目标版本：`7.8`（build 2026-11-25）
- 架构：`x86_64` / `aarch64` 各 6 处补丁
- 幂等：有 `.orig` 就永远从原厂文件重建，反复跑不叠字节
- 失败即止：每处都是「先比原始字节，通过才写盘」，版本对不上直接退出

> 仅供学习。二进制来自官方 `download.bt.cn` 安装包，未修改任何官方源。

---

## ⚠️ 先看这段：不要直接 `curl | bash`

本脚本以 **root** 身份改二进制、写授权文件、换证书。`curl | bash` 等于把整台机器的控制权交给远端内容，中间被人换过一次你也看不出来。**推荐先下载、核对哈希、再执行**：

```bash
# 1. 下载
curl -fsSL https://raw.githubusercontent.com/Dhcp1003/btwaf/v1/btwaf.sh -o btwaf.sh

# 2. 核对哈希（必须完全一致）
sha256sum btwaf.sh
# f1db747bd3a66daf42b72c82b89f490638690f21d56b68c3416894279716bbc7

# 3. 只读试跑，确认能识别版本和架构
bash btwaf.sh verify

# 4. 正式执行
bash btwaf.sh
```

上面的地址用的是固定 tag `v1`，指向发布时的快照，不会随仓库后续提交变化。
要图省事直接 `curl | bash` 也行，但至少用这种带 tag 的地址，别用会变的 `main`。

哈希对不上就 **别执行**，先查是谁改的。

> 脚本有更新时会打新 tag（`v1.1`、`v2`…），届时把地址里的 `v1` 换掉即可；
> `v1` 本身永远指向发布那一刻的内容。

---

## 快速使用

```bash
curl -fsSL https://raw.githubusercontent.com/Dhcp1003/btwaf/v1/btwaf.sh | bash
```

拉不动就用镜像：

```bash
curl -fsSL https://cdn.jsdelivr.net/gh/Dhcp1003/btwaf@v1/btwaf.sh | bash
```

没装过 WAF 时脚本会先跑官方安装（约 6 分钟，自动装 docker），装完继续注入。全程无交互。

子命令：

| 命令 | 作用 |
|---|---|
| `bash btwaf.sh` | 全自动：停服 → 备份 → 注入 → 写授权 → 换证书 → 重启 → 自检 |
| `bash btwaf.sh status` | 只读，打印当前 `product / type / location` 并给结论 |
| `bash btwaf.sh verify` | 只校验 6 处补丁字节 |
| `bash btwaf.sh revert` | 二进制与证书全部还原 |

---

## 为什么只能“注入”，不能伪造授权码

官方 license 的结构是：

```
base64(RSA 签名).base64(...).base64(...).base64(AES 密文)
```

`authorization.ParseLicense` 里的顺序是 `RsaVerify → AesDecrypt → json.Unmarshal`，验签用的公钥**焊死在二进制里**。全程序只有两处 `encryption.RsaVerify`，都在这一个函数内。

所以：

- **直接伪造授权文件** —— 死在验签
- **改 hosts / 中间人伪造 api.bt.cn 响应** —— 同样死在验签
- **二进制注入** —— 唯一可行，把 `ParseLicense` 改成直接吃明文 JSON

---

## 补丁清单

### x86_64

| 地址 | 原始字节 | 改动 | 作用 |
|---|---|---|---|
| `0x7A7581` | `488b1558ed1603` | 注入 stub | `(*Authorization).ParseLicense` 读文件后直接 `json.Unmarshal` |
| `0x7A8445` | `4889d94889c3` | 注入 stub | `authorization.ParseLicense`（自由函数版）同上 |
| `0x7A7CE0` | `493b6610` | `31c0c390` | `VerifyApi` 恒返回 nil，跳过向 www.bt.cn 的复核 |
| `0x7A7A12` | `4889442458` | `jmp 0x7A7C01` | `Validate` 恒真 |
| `0x7BBB22` | `0f8569010000` | `jmp 0x7BBC91` + nop | `AuthMiddleware` 走白名单分支（本机接口权限表为空，否则全部 `/api` 回 `api不存在`） |
| `0x7C4603` | `7463` | nop ×2 | `core.Auth` 不短路，强制每次请求重新装载授权 |

### aarch64

| 地址 | 原始字节 | 改动 |
|---|---|---|
| `0x365B20` | `1b8701d063df47f9` | 注入 stub（方法版 ParseLicense） |
| `0x366810` | `1b8701b061df47f9` | 注入 stub（自由函数版） |
| `0x365F38` | `e03700f9` | `b 0x366114`（Validate 恒真） |
| `0x3661F0` | `900b40f9` | `mov x0,xzr; ret`（VerifyApi 恒 nil） |
| `0x379EB0` | `80080037` | `b 0x379FC0`（AuthMiddleware 放行） |
| `0x381C74` | `000400b4` | nop（core.Auth 不短路） |

> arm 的 `orig` 是小端字节序，不是 objdump 打出来的字序。

### 两个必须一起改的点

1. `core.Auth` 的逻辑是「`Validate` 成功就 return，失败才去 `ParseLicense`」。只把 `Validate` 改恒真，会导致授权**永远不被装载**，必须同时把那个短路跳转 NOP 掉。
2. 方法版 `json.Unmarshal` 的类型常量是 `0xE1B960`（`*Authorization`），自由函数版才是 `0xD8C640`。用错会在 `reflect.Value.SetString` 里踩坏堆，表现为面板 500 加一堆 panic。

---

## 数据文件

`console/data/.btwaf.license` —— **扁平 schema**，`product/uid/phone/auth_id/server_id/end_time` 都在顶层，只有 `auth` 是嵌套对象：

```json
{
  "server_ip": "127.0.0.1",
  "server_id": "LOCAL",
  "product": "ltd",
  "uid": "100001",
  "phone": "13800138000",
  "auth_id": "FAKEAUTH0001",
  "begin_time": 1796492551,
  "end_time": 2427212551,
  "auth": {
    "menu": [], "pages": [], "apis": [], "site_map": {},
    "extra": {"type": 3, "site": 1, "smart_cc": 1, "location": 1}
  }
}
```

- `extra.type`：前端判定 `0` = 免费，`1`/`2` = 旗舰，`3` = 企业版（ltd），其它 = 专业版
- `extra.location` = 地区限制开关，`smart_cc` = 智能 CC，`site` = 站点数开关
- 当前脚本写的是 `type: 3`
- 写成 `auth_info: {...}` 嵌套的话只有 `server_id` 能进去，其余全丢

`console/data/.userinfo` —— 已绑定账号的展示数据，空了就会弹「绑定宝塔账号」。注意 **`uid` 必须是数字（int）**，写成字符串会让绑定接口报 `cannot unmarshal string into Go struct field BtAccountInfo.uid of type int`：

```json
{"ip": "127.0.0.1", "username": "13800138000", "phone": "13800138000", "uid": 100001}
```

---

## 证书

面板 `console/ssl/` 和 443 默认站 `wwwroot/nginx/` 的 RSA-4096 自签会被换成 ECDSA P-256（同名文件，原件留 `.bak`，已经是 EC 则跳过）。

换的原因是握手开销：4096 位 RSA 每次握手约 30–36 ms，面板一次加载几十个并发 XHR 会明显卡；换完约 9 ms。

浏览器会因此重新弹一次证书警告，点「高级 → 继续访问」即可。

---

## 还原

```bash
bash btwaf.sh revert
```

从 `.orig` 和证书 `.bak` 还原并重启。

---

## 已知限制

- 只对 `7.8` 这个构建有效，官方升级后字节校验会失败、脚本停手（不会写坏二进制）
- `aarch64` 的 6 处偏移做过字节校验和反汇编核对，但**没有在真实 ARM 服务器上跑过端到端**，只验证过进程能起、不崩
- 面板的免登录探测会返回伪装的 nginx 404，用 curl 调试必须带会话 cookie（`status` 子命令已处理）
- 换证书后需要在浏览器重新信任一次自签证书

---

## 面板自身的两个坑（与注入无关）

- 新装机的 `bt_access_node` 表几乎是空的，`AuthMiddleware` 会把几乎所有 `/api/*` 判成 `api不存在`，面板实际是半瘫的——补丁放行了整个中间件分支
- 面板默认的 4096 位自签证书导致的慢，是原厂配置
