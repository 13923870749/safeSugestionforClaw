# ClawGuard — OpenClaw 安全风险检测系统

> 针对 OpenClaw AI 编程助手的本地安全检测工具，帮助用户识别部署环境中的安全风险并提供一键修复建议。

---

## 功能特性

### 🔍 全面安全扫描
- **漏洞检测** — 对比已知 CVE 漏洞库，检测当前 OpenClaw 版本是否受影响
- **配置安全检查** — 检查认证、TLS、沙箱、监听地址、日志审计等配置项
- **网络暴露面分析** — 识别公网可达端口、危险端口、TLS 加密状态
- **供应链风险分析** — 检测可疑技能包、未验证 MCP 服务器配置
- **威胁情报中心** — 展示最新 OpenClaw 相关安全威胁情报

### ⚡ 一键修复
- 支持对扫描发现的问题执行自动修复
- 三级风险确认机制：安全操作直接执行，中/高风险操作弹框二次确认
- 修复操作包括：启用防火墙、修复文件权限、限制端口访问、升级版本等

### 📊 评估报告导出
- 支持一键导出 PDF 安全评估报告
- 报告包含：风险评分、漏洞列表、配置问题、网络暴露、改进建议

### 🖥️ 跨平台支持
- Web 版：Next.js 开发服务器，浏览器访问
- 桌面版：Electron 封装，支持 Windows / macOS / Linux

---

## 技术栈

| 层级 | 技术 |
|---|---|
| 前端框架 | Next.js 16 + React + TypeScript |
| UI 样式 | Tailwind CSS + lucide-react |
| 桌面封装 | Electron + electron-builder |
| 扫描引擎 | Node.js 系统调用（ss/ps/docker/systemctl） |

---

## 快速开始

### 环境要求

- Node.js >= 18
- Linux / macOS（扫描功能依赖系统命令）
- 已安装 OpenClaw（可选，无 OpenClaw 时仍可扫描系统环境）

### 安装依赖

```bash
npm install
```

### 本地运行（Web 版）

```bash
npm run dev
```

访问 http://localhost:3000

### 构建生产版本

```bash
npm run build
npm run start
```

---

## 桌面版打包

### Windows 绿色版（无需安装）

```bash
npm run electron:build:win:portable
```

产物路径：`dist/ClawGuard-<version>-portable.exe`

### Windows 安装包

```bash
npm run electron:build:win
```

### macOS

```bash
npm run electron:build:mac
```

### Linux

```bash
npm run electron:build:linux
```

### 全平台一次性构建

```bash
npm run electron:build:all
```

---

## 项目结构

```
safeSugestionforClaw/
├── app/                    # Next.js App Router
│   ├── api/scan/           # 扫描 API 端点
│   ├── api/fix/            # 一键修复 API 端点
│   └── page.tsx            # 主页面
├── components/
│   └── dashboard/          # Dashboard 主组件（含 PDF 导出）
├── lib/
│   └── scanner/            # 扫描引擎
│       ├── index.ts         # 主入口
│       ├── instance-scanner.ts  # OpenClaw 实例扫描
│       ├── network-scanner.ts   # 网络暴露面扫描
│       ├── system-scanner.ts    # 系统环境扫描
│       ├── skills-scanner.ts    # 技能包/供应链扫描
│       ├── risk-engine.ts       # 风险评分与建议生成
│       └── vuln-db.ts           # 已知漏洞数据库
├── electron/               # Electron 主进程
│   ├── main.js
│   ├── preload.js
│   └── build/              # 图标资源
└── public/
```

---

## 扫描能力说明

| 扫描项 | 说明 |
|---|---|
| OpenClaw 版本检测 | 支持 npm 全局安装、systemd 服务、Docker 容器多种部署方式 |
| CVE 漏洞匹配 | 内置漏洞数据库，按版本范围匹配 |
| 端口暴露检测 | 基于 `ss`/`netstat` 实时扫描，区分公网/内网/本地监听 |
| IPv6 支持 | 正确识别 `[::1]`（本地回环）与 `::` / `[::]`（全接口绑定）|
| Docker 安全检查 | 检测特权模式、host 网络、root 用户运行等风险 |
| 供应链检查 | 扫描可疑技能包来源、未验证 MCP 服务器 |

---

## 注意事项

- 本工具仅用于本机安全自检，不具备远程扫描能力
- 一键修复中的"危险"级别操作（如升级版本、移除技能包）会修改系统配置，请在确认后执行
- 扫描结果基于静态规则和本地命令输出，建议结合人工判断

---

## License

MIT © ClawGuard Team
