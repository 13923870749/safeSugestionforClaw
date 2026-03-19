# API 接口文档

<cite>
**本文档引用的文件**
- [route.ts](file://app/api/scan/route.ts)
- [index.ts](file://lib/scanner/index.ts)
- [types.ts](file://lib/scanner/types.ts)
- [system-scanner.ts](file://lib/scanner/system-scanner.ts)
- [network-scanner.ts](file://lib/scanner/network-scanner.ts)
- [product-scanner.ts](file://lib/scanner/product-scanner.ts)
- [risk-engine.ts](file://lib/scanner/risk-engine.ts)
- [vuln-db.ts](file://lib/scanner/vuln-db.ts)
- [products.ts](file://lib/scanner/products.ts)
- [exec-utils.ts](file://lib/scanner/exec-utils.ts)
- [mock-data.ts](file://lib/mock-data.ts)
- [package.json](file://package.json)
</cite>

## 目录
1. [简介](#简介)
2. [项目结构](#项目结构)
3. [核心组件](#核心组件)
4. [架构概览](#架构概览)
5. [详细组件分析](#详细组件分析)
6. [依赖关系分析](#依赖关系分析)
7. [性能考虑](#性能考虑)
8. [故障排除指南](#故障排除指南)
9. [结论](#结论)
10. [附录](#附录)

## 简介

OpenClaw 安全检测系统是一个基于 Next.js 构建的 AI 编程助手安全风险检测平台。该系统提供了统一的 API 接口用于执行全面的安全扫描，涵盖系统环境、多款 AI 编程助手产品以及网络暴露面的检测。

本系统的核心特性包括：
- 多产品支持：支持 OpenClaw、Cursor、Windsurf 等主流 AI 编程助手
- 全面检测：系统环境、产品配置、网络暴露、供应链安全等多维度检测
- 实时风险评估：动态计算风险评分并生成针对性改进建议
- 详细的扫描报告：包含漏洞详情、配置问题、网络端口等完整信息

## 项目结构

```mermaid
graph TB
subgraph "API 层"
Route[app/api/scan/route.ts]
end
subgraph "扫描器层"
Scanner[lib/scanner/index.ts]
System[system-scanner.ts]
Network[network-scanner.ts]
Product[product-scanner.ts]
Risk[risk-engine.ts]
end
subgraph "数据模型层"
Types[types.ts]
Products[products.ts]
Vuln[vuln-db.ts]
end
subgraph "工具层"
Utils[exec-utils.ts]
Mock[mock-data.ts]
end
Route --> Scanner
Scanner --> System
Scanner --> Network
Scanner --> Product
Scanner --> Risk
Scanner --> Types
Product --> Products
Risk --> Vuln
System --> Utils
Network --> Utils
Product --> Utils
```

**图表来源**
- [route.ts:1-30](file://app/api/scan/route.ts#L1-L30)
- [index.ts:1-122](file://lib/scanner/index.ts#L1-L122)
- [types.ts:1-241](file://lib/scanner/types.ts#L1-L241)

**章节来源**
- [route.ts:1-30](file://app/api/scan/route.ts#L1-L30)
- [index.ts:1-122](file://lib/scanner/index.ts#L1-L122)

## 核心组件

### API 端点概述

系统提供单一的 `/api/scan` 端点，支持 HTTP GET 和 POST 方法：

| 方法 | 描述 | 请求体 | 响应 |
|------|------|--------|------|
| GET | 执行完整安全扫描 | 无 | 扫描结果 JSON |
| POST | 执行完整安全扫描 | 无 | 扫描结果 JSON |

### 扫描执行流程

```mermaid
sequenceDiagram
participant Client as 客户端
participant API as API 端点
participant Scanner as 扫描器
participant System as 系统扫描器
participant Network as 网络扫描器
participant Product as 产品扫描器
participant Risk as 风险引擎
Client->>API : GET /api/scan
API->>Scanner : runFullScan()
Scanner->>System : scanSystem()
System-->>Scanner : 系统结果
Scanner->>Product : scanProduct() (循环遍历)
Product-->>Scanner : 产品结果
Scanner->>Network : scanNetwork()
Network-->>Scanner : 网络结果
Scanner->>Risk : calculateRiskScore()
Risk-->>Scanner : 风险评分
Scanner->>Risk : generateRecommendations()
Risk-->>Scanner : 改进建议
Scanner-->>API : 完整扫描结果
API-->>Client : JSON 响应
```

**图表来源**
- [route.ts:7-29](file://app/api/scan/route.ts#L7-L29)
- [index.ts:14-73](file://lib/scanner/index.ts#L14-L73)

**章节来源**
- [route.ts:7-29](file://app/api/scan/route.ts#L7-L29)
- [index.ts:14-73](file://lib/scanner/index.ts#L14-L73)

## 架构概览

### 数据流架构

```mermaid
flowchart TD
Start([API 请求到达]) --> Parse[解析请求]
Parse --> Validate[参数验证]
Validate --> Valid{验证通过?}
Valid --> |否| Error[返回错误响应]
Valid --> |是| Execute[执行扫描]
Execute --> SystemScan[系统环境扫描]
Execute --> ProductScan[产品扫描]
Execute --> NetworkScan[网络扫描]
SystemScan --> Aggregate[聚合结果]
ProductScan --> Aggregate
NetworkScan --> Aggregate
Aggregate --> RiskCalc[计算风险评分]
RiskCalc --> Recommendations[生成改进建议]
Recommendations --> Summary[生成扫描汇总]
Summary --> Success[返回成功响应]
Error --> End([结束])
Success --> End
```

**图表来源**
- [index.ts:14-73](file://lib/scanner/index.ts#L14-L73)
- [risk-engine.ts:10-21](file://lib/scanner/risk-engine.ts#L10-L21)

### 错误处理机制

```mermaid
flowchart TD
Request[API 请求] --> TryExecute[尝试执行扫描]
TryExecute --> Success{执行成功?}
Success --> |是| ReturnSuccess[返回扫描结果]
Success --> |否| CatchError[捕获异常]
CatchError --> BuildError[构建错误响应]
BuildError --> ReturnError[返回错误]
ReturnSuccess --> LogSuccess[记录成功日志]
ReturnError --> LogError[记录错误日志]
LogSuccess --> End([结束])
LogError --> End
```

**图表来源**
- [route.ts:11-16](file://app/api/scan/route.ts#L11-L16)
- [route.ts:23-28](file://app/api/scan/route.ts#L23-L28)

**章节来源**
- [route.ts:11-16](file://app/api/scan/route.ts#L11-L16)
- [route.ts:23-28](file://app/api/scan/route.ts#L23-L28)

## 详细组件分析

### API 端点实现

#### 路由配置

API 端点采用 Next.js App Router 的路由约定，位于 `app/api/scan/route.ts`：

```mermaid
classDiagram
class ScanRoute {
+dynamic : "force-dynamic"
+maxDuration : 60
+GET() Promise~Response~
+POST() Promise~Response~
}
class NextResponse {
+json(data) Response
}
ScanRoute --> NextResponse : 使用
```

**图表来源**
- [route.ts:1-5](file://app/api/scan/route.ts#L1-L5)
- [route.ts:7-29](file://app/api/scan/route.ts#L7-L29)

#### 扫描执行器

主扫描协调器负责组织各个扫描器并聚合结果：

```mermaid
classDiagram
class RunFullScan {
+runFullScan() Promise~ScanResult~
-startTime : number
-scanId : string
-scanSystem() Promise~SystemScanResult~
-scanProduct() Promise~ProductScanResult~
-scanNetwork() Promise~NetworkScanResult~
-calculateRiskScore() RiskScore
-generateRecommendations() Recommendation[]
}
class ScanResult {
+scanId : string
+scanTime : string
+duration : number
+status : ScanStatus
+system : SystemScanResult
+products : ProductScanResult[]
+network : NetworkScanResult
+riskScore : RiskScore
+recommendations : Recommendation[]
+summary : ScanSummary
}
RunFullScan --> ScanResult : 生成
```

**图表来源**
- [index.ts:14-73](file://lib/scanner/index.ts#L14-L73)
- [types.ts:13-24](file://lib/scanner/types.ts#L13-L24)

**章节来源**
- [route.ts:1-30](file://app/api/scan/route.ts#L1-L30)
- [index.ts:14-73](file://lib/scanner/index.ts#L14-L73)

### 系统扫描器

系统扫描器负责检测操作系统环境、Docker 安装状态、防火墙配置等：

#### 系统信息检测

```mermaid
flowchart TD
DetectSystem[检测系统信息] --> OSInfo[获取操作系统信息]
DetectSystem --> KernelInfo[获取内核版本]
DetectSystem --> Hostname[获取主机名]
DetectSystem --> CurrentUser[获取当前用户]
DetectSystem --> DockerCheck[Docker 检测]
DetectSystem --> FirewallCheck[防火墙检测]
DetectSystem --> MACCheck[强制访问控制检测]
OSInfo --> SystemResult[生成系统结果]
KernelInfo --> SystemResult
Hostname --> SystemResult
CurrentUser --> SystemResult
DockerCheck --> SystemResult
FirewallCheck --> SystemResult
MACCheck --> SystemResult
```

**图表来源**
- [system-scanner.ts:7-118](file://lib/scanner/system-scanner.ts#L7-L118)

#### 防火墙检测逻辑

```mermaid
flowchart TD
CheckFirewall[检测防火墙状态] --> CheckUFW{检查 UFW}
CheckFirewall --> CheckFirewalld{检查 Firewalld}
CheckFirewall --> CheckIptables{检查 Iptables}
CheckFirewall --> CheckNftables{检查 Nftables}
CheckFirewall --> CheckPF{检查 PF}
CheckUFW --> FirewallActive{防火墙激活?}
CheckFirewalld --> FirewallActive
CheckIptables --> FirewallActive
CheckNftables --> FirewallActive
CheckPF --> FirewallActive
FirewallActive --> |是| EnableFirewall[启用防火墙]
FirewallActive --> |否| DisableFirewall[禁用防火墙]
```

**图表来源**
- [system-scanner.ts:136-170](file://lib/scanner/system-scanner.ts#L136-L170)

**章节来源**
- [system-scanner.ts:7-118](file://lib/scanner/system-scanner.ts#L7-L118)
- [system-scanner.ts:136-170](file://lib/scanner/system-scanner.ts#L136-L170)

### 网络扫描器

网络扫描器专注于检测网络暴露面、端口状态和 TLS 配置：

#### 端口扫描流程

```mermaid
sequenceDiagram
participant Scanner as 网络扫描器
participant SS as SS 命令
participant Netstat as Netstat 命令
participant Proc as /proc 文件系统
Scanner->>SS : 执行 ss -tlnp
SS-->>Scanner : 返回监听端口列表
alt SS 失败
Scanner->>Netstat : 执行 netstat -tlnp
Netstat-->>Scanner : 返回监听端口列表
end
alt 仍失败
Scanner->>Proc : 读取 /proc/net/tcp
Proc-->>Scanner : 返回原始端口信息
end
Scanner->>Scanner : 解析端口信息
Scanner->>Scanner : 验证进程信息
Scanner->>Scanner : 识别服务类型
Scanner->>Scanner : 判断暴露状态
```

**图表来源**
- [network-scanner.ts:132-214](file://lib/scanner/network-scanner.ts#L132-L214)

#### TLS 检测机制

```mermaid
flowchart TD
TLSCheck[TLS 检测] --> FindPorts[查找可能的 HTTPS 端口]
FindPorts --> CheckTLS[检查 TLS 配置]
CheckTLS --> Connect[建立 SSL 连接]
Connect --> ParseCert[解析证书信息]
ParseCert --> CheckExpiry{证书是否过期?}
CheckExpiry --> |是| MarkExpired[标记证书过期]
CheckExpiry --> |否| CheckSelfSigned{是否自签名?}
CheckSelfSigned --> |是| MarkSelfSigned[标记自签名证书]
CheckSelfSigned --> |否| ValidTLS[有效 TLS 配置]
MarkExpired --> TLSError[TLS 错误]
MarkSelfSigned --> TLSError
ValidTLS --> TLSSuccess[TLS 成功]
```

**图表来源**
- [network-scanner.ts:450-488](file://lib/scanner/network-scanner.ts#L450-L488)

**章节来源**
- [network-scanner.ts:8-128](file://lib/scanner/network-scanner.ts#L8-L128)
- [network-scanner.ts:132-214](file://lib/scanner/network-scanner.ts#L132-L214)
- [network-scanner.ts:450-488](file://lib/scanner/network-scanner.ts#L450-L488)

### 产品扫描器

产品扫描器支持多款 AI 编程助手产品的检测：

#### 产品检测流程

```mermaid
flowchart TD
DetectProduct[检测指定产品] --> CheckDocker[检查 Docker 容器]
DetectProduct --> CheckProcess[检查本地进程]
CheckDocker --> FoundContainer{找到容器?}
CheckProcess --> FoundProcess{找到进程?}
FoundContainer --> |是| GetContainerInfo[获取容器信息]
FoundProcess --> |是| GetProcessInfo[获取进程信息]
FoundContainer --> |否| CheckProcess
FoundProcess --> |否| CheckConfig[检查配置文件]
GetContainerInfo --> ExtractVersion[提取版本信息]
GetProcessInfo --> ExtractVersion
CheckConfig --> ExtractVersion
ExtractVersion --> CheckVulnerabilities[检查漏洞]
CheckVulnerabilities --> CheckSecurity[安全配置检查]
CheckSecurity --> CheckExtensions[检查扩展]
CheckExtensions --> CheckMCP[检查 MCP 服务器]
CheckMCP --> CalculateRisk[计算风险等级]
CalculateRisk --> ProductResult[生成产品结果]
```

**图表来源**
- [product-scanner.ts:17-171](file://lib/scanner/product-scanner.ts#L17-L171)

#### 多产品支持

系统支持以下 AI 编程助手产品：

| 产品 | 供应商 | 默认端口 | 风险等级 |
|------|--------|----------|----------|
| OpenClaw | OpenClaw Team | 3000, 3334, 8080, 18789, 18791, 18792 | 高 |
| Cursor | Cursor Inc. | 3000, 8080 | 中 |
| Windsurf | Codeium | 3000, 8080, 9234 | 中 |
| Cline | Cline Team | 3000, 8080, 9090 | 中 |
| GitHub Copilot | Microsoft | 3000 | 低 |
| Cody | Sourcegraph | 3000, 7080, 8080 | 中 |
| CodeWhisperer | AWS | 3000 | 低 |
| Tabnine | Tabnine Ltd. | 3000, 5000, 9999 | 中 |
| CodeGPT | CodeGPT Team | 3000, 8080 | 中 |

**图表来源**
- [products.ts:114-471](file://lib/scanner/products.ts#L114-L471)

**章节来源**
- [product-scanner.ts:17-171](file://lib/scanner/product-scanner.ts#L17-L171)
- [products.ts:114-471](file://lib/scanner/products.ts#L114-L471)

### 风险评估引擎

风险评估引擎负责计算综合风险评分和生成改进建议：

#### 风险评分计算

```mermaid
flowchart TD
CalculateRisk[计算风险评分] --> GetAllChecks[收集所有检查项]
GetAllChecks --> CalcOverall[计算总体风险]
GetAllChecks --> CalcVulnerability[计算漏洞风险]
GetAllChecks --> CalcConfig[计算配置风险]
GetAllChecks --> CalcSupplyChain[计算供应链风险]
GetAllChecks --> CalcNetwork[计算网络风险]
CalcVulnerability --> VulnScore[漏洞风险评分]
CalcConfig --> ConfigScore[配置风险评分]
CalcSupplyChain --> SupplyScore[供应链风险评分]
CalcNetwork --> NetworkScore[网络风险评分]
VulnScore --> WeightedAvg[加权平均]
ConfigScore --> WeightedAvg
SupplyScore --> WeightedAvg
NetworkScore --> WeightedAvg
WeightedAvg --> OverallRisk[总体风险评分]
```

**图表来源**
- [risk-engine.ts:10-21](file://lib/scanner/risk-engine.ts#L10-L21)
- [risk-engine.ts:314-327](file://lib/scanner/risk-engine.ts#L314-L327)

#### 改进建议生成

```mermaid
flowchart TD
GenerateRecommendations[生成改进建议] --> CheckProducts[检查检测到的产品]
GenerateRecommendations --> CheckNetwork[检查网络暴露]
GenerateRecommendations --> CheckAuth[检查认证配置]
GenerateRecommendations --> CheckFirewall[检查防火墙]
GenerateRecommendations --> CheckSkills[检查可疑技能包]
GenerateRecommendations --> CheckDocker[检查 Docker 配置]
GenerateRecommendations --> CheckTLS[检查 TLS 配置]
GenerateRecommendations --> CheckSandbox[检查沙箱配置]
GenerateRecommendations --> CheckRoot[检查 root 用户运行]
GenerateRecommendations --> CheckCompliance[检查合规性]
CheckProducts --> ProductRec[产品相关建议]
CheckNetwork --> NetworkRec[网络相关建议]
CheckAuth --> AuthRec[认证相关建议]
CheckFirewall --> FirewallRec[防火墙相关建议]
CheckSkills --> SkillsRec[供应链相关建议]
CheckDocker --> DockerRec[容器相关建议]
CheckTLS --> TLSRec[TLS 相关建议]
CheckSandbox --> SandboxRec[沙箱相关建议]
CheckRoot --> RootRec[权限相关建议]
CheckCompliance --> ComplianceRec[合规相关建议]
ProductRec --> SortRecommendations[按优先级排序]
NetworkRec --> SortRecommendations
AuthRec --> SortRecommendations
FirewallRec --> SortRecommendations
SkillsRec --> SortRecommendations
DockerRec --> SortRecommendations
TLSRec --> SortRecommendations
SandboxRec --> SortRecommendations
RootRec --> SortRecommendations
ComplianceRec --> SortRecommendations
```

**图表来源**
- [risk-engine.ts:26-301](file://lib/scanner/risk-engine.ts#L26-L301)

**章节来源**
- [risk-engine.ts:10-21](file://lib/scanner/risk-engine.ts#L10-L21)
- [risk-engine.ts:26-301](file://lib/scanner/risk-engine.ts#L26-L301)

## 依赖关系分析

### 组件依赖图

```mermaid
graph TB
subgraph "API 层"
API[app/api/scan/route.ts]
end
subgraph "扫描器层"
Scanner[lib/scanner/index.ts]
System[system-scanner.ts]
Network[network-scanner.ts]
Product[product-scanner.ts]
Risk[risk-engine.ts]
end
subgraph "数据模型层"
Types[types.ts]
Products[products.ts]
Vuln[vuln-db.ts]
end
subgraph "工具层"
Utils[exec-utils.ts]
end
API --> Scanner
Scanner --> System
Scanner --> Network
Scanner --> Product
Scanner --> Risk
Scanner --> Types
Product --> Products
Risk --> Vuln
System --> Utils
Network --> Utils
Product --> Utils
```

**图表来源**
- [route.ts:1-30](file://app/api/scan/route.ts#L1-L30)
- [index.ts:1-122](file://lib/scanner/index.ts#L1-L122)

### 外部依赖

系统主要依赖以下外部组件：

| 依赖 | 版本 | 用途 |
|------|------|------|
| next | latest | Web 框架 |
| react | latest | 前端框架 |
| react-dom | latest | DOM 渲染 |
| class-variance-authority | latest | CSS 类管理 |
| clsx | latest | 类名合并 |
| lucide-react | latest | 图标库 |
| tailwind-merge | latest | Tailwind 类合并 |
| tailwindcss-animate | latest | 动画支持 |

**章节来源**
- [package.json:20-44](file://package.json#L20-L44)

## 性能考虑

### 扫描性能优化

1. **超时控制**：所有系统命令执行设置 10 秒超时，防止长时间阻塞
2. **并发执行**：产品扫描采用串行执行，避免资源竞争
3. **缓存机制**：扫描结果包含执行时间和耗时信息
4. **资源限制**：最大执行时长限制为 60 秒

### 内存管理

- 使用流式处理避免大文件读取
- 及时释放系统资源和进程句柄
- 控制数组大小，避免内存泄漏

### 网络优化

- 仅执行必要的系统命令
- 使用最快的方法检测端口（ss > netstat > /proc）
- 避免重复的文件系统访问

## 故障排除指南

### 常见错误类型

| 错误代码 | 错误类型 | 描述 | 解决方案 |
|----------|----------|------|----------|
| 500 | 扫描失败 | 扫描过程中发生异常 | 检查系统权限，确保有足够的访问权限 |
| 404 | 路径不存在 | API 路径错误 | 确认使用正确的 API 路径 `/api/scan` |
| 429 | 请求过于频繁 | 超过速率限制 | 等待后重试，或调整请求频率 |

### 错误处理流程

```mermaid
flowchart TD
APIRequest[API 请求] --> TryScan[尝试扫描]
TryScan --> ScanSuccess{扫描成功?}
ScanSuccess --> |是| ReturnResult[返回扫描结果]
ScanSuccess --> |否| CatchException[捕获异常]
CatchException --> BuildErrorResponse[构建错误响应]
BuildErrorResponse --> SetStatus[设置状态码 500]
SetStatus --> ReturnError[返回错误]
ReturnResult --> LogSuccess[记录成功日志]
ReturnError --> LogError[记录错误日志]
LogSuccess --> Complete[完成]
LogError --> Complete
```

**图表来源**
- [route.ts:11-16](file://app/api/scan/route.ts#L11-L16)
- [route.ts:23-28](file://app/api/scan/route.ts#L23-L28)

### 调试技巧

1. **检查系统权限**：确保扫描器有足够的系统访问权限
2. **验证依赖**：确认所需的系统命令可用
3. **查看日志**：检查应用日志获取详细错误信息
4. **简化测试**：先测试单个扫描器再进行完整扫描

**章节来源**
- [route.ts:11-16](file://app/api/scan/route.ts#L11-L16)
- [route.ts:23-28](file://app/api/scan/route.ts#L23-L28)

## 结论

OpenClaw 安全检测系统提供了一个完整、可扩展的 API 接口，能够有效地检测 AI 编程助手的安全风险。系统的主要优势包括：

1. **全面性**：覆盖系统环境、产品配置、网络暴露、供应链安全等多个维度
2. **实时性**：提供即时的扫描结果和风险评估
3. **可扩展性**：支持多产品检测和自定义扫描规则
4. **易用性**：简洁的 API 设计和详细的错误处理

未来可以考虑的功能增强包括：
- 添加认证机制
- 实现速率限制
- 提供更详细的扫描报告
- 支持增量扫描

## 附录

### API 使用示例

#### curl 命令示例

```bash
# GET 请求获取扫描结果
curl -X GET http://localhost:3000/api/scan

# POST 请求触发扫描
curl -X POST http://localhost:3000/api/scan
```

#### JavaScript fetch 示例

```javascript
// GET 请求
fetch('/api/scan')
  .then(response => response.json())
  .then(data => console.log(data))
  .catch(error => console.error('错误:', error));

// POST 请求
fetch('/api/scan', {
  method: 'POST',
  headers: {
    'Content-Type': 'application/json',
  }
})
  .then(response => response.json())
  .then(data => console.log(data))
  .catch(error => console.error('错误:', error));
```

#### Python requests 示例

```python
import requests

# GET 请求
response = requests.get('http://localhost:3000/api/scan')
result = response.json()
print(result)

# POST 请求
response = requests.post('http://localhost:3000/api/scan')
result = response.json()
print(result)
```

### 响应格式说明

扫描结果包含以下主要字段：

| 字段 | 类型 | 描述 |
|------|------|------|
| scanId | string | 唯一的扫描标识符 |
| scanTime | string | ISO 8601 格式的扫描时间 |
| duration | number | 扫描耗时（毫秒） |
| status | string | 扫描状态（idle/scanning/completed/error） |
| system | object | 系统环境信息 |
| products | array | 产品扫描结果列表 |
| network | object | 网络暴露面信息 |
| riskScore | object | 风险评分 |
| recommendations | array | 改进建议列表 |
| summary | object | 扫描汇总信息 |

### 错误码参考

- **200 OK**：请求成功
- **404 Not Found**：API 路径不存在
- **500 Internal Server Error**：服务器内部错误
- **504 Gateway Timeout**：扫描超时

### 安全考虑

1. **权限控制**：确保扫描器具有适当的系统访问权限
2. **资源限制**：避免长时间运行的扫描任务
3. **输入验证**：虽然当前 API 不接受参数，但应保持验证机制
4. **日志安全**：避免在日志中记录敏感信息