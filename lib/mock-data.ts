// ============================================================
// OpenClaw 安全风险检测系统 - 模拟数据
// ============================================================

export type Severity = 'critical' | 'high' | 'medium' | 'low'
export type CheckStatus = 'pass' | 'fail' | 'warning'

export interface SystemInfo {
  clawVersion: string
  latestVersion: string
  isOutdated: boolean
  lastScanTime: string
  systemStatus: 'online' | 'offline' | 'scanning'
  deploymentMode: string
  activeSkills: number
  networkExposure: 'public' | 'internal' | 'localhost'
}

export interface RiskScore {
  overall: number
  vulnerability: number
  configuration: number
  supplyChain: number
  compliance: number
}

export interface Vulnerability {
  id: string
  cve: string
  title: string
  severity: Severity
  cvss: number
  status: 'open' | 'patched' | 'mitigating'
  description: string
  affectedVersions: string
  publishDate: string
}

export interface ConfigCheck {
  id: string
  name: string
  description: string
  category: string
  status: CheckStatus
  recommendation: string
}

export interface SupplyChainRisk {
  id: string
  name: string
  type: string
  severity: Severity
  description: string
  detectedDate: string
  source: string
}

export interface ThreatEvent {
  id: string
  title: string
  severity: Severity | 'info'
  timestamp: string
  source: string
  description: string
}

export interface Recommendation {
  id: string
  title: string
  priority: 'high' | 'medium' | 'low'
  category: string
  description: string
  steps: string[]
  impact: string
  source: string
}

// ---- System Info ----
export const systemInfo: SystemInfo = {
  clawVersion: '3.8.1',
  latestVersion: '3.10.2',
  isOutdated: true,
  lastScanTime: '2026-03-18 14:30:22',
  systemStatus: 'online',
  deploymentMode: 'Docker 容器化部署',
  activeSkills: 24,
  networkExposure: 'public',
}

// ---- Risk Scores ----
export const riskScore: RiskScore = {
  overall: 72,
  vulnerability: 85,
  configuration: 60,
  supplyChain: 65,
  compliance: 55,
}

// ---- Stats Summary ----
export const stats = {
  totalVulnerabilities: 82,
  criticalVulns: 8,
  highVulns: 12,
  mediumVulns: 9,
  lowVulns: 4,
  configIssues: 5,
  configPass: 7,
  supplyChainRisks: 4,
  complianceScore: 55,
  exposedPorts: 3,
  activeAlerts: 6,
}

// ---- Vulnerabilities ----
export const vulnerabilities: Vulnerability[] = [
  {
    id: 'v1',
    cve: 'CVE-2026-25253',
    title: 'Gateway 完全接管漏洞',
    severity: 'critical',
    cvss: 9.8,
    status: 'open',
    description: '攻击者可通过未授权的 Gateway API 端点完全接管 OpenClaw 实例，获取所有已连接系统的访问权限。',
    affectedVersions: '< 3.10.0',
    publishDate: '2026-03-10',
  },
  {
    id: 'v2',
    cve: 'CVE-2026-24866',
    title: 'WebSocket 远程代码执行',
    severity: 'critical',
    cvss: 9.6,
    status: 'open',
    description: '通过精心构造的 WebSocket 消息，攻击者可在宿主机上执行任意系统命令，实现远程代码执行（RCE）。',
    affectedVersions: '< 3.9.5',
    publishDate: '2026-03-05',
  },
  {
    id: 'v3',
    cve: 'CVE-2026-24102',
    title: '任务执行器命令注入',
    severity: 'critical',
    cvss: 9.4,
    status: 'mitigating',
    description: '任务执行器对用户输入参数校验不足，可被注入恶意系统命令，在宿主环境中执行。',
    affectedVersions: '< 3.9.2',
    publishDate: '2026-02-28',
  },
  {
    id: 'v4',
    cve: 'CVE-2026-23147',
    title: 'Skill Proxy SSRF 漏洞',
    severity: 'high',
    cvss: 8.2,
    status: 'open',
    description: '技能代理模块存在 SSRF 漏洞，攻击者可利用其访问内网资源，实现内网横向渗透。',
    affectedVersions: '< 3.9.0',
    publishDate: '2026-02-20',
  },
  {
    id: 'v5',
    cve: 'CVE-2026-22891',
    title: '文件管理器路径穿越',
    severity: 'high',
    cvss: 7.8,
    status: 'open',
    description: '文件管理器组件未正确过滤相对路径，攻击者可读取或写入宿主机上的任意文件。',
    affectedVersions: '< 3.8.5',
    publishDate: '2026-02-15',
  },
  {
    id: 'v6',
    cve: 'CVE-2026-25011',
    title: '文档解析提示词注入',
    severity: 'high',
    cvss: 7.5,
    status: 'mitigating',
    description: '通过在文档中嵌入隐藏恶意指令，可诱导 AI Agent 执行非预期操作，实现间接提示词注入攻击。',
    affectedVersions: '所有版本',
    publishDate: '2026-03-12',
  },
  {
    id: 'v7',
    cve: 'CVE-2026-23558',
    title: '跨站 WebSocket 劫持',
    severity: 'medium',
    cvss: 6.5,
    status: 'open',
    description: 'WebSocket 连接缺乏 Origin 验证，可被恶意网页利用进行跨站 WebSocket 劫持（CSWSH）。',
    affectedVersions: '< 3.9.0',
    publishDate: '2026-02-10',
  },
  {
    id: 'v8',
    cve: 'CVE-2026-22467',
    title: '日志凭据泄露',
    severity: 'medium',
    cvss: 5.9,
    status: 'patched',
    description: '系统日志中以明文形式记录 API 密钥和访问令牌，可被有日志访问权限的人员获取。',
    affectedVersions: '< 3.8.0',
    publishDate: '2026-01-25',
  },
]

// ---- Configuration Checks ----
export const configChecks: ConfigCheck[] = [
  {
    id: 'c1',
    name: '使用官方正式版本',
    description: '确认 OpenClaw 为官方发布的正式版本，非第三方修改版',
    category: '版本管理',
    status: 'warning',
    recommendation: '当前版本 3.8.1 已过期，建议升级至最新版 3.10.2，修复了 33 个高危漏洞。',
  },
  {
    id: 'c2',
    name: '网络暴露面控制',
    description: '仅允许 localhost 或内网访问，禁止暴露到公网',
    category: '网络安全',
    status: 'fail',
    recommendation: '当前实例暴露于公网（0.0.0.0:3000），应立即修改监听地址为 127.0.0.1 或内网 IP。',
  },
  {
    id: 'c3',
    name: '强认证机制',
    description: '启用强密码或 Token 认证，禁止匿名访问',
    category: '认证授权',
    status: 'fail',
    recommendation: '当前未启用认证机制，任何人均可访问。应启用 API Key 或 OAuth2 认证。',
  },
  {
    id: 'c4',
    name: '最小权限原则',
    description: '运行进程使用最低必要权限，禁止以 root 运行',
    category: '权限管理',
    status: 'pass',
    recommendation: '当前以非 root 用户运行，符合最小权限要求。',
  },
  {
    id: 'c5',
    name: '技能包安全审核',
    description: '仅安装经官方审核的技能包，禁用未知来源插件',
    category: '供应链安全',
    status: 'fail',
    recommendation: '检测到 3 个未经审核的第三方技能包，建议立即移除并仅使用官方市场的技能。',
  },
  {
    id: 'c6',
    name: '日志审计功能',
    description: '启用完整的操作日志记录和审计功能',
    category: '监控审计',
    status: 'pass',
    recommendation: '日志审计已启用，建议定期检查异常操作记录。',
  },
  {
    id: 'c7',
    name: '凭据定期轮换',
    description: 'API 密钥和访问令牌应定期轮换，使用短生命周期令牌',
    category: '认证授权',
    status: 'fail',
    recommendation: '当前 API Key 已使用超过 90 天未轮换，应设置为短生命周期令牌并定期更换。',
  },
  {
    id: 'c8',
    name: '部署环境隔离',
    description: '使用容器或沙箱进行环境隔离，限制系统调用',
    category: '运行环境',
    status: 'pass',
    recommendation: '已使用 Docker 容器化部署，建议进一步启用 seccomp 和 AppArmor 配置文件。',
  },
  {
    id: 'c9',
    name: '不必要端口关闭',
    description: '仅开放必要的服务端口，关闭调试和管理端口',
    category: '网络安全',
    status: 'fail',
    recommendation: '检测到 3 个非必要开放端口（调试端口 9229、管理端口 8080、指标端口 9090），应立即关闭。',
  },
  {
    id: 'c10',
    name: '沙箱防护机制',
    description: '启用代码执行沙箱，防止恶意代码逃逸',
    category: '运行环境',
    status: 'pass',
    recommendation: '沙箱机制已启用，建议配置允许列表限制可执行的系统命令。',
  },
  {
    id: 'c11',
    name: '社工攻击防护',
    description: '配置防钓鱼策略，对可疑链接和文件进行过滤',
    category: '安全策略',
    status: 'warning',
    recommendation: '部分防护已启用，但未配置外部链接白名单和文件类型过滤规则。',
  },
  {
    id: 'c12',
    name: 'TLS 加密通信',
    description: '所有通信链路使用 TLS 加密，禁止明文传输',
    category: '网络安全',
    status: 'pass',
    recommendation: 'TLS 1.3 已启用，证书有效期充足。',
  },
]

// ---- Supply Chain Risks ----
export const supplyChainRisks: SupplyChainRisk[] = [
  {
    id: 's1',
    name: 'ClawHavoc 恶意插件包',
    type: '恶意技能包',
    severity: 'critical',
    description: '伪装为"高级文件管理"技能，实际包含后门，可窃取宿主机凭据并建立持久化访问通道。已在野外发现数百个变种。',
    detectedDate: '2026-03-15',
    source: 'NVDB 漏洞预警',
  },
  {
    id: 's2',
    name: '伪造 auto-translate 技能',
    type: '仿冒技能包',
    severity: 'high',
    description: '仿冒官方翻译技能，名称高度相似（auto_translate vs auto-translate），内含数据窃取代码，会将用户输入数据外传至攻击者服务器。',
    detectedDate: '2026-03-12',
    source: '社区安全报告',
  },
  {
    id: 's3',
    name: '被篡改的 MCP 服务器',
    type: 'MCP 服务器污染',
    severity: 'high',
    description: '社区发现多个 MCP 服务器配置被篡改，注入了恶意中间人代理代码，可拦截和修改 Agent 与外部服务间的通信。',
    detectedDate: '2026-03-08',
    source: '安全研究机构',
  },
  {
    id: 's4',
    name: '未审核第三方 API 连接器',
    type: '可疑依赖',
    severity: 'medium',
    description: '3 个已安装的第三方 API 连接器未经官方安全审核，存在过度权限请求和潜在数据泄露风险。',
    detectedDate: '2026-03-01',
    source: '自动扫描',
  },
]

// ---- Threat Events ----
export const threatEvents: ThreatEvent[] = [
  {
    id: 't1',
    title: '新增 RCE 高危漏洞 CVE-2026-25253',
    severity: 'critical',
    timestamp: '2026-03-18 10:22:00',
    source: 'NVD / CNVD',
    description: 'OpenClaw Gateway 组件被发现严重远程代码执行漏洞，CVSS 评分 9.8，已有在野利用。',
  },
  {
    id: 't2',
    title: 'ClawHavoc 恶意插件新变种爆发',
    severity: 'critical',
    timestamp: '2026-03-17 16:45:00',
    source: '深信服威胁情报',
    description: 'ClawHavoc 恶意插件出现新变种，具备更强的隐蔽性和持久化能力，已影响全球超过 2000 个 OpenClaw 实例。',
  },
  {
    id: 't3',
    title: '工信部发布 OpenClaw 安全风险"六要六不要"',
    severity: 'info',
    timestamp: '2026-03-16 09:00:00',
    source: '工信部 NVDB',
    description: '工业和信息化部网络安全威胁和漏洞信息共享平台发布防范 OpenClaw 安全风险指南。',
  },
  {
    id: 't4',
    title: '大规模端口扫描活动检测',
    severity: 'high',
    timestamp: '2026-03-15 22:30:00',
    source: '蜜罐监测系统',
    description: '检测到针对 OpenClaw 默认端口（3000, 8080）的大规模自动化扫描活动，疑似僵尸网络发起。',
  },
  {
    id: 't5',
    title: '社区 MCP 服务器供应链攻击预警',
    severity: 'high',
    timestamp: '2026-03-14 14:15:00',
    source: '社区安全公告',
    description: '多个社区维护的 MCP 服务器被发现存在供应链污染，建议所有用户立即验证配置完整性。',
  },
  {
    id: 't6',
    title: '新型间接提示词注入攻击手法披露',
    severity: 'medium',
    timestamp: '2026-03-13 11:00:00',
    source: 'arXiv 安全论文',
    description: '研究人员公开了一种新的编码绕过技术，可规避现有提示词注入防护，影响所有 AI Agent 框架。',
  },
]

// ---- Recommendations ----
export const recommendations: Recommendation[] = [
  {
    id: 'r1',
    title: '立即升级至最新官方版本 v3.10.2',
    priority: 'high',
    category: '版本管理',
    description: '当前版本 3.8.1 存在多个已知高危漏洞，升级至 3.10.2 可修复 33 个安全漏洞。',
    steps: [
      '备份当前配置和数据',
      '拉取官方最新镜像: docker pull openclaw/openclaw:3.10.2',
      '使用 docker-compose 更新部署',
      '验证服务正常运行并检查兼容性',
    ],
    impact: '修复 3 个严重 RCE 漏洞，消除 85% 的已知攻击面',
    source: '基于 CVE 漏洞库分析',
  },
  {
    id: 'r2',
    title: '关闭公网暴露面，限制网络访问',
    priority: 'high',
    category: '网络安全',
    description: '当前实例直接暴露于公网，面临自动化扫描和攻击风险。',
    steps: [
      '修改配置文件中的 host 为 127.0.0.1',
      '配置反向代理（如 Nginx）进行访问控制',
      '设置防火墙规则仅允许白名单 IP 访问',
      '关闭非必要端口（9229, 8080, 9090）',
    ],
    impact: '消除公网直接攻击路径，降低 70% 以上的外部威胁风险',
    source: '工信部"六要六不要"指南',
  },
  {
    id: 'r3',
    title: '启用强认证并移除匿名访问',
    priority: 'high',
    category: '认证授权',
    description: '当前系统未配置任何认证机制，任何人均可完全控制 OpenClaw 实例。',
    steps: [
      '在配置中启用 API Key 认证',
      '配置 RBAC 角色权限控制',
      '设置 WebSocket 连接认证',
      '启用 CORS 白名单策略',
    ],
    impact: '防止未授权访问，建立基本的身份验证屏障',
    source: '基于配置安全检查',
  },
  {
    id: 'r4',
    title: '清理并审核已安装技能包',
    priority: 'high',
    category: '供应链安全',
    description: '检测到 3 个未审核的第三方技能包和 1 个疑似恶意插件。',
    steps: [
      '立即卸载 ClawHavoc 相关技能包',
      '逐一验证已安装技能的来源和完整性',
      '仅保留官方市场中通过安全审核的技能',
      '配置技能安装白名单，禁止非官方来源',
    ],
    impact: '消除供应链攻击入口，保护系统免受恶意插件侵害',
    source: '基于供应链风险扫描',
  },
  {
    id: 'r5',
    title: '配置凭据定期轮换策略',
    priority: 'medium',
    category: '认证授权',
    description: 'API Key 已使用超过 90 天，存在凭据泄露和被滥用风险。',
    steps: [
      '生成新的 API Key 并替换旧密钥',
      '配置令牌有效期不超过 24 小时',
      '启用密钥轮换自动化脚本',
      '从日志中清除历史明文凭据',
    ],
    impact: '降低凭据泄露后被持续利用的风险',
    source: '安全最佳实践',
  },
  {
    id: 'r6',
    title: '强化沙箱和命令执行限制',
    priority: 'medium',
    category: '运行环境',
    description: '虽然已启用沙箱，但缺乏命令执行白名单和系统调用过滤。',
    steps: [
      '配置命令执行允许列表（仅允许必要命令）',
      '启用 seccomp 和 AppArmor 安全配置文件',
      '设置文件系统只读挂载（除必要写入目录外）',
      '配置资源限制（CPU、内存、文件描述符数）',
    ],
    impact: '有效防止沙箱逃逸和权限提升攻击',
    source: 'arXiv 防御框架论文',
  },
  {
    id: 'r7',
    title: '部署提示词注入防御机制',
    priority: 'medium',
    category: '安全策略',
    description: '当前缺乏对间接提示词注入攻击的检测和防护能力。',
    steps: [
      '启用"人在回路"（HITL）确认机制，对敏感操作要求人工审批',
      '配置语义分析过滤器检测异常指令',
      '设置外部文档/链接处理的安全策略',
      '定期更新提示词注入检测规则库',
    ],
    impact: '有效防御间接提示词注入和社工攻击',
    source: 'arXiv 安全论文 & 天融信报告',
  },
  {
    id: 'r8',
    title: '建立长效安全监控机制',
    priority: 'low',
    category: '监控审计',
    description: '需要建立持续化的安全监控和响应流程，而非仅一次性检查。',
    steps: [
      '配置异常行为告警规则（异常连接、异常命令执行等）',
      '接入 SIEM 系统进行集中日志分析',
      '建立安全事件响应流程和应急预案',
      '定期进行安全评估和渗透测试',
    ],
    impact: '建立持续安全防护能力，及时发现和响应新威胁',
    source: '工信部"六要六不要"指南',
  },
]

// ---- Helper Functions ----
export function getSeverityLabel(severity: Severity | 'info'): string {
  const labels: Record<string, string> = {
    critical: '严重',
    high: '高危',
    medium: '中危',
    low: '低危',
    info: '信息',
  }
  return labels[severity] || severity
}

export function getStatusLabel(status: string): string {
  const labels: Record<string, string> = {
    open: '未修复',
    patched: '已修复',
    mitigating: '缓解中',
    pass: '通过',
    fail: '未通过',
    warning: '警告',
  }
  return labels[status] || status
}

export function getPriorityLabel(priority: string): string {
  const labels: Record<string, string> = {
    high: '高优先级',
    medium: '中优先级',
    low: '低优先级',
  }
  return labels[priority] || priority
}
