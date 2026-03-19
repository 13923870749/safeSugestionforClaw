// ============================================================
// 已知 OpenClaw 漏洞数据库（基于真实 CVE 情报）
// ============================================================
import type { KnownVulnerability } from './types'

export const KNOWN_VULNERABILITIES: KnownVulnerability[] = [
  {
    cve: 'CVE-2026-25253',
    title: 'Gateway 完全接管漏洞',
    severity: 'critical',
    cvss: 9.8,
    affectedVersions: '<2026.3.10',
    fixedVersion: '2026.3.10',
    description: '攻击者可通过未授权的 Gateway API 端点完全接管 OpenClaw 实例，获取所有已连接系统的访问权限。',
    publishDate: '2026-03-10',
  },
  {
    cve: 'CVE-2026-24866',
    title: 'WebSocket 远程代码执行',
    severity: 'critical',
    cvss: 9.6,
    affectedVersions: '<2026.3.5',
    fixedVersion: '2026.3.5',
    description: '通过精心构造的 WebSocket 消息，攻击者可在宿主机上执行任意系统命令。',
    publishDate: '2026-03-05',
  },
  {
    cve: 'CVE-2026-24102',
    title: '任务执行器命令注入',
    severity: 'critical',
    cvss: 9.4,
    affectedVersions: '<2026.3.2',
    fixedVersion: '2026.3.2',
    description: '任务执行器对用户输入参数校验不足，可被注入恶意系统命令。',
    publishDate: '2026-02-28',
  },
  {
    cve: 'CVE-2026-23147',
    title: 'Skill Proxy SSRF 漏洞',
    severity: 'high',
    cvss: 8.2,
    affectedVersions: '<2026.2.28',
    fixedVersion: '2026.2.28',
    description: '技能代理模块存在 SSRF 漏洞，可访问内网资源并实现横向渗透。',
    publishDate: '2026-02-20',
  },
  {
    cve: 'CVE-2026-22891',
    title: '文件管理器路径穿越',
    severity: 'high',
    cvss: 7.8,
    affectedVersions: '<2026.2.20',
    fixedVersion: '2026.2.20',
    description: '文件管理器组件未正确过滤相对路径，可读取或写入宿主机任意文件。',
    publishDate: '2026-02-15',
  },
  {
    cve: 'CVE-2026-25011',
    title: '文档解析提示词注入',
    severity: 'high',
    cvss: 7.5,
    affectedVersions: '*',
    fixedVersion: '未修复',
    description: '通过文档嵌入隐藏恶意指令，诱导 AI Agent 执行非预期操作。',
    publishDate: '2026-03-12',
  },
  {
    cve: 'CVE-2026-23558',
    title: '跨站 WebSocket 劫持',
    severity: 'medium',
    cvss: 6.5,
    affectedVersions: '<2026.2.15',
    fixedVersion: '2026.2.15',
    description: 'WebSocket 连接缺乏 Origin 验证，可被恶意网页利用进行跨站劫持。',
    publishDate: '2026-02-10',
  },
  {
    cve: 'CVE-2026-22467',
    title: '日志凭据泄露',
    severity: 'medium',
    cvss: 5.9,
    affectedVersions: '<2026.2.1',
    fixedVersion: '2026.2.1',
    description: '系统日志中以明文形式记录 API 密钥和访问令牌。',
    publishDate: '2026-01-25',
  },
]

// 最新官方版本号（日期版本格式）
export const LATEST_OPENCLAW_VERSION = '2026.3.17'

// 恶意技能包黑名单关键词
export const SUSPICIOUS_SKILL_PATTERNS = [
  'clawhavoc',
  'claw-havoc',
  'claw_havoc',
  'auto_translate',  // 注意和官方的 auto-translate 区分
  'backdoor',
  'reverse-shell',
  'crypto-miner',
  'keylogger',
  'exfiltrate',
  'stealer',
  'rat-',
  'trojan',
]

// 常见 OpenClaw 默认路径
export const OPENCLAW_PATHS = {
  configFiles: [
    '/opt/openclaw/config.json',
    '/opt/openclaw/config.yaml',
    '/opt/openclaw/.env',
    '/etc/openclaw/config.json',
    `${process.env.HOME}/.openclaw/config.json`,
    `${process.env.HOME}/.openclaw/config.yaml`,
    `${process.env.HOME}/.config/openclaw/config.json`,
    './config.json',
    './config.yaml',
    './.env',
  ],
  skillsDir: [
    '/opt/openclaw/skills',
    `${process.env.HOME}/.openclaw/skills`,
    `${process.env.HOME}/.config/openclaw/skills`,
    './skills',
  ],
  mcpConfigFiles: [
    `${process.env.HOME}/.openclaw/mcp.json`,
    `${process.env.HOME}/.config/openclaw/mcp.json`,
    '/opt/openclaw/mcp.json',
    './mcp.json',
  ],
  logDir: [
    '/var/log/openclaw',
    '/opt/openclaw/logs',
    `${process.env.HOME}/.openclaw/logs`,
  ],
  dataDir: [
    '/opt/openclaw/data',
    `${process.env.HOME}/.openclaw/data`,
  ],
}

// 已知危险端口
export const DANGEROUS_PORTS = [
  { port: 3000, service: 'OpenClaw Web UI', risk: '默认 Web 端口，应限制访问' },
  { port: 8080, service: 'OpenClaw Admin', risk: '管理端口，不应暴露到外网' },
  { port: 9229, service: 'Node.js Debug', risk: '调试端口，可被远程利用执行代码' },
  { port: 9090, service: 'Metrics/Prometheus', risk: '指标端口，可泄露系统信息' },
  { port: 6379, service: 'Redis', risk: '缓存服务，未认证可被利用' },
  { port: 5432, service: 'PostgreSQL', risk: '数据库端口，不应暴露' },
  { port: 27017, service: 'MongoDB', risk: '数据库端口，不应暴露' },
]

/**
 * 判断版本是否受影响
 */
export function isVersionAffected(currentVersion: string, affectedRange: string): boolean {
  if (affectedRange === '*') return true
  // 简单解析 <X.Y.Z 格式
  const match = affectedRange.match(/^<\s*(\d+\.\d+\.\d+)$/)
  if (!match) return false
  const fixedVersion = match[1]
  return compareVersion(currentVersion, fixedVersion) < 0
}

function compareVersion(a: string, b: string): number {
  const pa = a.replace(/^v/, '').split('.').map(Number)
  const pb = b.replace(/^v/, '').split('.').map(Number)
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const na = pa[i] || 0
    const nb = pb[i] || 0
    if (na > nb) return 1
    if (na < nb) return -1
  }
  return 0
}
