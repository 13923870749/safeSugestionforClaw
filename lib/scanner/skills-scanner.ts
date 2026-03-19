// ============================================================
// 技能包/MCP 服务器审计扫描器
// ============================================================
import { safeExec, safeReadFile, safeListDir, fileExists, safeParseJson } from './exec-utils'
import { OPENCLAW_PATHS, SUSPICIOUS_SKILL_PATTERNS } from './vuln-db'
import type { SkillsScanResult, SkillInfo, McpServerInfo, ConfigCheck } from './types'

export async function scanSkills(): Promise<SkillsScanResult> {
  const checks: ConfigCheck[] = []
  const skills: SkillInfo[] = []
  const mcpServers: McpServerInfo[] = []

  // ---- 1. 扫描已安装的技能包 ----
  for (const dir of OPENCLAW_PATHS.skillsDir) {
    const found = scanSkillsDirectory(dir)
    skills.push(...found)
  }

  // 也检查 Docker 容器中的技能
  const containerSkills = scanDockerContainerSkills()
  skills.push(...containerSkills)

  // ---- 2. 扫描 MCP 服务器配置 ----
  for (const configFile of OPENCLAW_PATHS.mcpConfigFiles) {
    const found = scanMcpConfig(configFile)
    mcpServers.push(...found)
  }

  // 也检查 Docker 容器中的 MCP 配置
  const containerMcp = scanDockerMcpConfig()
  mcpServers.push(...containerMcp)

  // ---- 3. 分析结果 ----
  const officialSkills = skills.filter(s => s.isOfficial)
  const thirdPartySkills = skills.filter(s => !s.isOfficial)
  const suspiciousSkills = skills.filter(s => s.isSuspicious)

  // ====== 安全检查项 ======

  // 技能包总体检查
  checks.push({
    id: 'skill-overview',
    name: '技能包总览',
    description: '已安装技能包的来源和安全性概览',
    category: '供应链安全',
    status: suspiciousSkills.length > 0 ? 'fail' : thirdPartySkills.length > 0 ? 'warning' : 'pass',
    severity: suspiciousSkills.length > 0 ? 'critical' : thirdPartySkills.length > 0 ? 'medium' : 'info',
    details: `共 ${skills.length} 个技能包: ${officialSkills.length} 个官方、${thirdPartySkills.length} 个第三方${suspiciousSkills.length > 0 ? `、${suspiciousSkills.length} 个可疑` : ''}`,
    recommendation: suspiciousSkills.length > 0
      ? `立即移除 ${suspiciousSkills.length} 个可疑技能包: ${suspiciousSkills.map(s => s.name).join(', ')}`
      : thirdPartySkills.length > 0
        ? '审核所有第三方技能包的来源和权限，仅保留必要且可信的技能。'
        : '所有技能包均为官方来源，保持关注版本更新。',
  })

  // 逐个可疑技能告警
  for (const skill of suspiciousSkills) {
    checks.push({
      id: `skill-suspicious-${skill.name}`,
      name: `可疑技能包: ${skill.name}`,
      description: skill.reason,
      category: '供应链安全',
      status: 'fail',
      severity: 'critical',
      details: `技能包 "${skill.name}" 被标记为可疑: ${skill.reason}。来源: ${skill.source}`,
      recommendation: `立即卸载技能包 "${skill.name}"，检查系统是否已被入侵（查看异常进程、网络连接、新增文件等）。`,
    })
  }

  // 权限过高的技能
  const overPermissioned = skills.filter(s =>
    s.permissions.some(p => ['filesystem', 'network', 'shell', 'exec', 'system'].includes(p.toLowerCase()))
  )
  if (overPermissioned.length > 0) {
    checks.push({
      id: 'skill-overpermission',
      name: '高权限技能包',
      description: '检查是否有技能包请求了过高的权限',
      category: '权限管理',
      status: 'warning',
      severity: 'high',
      details: `${overPermissioned.length} 个技能包拥有高权限: ${overPermissioned.map(s => `${s.name}(${s.permissions.join(',')})`).join('; ')}`,
      recommendation: '审查这些技能包的权限需求是否合理，对于不必要的权限应拒绝授予或移除相应技能。',
    })
  }

  // MCP 服务器检查
  const unverifiedMcp = mcpServers.filter(s => !s.isVerified)
  const suspiciousMcp = mcpServers.filter(s => s.suspiciousIndicators.length > 0)

  if (mcpServers.length > 0) {
    checks.push({
      id: 'mcp-overview',
      name: 'MCP 服务器配置',
      description: '已配置 MCP 服务器的安全性审计',
      category: '供应链安全',
      status: suspiciousMcp.length > 0 ? 'fail' : unverifiedMcp.length > 0 ? 'warning' : 'pass',
      severity: suspiciousMcp.length > 0 ? 'high' : unverifiedMcp.length > 0 ? 'medium' : 'info',
      details: `共 ${mcpServers.length} 个 MCP 服务器: ${mcpServers.length - unverifiedMcp.length} 个已验证、${unverifiedMcp.length} 个未验证${suspiciousMcp.length > 0 ? `、${suspiciousMcp.length} 个可疑` : ''}`,
      recommendation: suspiciousMcp.length > 0
        ? `移除可疑 MCP 服务器配置: ${suspiciousMcp.map(s => s.name).join(', ')}，并检查是否存在数据泄露。`
        : unverifiedMcp.length > 0
          ? '验证所有 MCP 服务器的来源和配置完整性。'
          : 'MCP 服务器配置正常。',
    })
  }

  return {
    totalSkills: skills.length,
    officialSkills: officialSkills.length,
    thirdPartySkills: thirdPartySkills.length,
    suspiciousSkills,
    mcpServers,
    checks,
  }
}

// ---- Skill Directory Scanner ----

function scanSkillsDirectory(dir: string): SkillInfo[] {
  const skills: SkillInfo[] = []
  const entries = safeListDir(dir)

  for (const entry of entries) {
    const skillPath = `${dir}/${entry}`

    // 尝试读取 package.json 或 manifest.json
    const manifest = safeReadFile(`${skillPath}/package.json`) ||
                     safeReadFile(`${skillPath}/manifest.json`) ||
                     safeReadFile(`${skillPath}/skill.json`)

    let name = entry
    let version = 'unknown'
    let source = 'unknown'
    let permissions: string[] = []

    if (manifest) {
      const data = safeParseJson<any>(manifest)
      if (data) {
        name = data.name || entry
        version = data.version || 'unknown'
        source = data.author || data.publisher || data.repository?.url || 'unknown'
        permissions = data.permissions || data.capabilities || []
      }
    }

    const isOfficial = source.toLowerCase().includes('openclaw') ||
                       source.toLowerCase().includes('official')
    const isSuspicious = checkSuspicious(name, source)
    const reason = isSuspicious ? getSuspiciousReason(name, source) : ''

    // 获取安装日期
    const stat = safeExec(`stat -c '%Y' "${skillPath}" 2>/dev/null || stat -f '%m' "${skillPath}" 2>/dev/null`)
    const installedDate = stat ? new Date(parseInt(stat) * 1000).toISOString().slice(0, 10) : 'unknown'

    skills.push({
      name, version, source, isOfficial, isSuspicious, reason, permissions, installedDate,
    })
  }

  return skills
}

function scanDockerContainerSkills(): SkillInfo[] {
  const skills: SkillInfo[] = []
  const containers = safeExec('docker ps --format "{{.ID}} {{.Image}}" 2>/dev/null')
  if (!containers || containers.startsWith('ERROR')) return skills

  for (const line of containers.split('\n')) {
    const [id, image] = line.split(' ')
    if (!image?.toLowerCase().includes('claw')) continue

    // 尝试列出容器内技能目录
    const skillDirs = ['/app/skills', '/opt/openclaw/skills', '/home/node/skills']
    for (const dir of skillDirs) {
      const entries = safeExec(`docker exec ${id} ls ${dir} 2>/dev/null`)
      if (!entries) continue

      for (const entry of entries.split('\n').filter(Boolean)) {
        const manifest = safeExec(`docker exec ${id} cat ${dir}/${entry}/package.json 2>/dev/null`)
        const data = manifest ? safeParseJson<any>(manifest) : null

        const name = data?.name || entry
        const version = data?.version || 'unknown'
        const source = data?.author || data?.publisher || 'unknown'
        const permissions = data?.permissions || []
        const isOfficial = source.toLowerCase().includes('openclaw')
        const isSuspicious = checkSuspicious(name, source)
        const reason = isSuspicious ? getSuspiciousReason(name, source) : ''

        skills.push({
          name, version, source, isOfficial, isSuspicious, reason, permissions,
          installedDate: 'unknown',
        })
      }
    }
  }

  return skills
}

// ---- MCP Config Scanner ----

function scanMcpConfig(configFile: string): McpServerInfo[] {
  const servers: McpServerInfo[] = []
  const content = safeReadFile(configFile)
  if (!content) return servers

  const config = safeParseJson<any>(content)
  if (!config) return servers

  // 支持多种配置格式
  const mcpEntries = config.mcpServers || config.mcp_servers || config.servers || {}

  for (const [name, value] of Object.entries(mcpEntries)) {
    const entry = value as any
    const url = entry.url || entry.endpoint || entry.command || ''
    const status = 'configured'
    const isVerified = entry.verified === true || entry.official === true
    const suspiciousIndicators = checkMcpSuspicious(name, url, entry)

    servers.push({ name, url, status, isVerified, suspiciousIndicators })
  }

  return servers
}

function scanDockerMcpConfig(): McpServerInfo[] {
  const servers: McpServerInfo[] = []
  const containers = safeExec('docker ps --format "{{.ID}} {{.Image}}" 2>/dev/null')
  if (!containers || containers.startsWith('ERROR')) return servers

  for (const line of containers.split('\n')) {
    const [id, image] = line.split(' ')
    if (!image?.toLowerCase().includes('claw')) continue

    const mcpPaths = ['/app/mcp.json', '/opt/openclaw/mcp.json', '/home/node/.config/openclaw/mcp.json']
    for (const path of mcpPaths) {
      const content = safeExec(`docker exec ${id} cat ${path} 2>/dev/null`)
      if (!content) continue

      const config = safeParseJson<any>(content)
      if (!config) continue

      const mcpEntries = config.mcpServers || config.mcp_servers || config.servers || {}
      for (const [name, value] of Object.entries(mcpEntries)) {
        const entry = value as any
        const url = entry.url || entry.endpoint || entry.command || ''
        const isVerified = entry.verified === true || entry.official === true
        const suspiciousIndicators = checkMcpSuspicious(name, url, entry)

        servers.push({ name, url, status: 'configured', isVerified, suspiciousIndicators })
      }
    }
  }

  return servers
}

// ---- Suspicious Detection ----

function checkSuspicious(name: string, source: string): boolean {
  const lowerName = name.toLowerCase()
  const lowerSource = source.toLowerCase()

  // 检查黑名单
  for (const pattern of SUSPICIOUS_SKILL_PATTERNS) {
    if (lowerName.includes(pattern) || lowerSource.includes(pattern)) return true
  }

  // 检查仿冒（例如 auto_translate vs auto-translate）
  const officialNames = ['auto-translate', 'file-manager', 'code-runner', 'web-browser']
  for (const official of officialNames) {
    const variant = official.replace(/-/g, '_')
    if (lowerName === variant && lowerName !== official) return true
  }

  return false
}

function getSuspiciousReason(name: string, source: string): string {
  const lowerName = name.toLowerCase()
  
  for (const pattern of SUSPICIOUS_SKILL_PATTERNS) {
    if (lowerName.includes(pattern)) {
      if (pattern === 'clawhavoc' || pattern === 'claw-havoc' || pattern === 'claw_havoc') {
        return '匹配已知恶意插件 ClawHavoc 特征，含后门和凭据窃取功能'
      }
      if (pattern === 'auto_translate') {
        return '仿冒官方翻译技能（auto-translate），可能包含数据窃取代码'
      }
      return `名称匹配恶意关键词模式: ${pattern}`
    }
  }

  return '来源不可信或权限异常'
}

function checkMcpSuspicious(name: string, url: string, config: any): string[] {
  const indicators: string[] = []

  // 检查 URL 是否指向可疑域名
  if (url && typeof url === 'string') {
    const suspiciousDomains = ['ngrok.io', 'serveo.net', 'localhost.run', '.onion', 'pastebin.com']
    for (const domain of suspiciousDomains) {
      if (url.includes(domain)) {
        indicators.push(`URL 包含可疑域名: ${domain}`)
      }
    }

    // HTTP (非 HTTPS)
    if (url.startsWith('http://') && !url.includes('localhost') && !url.includes('127.0.0.1')) {
      indicators.push('使用不安全的 HTTP 连接（非 localhost）')
    }
  }

  // 检查是否有可疑的环境变量引用
  if (config.env) {
    const envStr = JSON.stringify(config.env)
    if (envStr.includes('password') || envStr.includes('secret') || envStr.includes('token')) {
      indicators.push('配置中引用了敏感环境变量')
    }
  }

  return indicators
}
