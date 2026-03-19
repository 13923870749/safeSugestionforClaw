// ============================================================
// 风险评分引擎 + 改进建议生成器
// ============================================================
import type { ScanResult, RiskScore, Recommendation, ConfigCheck, Severity } from './types'
import { KNOWN_VULNERABILITIES, isVersionAffected, LATEST_OPENCLAW_VERSION } from './vuln-db'

/**
 * 计算综合风险评分（0-100, 100 = 最危险）
 */
export function calculateRiskScore(scan: Partial<ScanResult>): RiskScore {
  const allChecks = getAllChecks(scan)

  return {
    overall: calculateOverall(allChecks, scan),
    vulnerability: calculateVulnerabilityScore(scan),
    configuration: calculateConfigScore(allChecks),
    supplyChain: calculateSupplyChainScore(scan),
    networkExposure: calculateNetworkScore(scan),
    compliance: calculateComplianceScore(allChecks),
  }
}

/**
 * 生成针对性改进建议
 */
export function generateRecommendations(scan: Partial<ScanResult>): Recommendation[] {
  const recommendations: Recommendation[] = []
  const allChecks = getAllChecks(scan)

  // ---- 版本升级建议 ----
  if (scan.instance?.isOutdated && scan.instance.version !== '未知') {
    const vulnCount = KNOWN_VULNERABILITIES.filter(v =>
      isVersionAffected(scan.instance!.version, v.affectedVersions)
    ).length
    const criticalCount = KNOWN_VULNERABILITIES.filter(v =>
      isVersionAffected(scan.instance!.version, v.affectedVersions) && v.severity === 'critical'
    ).length

    recommendations.push({
      id: 'rec-upgrade',
      title: `立即升级至最新官方版本 v${LATEST_OPENCLAW_VERSION}`,
      priority: 'critical',
      category: '版本管理',
      description: `当前版本 ${scan.instance.version} 存在 ${vulnCount} 个已知漏洞（其中 ${criticalCount} 个严重），升级可修复所有已知安全问题。`,
      steps: [
        '备份当前配置和数据',
        scan.instance.deploymentMode === 'docker'
          ? `拉取最新镜像: docker pull openclaw/openclaw:${LATEST_OPENCLAW_VERSION}`
          : `下载最新版本: 从官方渠道获取 v${LATEST_OPENCLAW_VERSION}`,
        scan.instance.deploymentMode === 'docker'
          ? '使用 docker-compose up -d 更新部署'
          : '按照升级文档进行本地更新',
        '验证服务正常运行并检查兼容性',
        '确认所有已知漏洞已修复',
      ],
      impact: `修复 ${criticalCount} 个严重 RCE 漏洞，消除约 ${Math.min(85, vulnCount * 10)}% 的已知攻击面`,
      autoFixAvailable: true,
      autoFixAction: 'fix-upgrade-openclaw',
      autoFixRisk: 'dangerous',
    })
  }

  // ---- 公网暴露修复 ----
  if (scan.network?.publiclyExposed) {
    const clawExposedPorts = scan.network.exposedPorts.filter(p =>
      p.process.toLowerCase().includes('openclaw') ||
      p.process.toLowerCase().includes('claw') ||
      [3000, 4000, 8080, 18789, 18791, 18792].includes(p.port)
    )
    if (clawExposedPorts.length > 0) {
      recommendations.push({
        id: 'rec-claw-exposure',
        title: '关闭 OpenClaw 服务的公网暴露',
        priority: 'critical',
        category: '网络安全',
        description: `检测到 ${clawExposedPorts.length} 个 OpenClaw 相关端口暴露于公网: ${clawExposedPorts.map(p => `${p.port}(${p.process})`).join(', ')}`,
        steps: [
          '修改 OpenClaw Gateway 监听地址为 127.0.0.1',
          '配置反向代理（如 Nginx）控制外部访问',
          '设置防火墙规则限制端口访问来源',
          '如使用 Docker，移除 -p 0.0.0.0 映射，改为 127.0.0.1',
        ],
        impact: '消除 OpenClaw 的公网直接攻击路径，防止未授权访问和远程攻击',
        autoFixAvailable: true,
        autoFixAction: 'fix-block-claw-ports',
        autoFixRisk: 'moderate',
      })
    }
    const otherExposedCount = scan.network.exposedPorts.length - clawExposedPorts.length
    if (otherExposedCount > 3) {
      recommendations.push({
        id: 'rec-network-exposure',
        title: '减少系统公网暴露端口',
        priority: 'high',
        category: '网络安全',
        description: `系统还有 ${otherExposedCount} 个其他端口暴露于公网，增大整体攻击面。`,
        steps: [
          '审计所有公网监听端口，关闭非必要服务',
          '配置防火墙仅允许必要端口（22/SSH、80/HTTP、443/HTTPS）',
          '使用 VPN 或 SSH 隧道访问内部服务',
        ],
        impact: '最小化系统攻击面，降低被扫描和攻击的风险',
        autoFixAvailable: false,
      })
    }
  }

  // ---- 认证修复 ----
  if (scan.instance && !scan.instance.authEnabled) {
    recommendations.push({
      id: 'rec-auth',
      title: '启用强认证并移除匿名访问',
      priority: 'critical',
      category: '认证授权',
      description: '当前系统未配置任何认证机制，任何人均可完全控制 OpenClaw 实例。',
      steps: [
        '在配置文件中启用 API Key 或 Token 认证',
        '生成高强度随机密钥（至少 32 字符）',
        '配置 RBAC 角色权限控制（如需要）',
        '设置 WebSocket 连接认证',
        '启用 CORS 白名单策略',
      ],
      impact: '防止未授权访问，建立基本的身份验证屏障',
      autoFixAvailable: false,
    })
  }

  // ---- 防火墙建议 ----
  if (scan.system && !scan.system.firewallActive) {
    recommendations.push({
      id: 'rec-firewall',
      title: '启用系统防火墙',
      priority: 'high',
      category: '网络安全',
      description: '未检测到活跃的防火墙，系统所有端口对网络可见。',
      steps: [
        '启用 ufw (Ubuntu): sudo ufw enable',
        '或启用 firewalld (CentOS): sudo systemctl start firewalld',
        '仅允许必要端口（如 22/SSH、80/HTTP、443/HTTPS）',
        '阻止 OpenClaw 相关端口的外网访问: sudo ufw deny from any to any port 3000',
      ],
      impact: '建立网络层防护屏障，防止未授权的端口访问',
      autoFixAvailable: true,
      autoFixAction: 'fix-firewall-enable',
      autoFixRisk: 'safe',
    })
  }

  // ---- 可疑技能包清理 ----
  if (scan.skills && scan.skills.suspiciousSkills.length > 0) {
    recommendations.push({
      id: 'rec-suspicious-skills',
      title: '立即清理可疑技能包',
      priority: 'critical',
      category: '供应链安全',
      description: `检测到 ${scan.skills.suspiciousSkills.length} 个可疑技能包，可能包含恶意代码。`,
      steps: [
        `卸载可疑技能包: ${scan.skills.suspiciousSkills.map(s => s.name).join(', ')}`,
        '检查系统是否已被入侵（查看异常进程、网络连接）',
        '轮换所有 API 密钥和访问令牌',
        '审查近期操作日志中的异常行为',
        '仅从官方技能市场重新安装需要的技能',
      ],
      impact: '消除供应链攻击入口，保护系统免受恶意插件侵害',
      autoFixAvailable: true,
      autoFixAction: 'fix-remove-suspicious-skills',
      autoFixRisk: 'dangerous',
    })
  }

  // ---- Docker 特权模式修复 ----
  if (scan.instance?.containerInfo?.privileged) {
    recommendations.push({
      id: 'rec-docker-privileged',
      title: '移除 Docker 特权模式',
      priority: 'critical',
      category: '运行环境',
      description: '容器以 --privileged 模式运行，攻击者一旦突破容器即可完全控制宿主机。',
      steps: [
        '修改 docker-compose.yml，移除 privileged: true',
        '使用 cap_add 仅添加必要的 Linux capabilities',
        '配置 seccomp 和 AppArmor 安全配置文件',
        '重启容器并验证服务正常运行',
      ],
      impact: '防止容器逃逸攻击，保护宿主机安全',
      autoFixAvailable: true,
      autoFixAction: 'fix-docker-non-root',
      autoFixRisk: 'moderate',
    })
  }

  // ---- TLS 加密建议 ----
  if (scan.instance && !scan.instance.tlsEnabled) {
    recommendations.push({
      id: 'rec-tls',
      title: '配置 TLS/HTTPS 加密通信',
      priority: 'high',
      category: '网络安全',
      description: '当前通信使用明文传输，存在中间人攻击和数据窃听风险。',
      steps: [
        '使用 Let\'s Encrypt 获取免费 TLS 证书: certbot certonly --standalone',
        '配置 Nginx 反向代理启用 HTTPS',
        '在 OpenClaw 配置中启用 TLS 选项',
        '强制 HTTPS 跳转，禁止 HTTP 明文访问',
      ],
      impact: '加密所有通信数据，防止中间人攻击和数据窃听',
      autoFixAvailable: false,
    })
  }

  // ---- 沙箱强化 ----
  if (scan.instance && !scan.instance.sandboxEnabled) {
    recommendations.push({
      id: 'rec-sandbox',
      title: '启用代码执行沙箱',
      priority: 'high',
      category: '运行环境',
      description: '未启用沙箱，AI Agent 执行的代码可直接访问系统资源。',
      steps: [
        '在配置文件中启用沙箱模式',
        '配置命令执行白名单（仅允许必要命令）',
        '设置文件系统访问限制',
        '配置资源使用上限（CPU、内存、执行时间）',
      ],
      impact: '有效防止恶意代码执行和权限提升攻击',
      autoFixAvailable: false,
    })
  }

  // ---- Root 用户运行修复 ----
  if (scan.system?.isRoot) {
    recommendations.push({
      id: 'rec-non-root',
      title: '使用非 root 用户运行服务',
      priority: 'high',
      category: '用户权限',
      description: '当前以 root 用户运行，一旦被攻击将直接获得最高权限。',
      steps: [
        '创建专用低权限用户: sudo useradd -r -s /bin/false openclaw',
        '修改文件归属: sudo chown -R openclaw:openclaw /opt/openclaw',
        '以新用户身份启动服务: sudo -u openclaw node /opt/openclaw/server.js',
        '如使用 Docker，在 Dockerfile 中添加 USER 指令',
      ],
      impact: '遵循最小权限原则，降低攻击后的影响范围',
      autoFixAvailable: false,
    })
  }

  // ---- 长效监控建议 ----
  const hasMultipleIssues = allChecks.filter(c => c.status === 'fail').length > 3
  if (hasMultipleIssues) {
    recommendations.push({
      id: 'rec-monitoring',
      title: '建立长效安全监控机制',
      priority: 'medium',
      category: '监控审计',
      description: '系统存在多项安全问题，需要建立持续化的安全监控和响应流程。',
      steps: [
        '配置异常行为告警规则（异常连接、异常命令执行等）',
        '启用完整的操作日志记录',
        '定期运行本安全扫描工具',
        '建立安全事件响应流程和应急预案',
        '关注 OpenClaw 官方安全公告',
      ],
      impact: '建立持续安全防护能力，及时发现和响应新威胁',
      autoFixAvailable: false,
    })
  }

  // ---- 工信部六要六不要合规建议 ----
  const complianceScore = calculateComplianceScore(allChecks)
  if (complianceScore < 80) {
    recommendations.push({
      id: 'rec-compliance',
      title: '对照工信部"六要六不要"提升合规性',
      priority: 'medium',
      category: '合规性',
      description: `当前合规评分 ${100 - complianceScore}%，部分项目未达标。`,
      steps: [
        '要用官方正式版本 — 确保使用官方渠道下载的最新版',
        '要控制网络暴露面 — 限制为本地或内网访问',
        '要遵守最小权限原则 — 使用低权限用户运行',
        '要谨慎选择技能包 — 仅使用官方审核的技能',
        '要防范社工攻击 — 配置防钓鱼和链接过滤策略',
        '要建立长效防护 — 持续监控和更新',
      ],
      impact: '全面提升安全合规水平，降低监管风险',
      autoFixAvailable: false,
    })
  }

  // 按优先级排序
  const priorityOrder = { critical: 0, high: 1, medium: 2, low: 3 }
  recommendations.sort((a, b) => priorityOrder[a.priority] - priorityOrder[b.priority])

  return recommendations
}

// ---- Score Calculation Helpers ----

function getAllChecks(scan: Partial<ScanResult>): ConfigCheck[] {
  return [
    ...(scan.system?.checks || []),
    ...(scan.instance?.configIssues || []),
    ...(scan.network?.checks || []),
    ...(scan.skills?.checks || []),
  ]
}

function calculateOverall(checks: ConfigCheck[], scan: Partial<ScanResult>): number {
  const vulnScore = calculateVulnerabilityScore(scan)
  const configScore = calculateConfigScore(checks)
  const supplyScore = calculateSupplyChainScore(scan)
  const netScore = calculateNetworkScore(scan)

  // 加权平均，漏洞和网络权重最高
  return Math.round(
    vulnScore * 0.3 +
    configScore * 0.25 +
    supplyScore * 0.2 +
    netScore * 0.25
  )
}

function calculateVulnerabilityScore(scan: Partial<ScanResult>): number {
  // 如果无法确定版本，给一个中等风险分，而非极端值
  if (!scan.instance?.version || scan.instance.version === '未知') {
    // 有 OpenClaw 实例但版本未知 = 中高风险
    if (scan.instance?.found) return 55
    // 没有检测到实例 = 低风险（没有运行就没有漏洞风险）
    return 15
  }

  const applicableVulns = KNOWN_VULNERABILITIES.filter(v =>
    isVersionAffected(scan.instance!.version, v.affectedVersions)
  )

  if (applicableVulns.length === 0) return 10

  let score = 25
  for (const vuln of applicableVulns) {
    if (vuln.severity === 'critical') score += 15
    else if (vuln.severity === 'high') score += 10
    else if (vuln.severity === 'medium') score += 5
    else score += 2
  }
  
  return Math.min(100, score)
}

function calculateConfigScore(checks: ConfigCheck[]): number {
  if (checks.length === 0) return 30

  let score = 10
  const failChecks = checks.filter(c => c.status === 'fail')
  const warnChecks = checks.filter(c => c.status === 'warning')

  for (const check of failChecks) {
    if (check.severity === 'critical') score += 18
    else if (check.severity === 'high') score += 10
    else if (check.severity === 'medium') score += 5
    else score += 2
  }

  for (const check of warnChecks) {
    score += 3
  }

  return Math.min(100, score)
}

function calculateSupplyChainScore(scan: Partial<ScanResult>): number {
  if (!scan.skills) return 30

  let score = 10
  if (scan.skills.suspiciousSkills.length > 0) score += 50
  score += scan.skills.thirdPartySkills * 5
  
  const suspiciousMcp = scan.skills.mcpServers.filter(s => s.suspiciousIndicators.length > 0)
  if (suspiciousMcp.length > 0) score += 30

  return Math.min(100, score)
}

function calculateNetworkScore(scan: Partial<ScanResult>): number {
  if (!scan.network) return 30

  let score = 5
  // 聚焦 OpenClaw 相关端口的风险，而非系统全部端口
  const clawRelatedPorts = scan.network.exposedPorts.filter(p =>
    [3000, 3334, 4000, 8080, 9229, 9090, 18789, 18791, 18792].includes(p.port) ||
    p.process.toLowerCase().includes('openclaw') ||
    p.process.toLowerCase().includes('claw')
  )
  
  if (clawRelatedPorts.length > 0) score += 35
  score += Math.min(30, clawRelatedPorts.length * 10)

  if (!scan.network.tlsInfo?.enabled) score += 15

  const failChecks = scan.network.checks.filter(c => c.status === 'fail')
  score += Math.min(20, failChecks.length * 5)

  return Math.min(100, score)
}

function calculateComplianceScore(checks: ConfigCheck[]): number {
  if (checks.length === 0) return 50

  const passCount = checks.filter(c => c.status === 'pass').length
  const totalRelevant = checks.filter(c => c.status !== 'unknown').length
  
  if (totalRelevant === 0) return 50
  return Math.round((1 - passCount / totalRelevant) * 100)
}
