// ============================================================
// OpenClaw 实例扫描器 - 检测 Docker/本地部署的 OpenClaw
// ============================================================
import { safeExec, safeReadFile, fileExists, safeParseJson, compareVersions } from './exec-utils'
import { OPENCLAW_PATHS, LATEST_OPENCLAW_VERSION, KNOWN_VULNERABILITIES, isVersionAffected } from './vuln-db'
import type { InstanceScanResult, DockerContainerInfo, ProcessInfo, ConfigCheck } from './types'

/** 检查字符串是否为有效的 semver 格式（支持日期版本号如 2026.3.13） */
function isSemver(str: string): boolean {
  // 支持 x.y.z 或 yyyy.m.d 格式
  return /^\d+\.\d+\.\d+/.test(str.replace(/^v/, ''))
}

export async function scanInstance(): Promise<InstanceScanResult> {
  const configIssues: ConfigCheck[] = []

  // ---- 1. 检测 Docker 容器中的 OpenClaw ----
  const containerInfo = detectDockerInstance()

  // ---- 2. 检测本地进程中的 OpenClaw（包括 gateway） ----
  const processInfo = detectLocalProcess()

  const found = containerInfo !== null || processInfo !== null
  const deploymentMode = containerInfo ? 'docker' as const : processInfo ? 'local' as const : 'unknown' as const

  // ---- 3. 获取版本信息 ----
  let version = ''
  if (containerInfo) {
    // 从 Docker 镜像标签提取版本（必须是 semver 格式）
    const imageTag = containerInfo.image.split(':')[1] || ''
    if (isSemver(imageTag)) {
      version = imageTag.replace(/^v/, '')
    }
    if (!version) {
      version = extractVersionFromContainer(containerInfo.containerId)
    }
  }
  if (!version && processInfo) {
    version = extractVersionFromProcess(processInfo)
  }
  // 尝试从 openclaw-gateway 进程获取版本
  if (!version) {
    version = extractVersionFromGateway()
  }
  if (!version) {
    version = extractVersionFromConfig()
  }
  // 尝试从 systemd 服务文件获取版本
  if (!version) {
    version = extractVersionFromSystemd()
  }
  // 尝试从 npm 全局安装路径获取版本
  if (!version) {
    version = extractVersionFromNpmGlobal()
  }
  // 最终验证：确保版本号格式合法
  if (version && !isSemver(version)) {
    version = ''
  }

  const isOutdated = version ? compareVersions(version, LATEST_OPENCLAW_VERSION) < 0 : false

  // ---- 4. 查找配置文件 ----
  const configFile = findConfigFile()

  // ---- 5. 解析配置分析安全项 ----
  const configAnalysis = analyzeConfig(configFile)

  // ---- 6. 版本检查 ----
  if (version) {
    const applicableVulns = KNOWN_VULNERABILITIES.filter(v => isVersionAffected(version, v.affectedVersions))
    configIssues.push({
      id: 'inst-version',
      name: '版本安全检查',
      description: '检查当前版本是否存在已知漏洞',
      category: '版本管理',
      status: isOutdated ? 'fail' : 'pass',
      severity: isOutdated && applicableVulns.some(v => v.severity === 'critical') ? 'critical' : isOutdated ? 'high' : 'info',
      details: isOutdated
        ? `当前版本 ${version} 已过期（最新: ${LATEST_OPENCLAW_VERSION}），存在 ${applicableVulns.length} 个已知漏洞`
        : `版本 ${version} 为最新或接近最新`,
      recommendation: isOutdated
        ? `立即升级至 ${LATEST_OPENCLAW_VERSION}，修复多个严重安全漏洞。`
        : '版本已为最新，继续关注安全更新。',
    })
  } else {
    configIssues.push({
      id: 'inst-version',
      name: '版本安全检查',
      description: '检查当前版本是否存在已知漏洞',
      category: '版本管理',
      status: found ? 'warning' : 'unknown',
      severity: found ? 'medium' : 'low',
      details: found ? '检测到 OpenClaw 实例但无法确定版本号，请手动验证版本安全性' : '未检测到运行中的 OpenClaw 实例',
      recommendation: found ? '请确认使用的是官方最新版本，建议通过 openclaw --version 手动确认。' : '未检测到运行中的 OpenClaw 实例。',
    })
  }

  // ---- 7. Docker 容器安全检查 ----
  if (containerInfo) {
    // 特权模式
    configIssues.push({
      id: 'inst-docker-privileged',
      name: 'Docker 特权模式检查',
      description: '检查容器是否以特权模式运行',
      category: '运行环境',
      status: containerInfo.privileged ? 'fail' : 'pass',
      severity: containerInfo.privileged ? 'critical' : 'info',
      details: containerInfo.privileged
        ? '容器以特权模式运行（--privileged），攻击者可完全控制宿主机'
        : '容器非特权模式运行',
      recommendation: containerInfo.privileged
        ? '立即移除 --privileged 标志，使用 --cap-add 仅添加必要的 Linux capabilities。'
        : '当前配置安全。',
    })

    // 网络模式
    configIssues.push({
      id: 'inst-docker-network',
      name: 'Docker 网络模式检查',
      description: '检查容器的网络隔离模式',
      category: '网络安全',
      status: containerInfo.networkMode === 'host' ? 'fail' : 'pass',
      severity: containerInfo.networkMode === 'host' ? 'high' : 'info',
      details: containerInfo.networkMode === 'host'
        ? '容器使用 host 网络模式，无网络隔离'
        : `容器网络模式: ${containerInfo.networkMode}`,
      recommendation: containerInfo.networkMode === 'host'
        ? '使用 bridge 网络模式并通过 -p 仅映射必要端口。'
        : '当前网络隔离配置正确。',
    })

    // 运行用户
    configIssues.push({
      id: 'inst-docker-user',
      name: 'Docker 运行用户检查',
      description: '检查容器内进程是否以 root 运行',
      category: '用户权限',
      status: containerInfo.runningAs === 'root' || containerInfo.runningAs === '0' ? 'warning' : 'pass',
      severity: containerInfo.runningAs === 'root' || containerInfo.runningAs === '0' ? 'medium' : 'info',
      details: containerInfo.runningAs === 'root' || containerInfo.runningAs === '0'
        ? '容器内进程以 root 用户运行'
        : `容器内进程以用户 ${containerInfo.runningAs} 运行`,
      recommendation: containerInfo.runningAs === 'root' || containerInfo.runningAs === '0'
        ? '在 Dockerfile 中使用 USER 指令指定非 root 用户运行。'
        : '容器内用户权限配置正确。',
    })
  }

  // ---- 8. OpenClaw Gateway 进程检查 ----
  if (processInfo) {
    // 检查 gateway 监听地址
    const publicListens = processInfo.listenAddresses.filter(a => {
      const addr = a.split(':').slice(0, -1).join(':')
      return addr === '0.0.0.0' || addr === '::' || addr === '*' || addr === '[::]'
    })
    if (publicListens.length > 0) {
      configIssues.push({
        id: 'inst-gateway-public',
        name: 'Gateway 公网监听检查',
        description: '检查 OpenClaw Gateway 是否监听在公网地址',
        category: '网络安全',
        status: 'fail',
        severity: 'critical',
        details: `OpenClaw Gateway 监听在公网地址: ${publicListens.join(', ')}，任何人可访问`,
        recommendation: '立即修改 Gateway 监听地址为 127.0.0.1，仅允许本地访问，使用反向代理控制外部访问。',
      })
    }

    // 检查 gateway 进程运行用户
    if (processInfo.user === 'root') {
      configIssues.push({
        id: 'inst-gateway-root',
        name: 'Gateway 运行权限检查',
        description: '检查 OpenClaw Gateway 是否以 root 运行',
        category: '用户权限',
        status: 'fail',
        severity: 'high',
        details: 'OpenClaw Gateway 以 root 用户运行',
        recommendation: '创建专用低权限用户运行 OpenClaw Gateway。',
      })
    }
  }

  // 合并配置分析的检查项
  configIssues.push(...configAnalysis.checks)

  return {
    found,
    deploymentMode: found ? (containerInfo && processInfo ? 'docker' : deploymentMode) : 'unknown',
    version: version || '未知',
    latestVersion: LATEST_OPENCLAW_VERSION,
    isOutdated,
    containerInfo,
    processInfo,
    configFile: configFile || '未找到',
    configIssues,
    authEnabled: configAnalysis.authEnabled,
    authType: configAnalysis.authType,
    tlsEnabled: configAnalysis.tlsEnabled,
    sandboxEnabled: configAnalysis.sandboxEnabled,
  }
}

// ---- Docker Instance Detection ----

function detectDockerInstance(): DockerContainerInfo | null {
  const containers = safeExec('docker ps --format "{{.ID}}|||{{.Names}}|||{{.Image}}|||{{.Status}}|||{{.Ports}}" 2>/dev/null')
  if (!containers || containers.startsWith('ERROR')) return null

  for (const line of containers.split('\n')) {
    const parts = line.split('|||')
    if (parts.length < 5) continue
    const [id, name, image, status, ports] = parts

    // 精确匹配 openclaw 相关镜像或容器名
    const lowerImage = image.toLowerCase()
    const lowerName = name.toLowerCase()
    if (lowerImage.includes('openclaw') || lowerName.includes('openclaw')) {
      
      // 获取详细信息
      const inspect = safeExec(`docker inspect ${id} 2>/dev/null`)
      const inspectData = safeParseJson<any[]>(inspect)

      let privileged = false
      let networkMode = 'bridge'
      let restartPolicy = 'no'
      let mounts: string[] = []
      let createdAt = ''
      let runningAs = ''

      if (inspectData && inspectData[0]) {
        const c = inspectData[0]
        privileged = c.HostConfig?.Privileged || false
        networkMode = c.HostConfig?.NetworkMode || 'bridge'
        restartPolicy = c.HostConfig?.RestartPolicy?.Name || 'no'
        mounts = (c.Mounts || []).map((m: any) => `${m.Source}:${m.Destination}:${m.Mode || 'rw'}`)
        createdAt = c.Created || ''
        runningAs = safeExec(`docker exec ${id} whoami 2>/dev/null`) || c.Config?.User || 'unknown'
      }

      return {
        containerId: id,
        containerName: name,
        image,
        status,
        ports: ports ? ports.split(',').map(p => p.trim()) : [],
        mounts,
        privileged,
        networkMode,
        restartPolicy,
        createdAt,
        runningAs,
      }
    }
  }

  return null
}

// ---- Local Process Detection ----

function detectLocalProcess(): ProcessInfo | null {
  // 搜索 openclaw 相关进程（gateway、server 等），排除扫描器自身
  const processes = safeExec('ps aux 2>/dev/null | grep -iE "openclaw|open-claw" | grep -v grep | grep -v "safeSugestionforClaw" | grep -v "next-server"')
  if (!processes) return null

  const lines = processes.split('\n').filter(l => l.trim())
  if (lines.length === 0) return null

  // 优先选择 gateway 进程
  const gatewayLine = lines.find(l => l.toLowerCase().includes('gateway') || l.toLowerCase().includes('gatewa')) || lines[0]

  const parts = gatewayLine.split(/\s+/)
  if (parts.length < 11) return null

  const pid = parseInt(parts[1])
  const user = parts[0]
  const cpuUsage = parts[2] + '%'
  const memoryUsage = parts[3] + '%'
  const command = parts.slice(10).join(' ')

  // 获取工作目录
  const cwd = safeExec(`readlink /proc/${pid}/cwd 2>/dev/null`) || ''

  // 获取监听地址
  const listenAddresses = getListenAddresses(pid)

  // 获取打开文件数
  const openFilesStr = safeExec(`ls /proc/${pid}/fd 2>/dev/null | wc -l`)
  const openFiles = parseInt(openFilesStr) || 0

  // 获取启动时间
  const startTime = safeExec(`ps -o lstart= -p ${pid} 2>/dev/null`)

  return {
    pid, user, command, cwd,
    listenAddresses, openFiles,
    memoryUsage, cpuUsage,
    startTime,
  }
}

function getListenAddresses(pid: number): string[] {
  const output = safeExec(`ss -tlnp 2>/dev/null | grep "pid=${pid}" | awk '{print $4}'`)
  if (!output) return []
  return output.split('\n').filter(Boolean)
}

// ---- Version Extraction ----

function extractVersionFromContainer(containerId: string): string {
  // 尝试读取容器中的 package.json
  const version = safeExec(`docker exec ${containerId} cat /app/package.json 2>/dev/null | grep '"version"'`)
  const match = version.match(/"version"\s*:\s*"([^"]+)"/)
  if (match && isSemver(match[1])) return match[1]
  
  // 尝试 --version 命令
  const cmdVersion = safeExec(`docker exec ${containerId} openclaw --version 2>/dev/null`)
  const cmdMatch = cmdVersion.match(/(\d+\.\d+\.\d+)/)
  if (cmdMatch) return cmdMatch[1]

  return ''
}

function extractVersionFromProcess(processInfo: ProcessInfo): string {
  if (processInfo.cwd) {
    const pkgJson = safeReadFile(`${processInfo.cwd}/package.json`)
    if (pkgJson) {
      const match = pkgJson.match(/"version"\s*:\s*"([^"]+)"/)
      if (match && isSemver(match[1])) return match[1]
    }
  }

  // 尝试 --version 参数（只对 openclaw 相关命令，避免误读 node 等运行时版本）
  const cmd = processInfo.command.split(/\s+/)[0]
  if (cmd && cmd.toLowerCase().includes('openclaw')) {
    const versionOutput = safeExec(`${cmd} --version 2>/dev/null`)
    const match = versionOutput.match(/(\d+\.\d+\.\d+)/)
    if (match) return match[1]
  }

  return ''
}

function extractVersionFromGateway(): string {
  // 尝试查找 openclaw-gateway 进程并获取版本
  const gatewayPid = safeExec('pgrep -f "openclaw-gatewa" 2>/dev/null | head -1')
  if (!gatewayPid) return ''

  const pid = parseInt(gatewayPid)
  if (isNaN(pid)) return ''

  // 尝试从进程的可执行文件获取版本
  // 注意：只尝试明确的 openclaw 相关可执行文件，避免误读 node/python 等运行时版本
  const exe = safeExec(`readlink /proc/${pid}/exe 2>/dev/null`)
  if (exe) {
    const lowerExe = exe.toLowerCase()
    // 只有当可执行文件本身包含 openclaw 时才尝试 --version
    if (lowerExe.includes('openclaw')) {
      const versionOutput = safeExec(`${exe} --version 2>/dev/null || ${exe} version 2>/dev/null`)
      const match = versionOutput.match(/(\d+\.\d+\.\d+)/)
      if (match) return match[1]
    }
  }

  // 尝试从 cwd 中查找版本信息
  const cwd = safeExec(`readlink /proc/${pid}/cwd 2>/dev/null`)
  if (cwd) {
    const pkgJson = safeReadFile(`${cwd}/package.json`)
    if (pkgJson) {
      const match = pkgJson.match(/"version"\s*:\s*"([^"]+)"/)
      if (match && isSemver(match[1])) return match[1]
    }
  }

  return ''
}

function extractVersionFromConfig(): string {
  for (const path of OPENCLAW_PATHS.configFiles) {
    const content = safeReadFile(path)
    if (content) {
      const json = safeParseJson<any>(content)
      if (json?.version && isSemver(json.version)) return json.version
      const match = content.match(/OPENCLAW_VERSION=["']?(\d+\.\d+\.\d+[^"'\n]*)/)
      if (match) return match[1]
    }
  }
  return ''
}

function extractVersionFromSystemd(): string {
  // 查找 openclaw 相关的 systemd 服务
  const serviceFiles = [
    '/etc/systemd/system/openclaw-gateway.service',
    '/etc/systemd/system/openclaw.service',
    '/lib/systemd/system/openclaw-gateway.service',
    '/lib/systemd/system/openclaw.service',
  ]
  
  for (const serviceFile of serviceFiles) {
    const content = safeReadFile(serviceFile)
    if (!content) continue
    
    // 从 ExecStart 提取安装路径
    const execMatch = content.match(/ExecStart\s*=\s*(.+)/)
    if (execMatch) {
      const execLine = execMatch[1]
      // 提取路径，如 /usr/bin/node /path/to/openclaw/...
      const pathMatch = execLine.match(/([^\s]+\/openclaw[^\s]*)/)
      if (pathMatch) {
        // 从路径提取 package.json 所在目录
        const installPath = pathMatch[1]
        // 处理 /path/to/openclaw/openclaw.mjs 或 /path/to/openclaw/dist/...
        const dirMatch = installPath.match(/(.+\/openclaw)[\/\s]/)
        if (dirMatch) {
          const pkgJson = safeReadFile(`${dirMatch[1]}/package.json`)
          if (pkgJson) {
            const match = pkgJson.match(/"version"\s*:\s*"([^"]+)"/)
            if (match && isSemver(match[1])) return match[1]
          }
        }
      }
    }
  }
  return ''
}

function extractVersionFromNpmGlobal(): string {
  // 获取 npm 全局安装路径
  const npmRoot = safeExec('npm root -g 2>/dev/null')
  if (npmRoot && !npmRoot.startsWith('ERROR')) {
    const pkgJson = safeReadFile(`${npmRoot}/openclaw/package.json`)
    if (pkgJson) {
      const match = pkgJson.match(/"version"\s*:\s*"([^"]+)"/)
      if (match && isSemver(match[1])) return match[1]
    }
  }
  
  // 尝试常见路径
  const commonPaths = [
    `${process.env.HOME}/.npm-global/lib/node_modules/openclaw/package.json`,
    `${process.env.HOME}/.npm/lib/node_modules/openclaw/package.json`,
    `/usr/local/lib/node_modules/openclaw/package.json`,
    `/usr/lib/node_modules/openclaw/package.json`,
  ]
  
  for (const path of commonPaths) {
    const content = safeReadFile(path)
    if (content) {
      const match = content.match(/"version"\s*:\s*"([^"]+)"/)
      if (match && isSemver(match[1])) return match[1]
    }
  }
  
  return ''
}

// ---- Config File Discovery & Analysis ----

function findConfigFile(): string | null {
  for (const path of OPENCLAW_PATHS.configFiles) {
    if (fileExists(path)) return path
  }

  // 尝试从 Docker 容器中查找
  const containers = safeExec('docker ps --format "{{.ID}} {{.Image}}" 2>/dev/null')
  if (containers) {
    for (const line of containers.split('\n')) {
      const [id, image] = line.split(' ')
      if (image?.toLowerCase().includes('openclaw')) {
        const configPath = safeExec(`docker exec ${id} find /app -name "config.json" -o -name "config.yaml" -o -name ".env" 2>/dev/null | head -1`)
        if (configPath) return `[container:${id}] ${configPath}`
      }
    }
  }

  return null
}

function analyzeConfig(configFile: string | null): {
  checks: ConfigCheck[]
  authEnabled: boolean
  authType: string
  tlsEnabled: boolean
  sandboxEnabled: boolean
} {
  const checks: ConfigCheck[] = []
  let authEnabled = false
  let authType = '无'
  let tlsEnabled = false
  let sandboxEnabled = false

  if (!configFile) {
    checks.push({
      id: 'conf-not-found',
      name: '配置文件检测',
      description: '查找 OpenClaw 配置文件',
      category: '配置管理',
      status: 'warning',
      severity: 'medium',
      details: '未找到 OpenClaw 配置文件，无法进行详细配置分析',
      recommendation: '请确认 OpenClaw 配置文件路径，或在扫描时指定配置目录。',
    })
    return { checks, authEnabled, authType, tlsEnabled, sandboxEnabled }
  }

  // 读取配置内容
  let content: string | null = null
  if (configFile.startsWith('[container:')) {
    const match = configFile.match(/\[container:(\w+)\]\s*(.+)/)
    if (match) {
      content = safeExec(`docker exec ${match[1]} cat ${match[2]} 2>/dev/null`)
    }
  } else {
    content = safeReadFile(configFile)
  }

  if (!content) {
    checks.push({
      id: 'conf-unreadable',
      name: '配置文件读取',
      description: '读取 OpenClaw 配置文件内容',
      category: '配置管理',
      status: 'warning',
      severity: 'low',
      details: `配置文件 ${configFile} 存在但无法读取`,
      recommendation: '检查文件权限，确保扫描工具有读取权限。',
    })
    return { checks, authEnabled, authType, tlsEnabled, sandboxEnabled }
  }

  const config = safeParseJson<any>(content) || {}
  const lowerContent = content.toLowerCase()

  // ---- 认证检查 ----
  authEnabled = !!(config.auth?.enabled || config.authentication?.enabled ||
    lowerContent.includes('"auth"') && !lowerContent.includes('"enabled": false') &&
    !lowerContent.includes('"enabled":false'))
  
  if (config.auth?.type) authType = config.auth.type
  else if (config.authentication?.type) authType = config.authentication.type
  else if (lowerContent.includes('api_key') || lowerContent.includes('apikey')) authType = 'API Key'
  else if (lowerContent.includes('oauth')) authType = 'OAuth'
  else if (lowerContent.includes('jwt')) authType = 'JWT'

  checks.push({
    id: 'conf-auth',
    name: '认证机制配置',
    description: '检查是否启用了访问认证',
    category: '认证授权',
    status: authEnabled ? 'pass' : 'fail',
    severity: authEnabled ? 'info' : 'critical',
    details: authEnabled
      ? `认证已启用，类型: ${authType}`
      : '未检测到认证配置，任何人均可访问系统',
    recommendation: authEnabled
      ? '建议定期轮换认证凭据。'
      : '立即启用认证机制，配置 API Key 或 OAuth2 认证以防止未授权访问。',
  })

  // ---- TLS/HTTPS 检查 ----
  tlsEnabled = !!(config.tls?.enabled || config.ssl?.enabled || config.https?.enabled ||
    lowerContent.includes('"tls"') || lowerContent.includes('cert'))

  checks.push({
    id: 'conf-tls',
    name: 'TLS/HTTPS 加密',
    description: '检查通信是否使用 TLS 加密',
    category: '网络安全',
    status: tlsEnabled ? 'pass' : 'warning',
    severity: tlsEnabled ? 'info' : 'medium',
    details: tlsEnabled ? 'TLS 加密已配置' : '未检测到 TLS 配置，通信可能使用明文',
    recommendation: tlsEnabled
      ? '确保 TLS 证书有效且使用 TLS 1.2 以上版本。'
      : '配置 TLS 证书以加密所有通信，或使用反向代理（如 Nginx）提供 HTTPS。',
  })

  // ---- 沙箱配置 ----
  sandboxEnabled = !!(config.sandbox?.enabled || config.execution?.sandbox ||
    lowerContent.includes('sandbox') && !lowerContent.includes('"enabled": false'))

  checks.push({
    id: 'conf-sandbox',
    name: '沙箱执行环境',
    description: '检查代码执行沙箱是否启用',
    category: '运行环境',
    status: sandboxEnabled ? 'pass' : 'warning',
    severity: sandboxEnabled ? 'info' : 'high',
    details: sandboxEnabled ? '沙箱执行环境已启用' : '未检测到沙箱配置',
    recommendation: sandboxEnabled
      ? '建议配置命令执行白名单限制可执行的命令。'
      : '启用沙箱执行环境以隔离代码运行，防止恶意代码逃逸和权限提升。',
  })

  // ---- 监听地址检查 ----
  const host = config.host || config.server?.host || config.listen?.host || ''
  const isWildcard = host === '0.0.0.0' || host === '' || host === '::'

  checks.push({
    id: 'conf-listen-addr',
    name: '监听地址配置',
    description: '检查服务监听地址是否安全',
    category: '网络安全',
    status: isWildcard ? 'fail' : 'pass',
    severity: isWildcard ? 'high' : 'info',
    details: isWildcard
      ? `服务监听在 ${host || '0.0.0.0'}（所有网络接口），可能被公网访问`
      : `服务监听在 ${host}`,
    recommendation: isWildcard
      ? '将监听地址修改为 127.0.0.1（仅本机）或内网 IP，避免公网暴露。'
      : '当前监听配置安全。',
  })

  // ---- 日志配置 ----
  const loggingEnabled = !!(config.logging?.enabled || config.log?.enabled ||
    lowerContent.includes('"logging"') || lowerContent.includes('"log"'))

  checks.push({
    id: 'conf-logging',
    name: '日志审计配置',
    description: '检查是否启用了操作日志记录',
    category: '监控审计',
    status: loggingEnabled ? 'pass' : 'warning',
    severity: loggingEnabled ? 'info' : 'medium',
    details: loggingEnabled ? '日志记录已配置' : '未检测到日志记录配置',
    recommendation: loggingEnabled
      ? '确保日志中不记录敏感信息（API Key、密码等），定期归档和审查日志。'
      : '启用日志记录功能以记录所有操作，便于安全审计和事件追溯。',
  })

  // ---- 敏感信息检查（.env 文件中的明文密钥）----
  const envFile = OPENCLAW_PATHS.configFiles.find(p => p.endsWith('.env') && fileExists(p))
  if (envFile) {
    const envContent = safeReadFile(envFile) || ''
    const hasPlainTextSecrets = /(?:API_KEY|SECRET|PASSWORD|TOKEN)\s*=\s*[^\s]+/i.test(envContent)
    const envPerms = safeExec(`stat -c '%a' "${envFile}" 2>/dev/null || stat -f '%Lp' "${envFile}" 2>/dev/null`)
    const isWorldReadable = envPerms ? parseInt(envPerms.slice(-1)) >= 4 : false

    if (hasPlainTextSecrets) {
      checks.push({
        id: 'conf-env-secrets',
        name: '.env 文件敏感信息',
        description: '检查 .env 文件中的明文敏感信息',
        category: '凭据安全',
        status: 'warning',
        severity: 'high',
        details: `.env 文件（${envFile}）包含明文敏感信息`,
        recommendation: '使用环境变量管理工具（如 Vault）管理敏感信息，确保 .env 文件权限为 600 且已加入 .gitignore。',
      })
    }

    if (isWorldReadable) {
      checks.push({
        id: 'conf-env-perms',
        name: '.env 文件权限',
        description: '检查 .env 文件的访问权限',
        category: '凭据安全',
        status: 'fail',
        severity: 'high',
        details: `.env 文件权限过于宽松（${envPerms}），其他用户可读取`,
        recommendation: `修改文件权限: chmod 600 ${envFile}`,
      })
    }
  }

  return { checks, authEnabled, authType, tlsEnabled, sandboxEnabled }
}
