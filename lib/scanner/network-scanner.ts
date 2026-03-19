// ============================================================
// 网络暴露面扫描器 - 端口扫描、TLS 检测、公网暴露检查
// ============================================================
import { safeExec, safeExecAsync } from './exec-utils'
import { DANGEROUS_PORTS } from './vuln-db'
import type { NetworkScanResult, PortInfo, TlsInfo, ConfigCheck } from './types'

export async function scanNetwork(): Promise<NetworkScanResult> {
  const checks: ConfigCheck[] = []

  // ---- 1. 获取所有监听端口 ----
  const listeningPorts = await getListeningPorts()

  // ---- 2. 检测公网暴露 ----
  const publicIps = getPublicInterfaces()
  const exposedPorts = listeningPorts.filter(p => p.isPublic)
  const publiclyExposed = exposedPorts.length > 0

  // ---- 3. TLS 检测 ----
  let tlsInfo: TlsInfo | null = null
  // 对可能的 OpenClaw HTTPS 端口检查 TLS
  const clawPorts = listeningPorts.filter(p =>
    [3000, 8080, 443, 8443].includes(p.port)
  )
  if (clawPorts.length > 0) {
    tlsInfo = await checkTls('localhost', clawPorts[0].port)
  }

  // ====== 安全检查项 ======

  // 公网暴露
  checks.push({
    id: 'net-public-exposure',
    name: '公网暴露面检查',
    description: '检测是否有服务端口暴露到公网',
    category: '网络安全',
    status: publiclyExposed ? 'fail' : 'pass',
    severity: publiclyExposed ? 'critical' : 'info',
    details: publiclyExposed
      ? `检测到 ${exposedPorts.length} 个端口暴露于公网: ${exposedPorts.map(p => `${p.port}(${p.service})`).join(', ')}`
      : '未检测到公网暴露的服务端口',
    recommendation: publiclyExposed
      ? '立即将服务监听地址改为 127.0.0.1，使用反向代理和防火墙控制访问。'
      : '当前网络配置安全，继续保持。',
  })

  // 危险端口检测（按端口号去重，公网可达优先）
  const dangerousPortsRaw = listeningPorts.filter(p =>
    DANGEROUS_PORTS.some(d => d.port === p.port)
  )
  // 同一端口可能有多条记录（0.0.0.0 和 :: 各一条），取公网可达优先
  const dangerousPortsMap = new Map<number, typeof listeningPorts[0]>()
  for (const dp of dangerousPortsRaw) {
    const existing = dangerousPortsMap.get(dp.port)
    if (!existing || (!existing.isPublic && dp.isPublic)) {
      dangerousPortsMap.set(dp.port, dp)
    }
  }
  const dangerousPorts = Array.from(dangerousPortsMap.values())
  if (dangerousPorts.length > 0) {
    for (const dp of dangerousPorts) {
      const knownPort = DANGEROUS_PORTS.find(d => d.port === dp.port)!
      const isCritical = [9229].includes(dp.port) // 调试端口特别危险
      checks.push({
        id: `net-dangerous-port-${dp.port}`,
        name: `危险端口 ${dp.port} (${knownPort.service})`,
        description: knownPort.risk,
        category: '端口安全',
        status: dp.isPublic ? 'fail' : 'warning',
        severity: dp.isPublic ? (isCritical ? 'critical' : 'high') : 'medium',
        details: dp.isPublic
          ? `端口 ${dp.port} (${knownPort.service}) 监听在公网地址 ${dp.address}`
          : `端口 ${dp.port} (${knownPort.service}) 监听在 ${dp.address}`,
        recommendation: dp.isPublic
          ? `立即关闭端口 ${dp.port} 的公网访问，或配置防火墙规则限制访问来源。`
          : `建议评估端口 ${dp.port} 是否必须开放，非必要应关闭。`,
      })
    }
  }

  // 非必要端口数量
  const essentialPorts = [80, 443, 22] // 常见必要端口
  const unnecessaryPorts = listeningPorts.filter(p =>
    !essentialPorts.includes(p.port) && p.isPublic
  )
  if (unnecessaryPorts.length > 3) {
    checks.push({
      id: 'net-too-many-ports',
      name: '开放端口过多',
      description: '公网开放端口数量检查',
      category: '端口安全',
      status: 'warning',
      severity: 'medium',
      details: `公网可达端口数量较多（${unnecessaryPorts.length} 个），增大攻击面`,
      recommendation: '遵循最小化原则，仅开放业务必需端口，关闭所有非必要的服务端口。',
    })
  }

  // TLS 检查
  if (tlsInfo) {
    checks.push({
      id: 'net-tls',
      name: 'TLS 加密状态',
      description: '检查 Web 服务是否启用 TLS 加密',
      category: '加密通信',
      status: tlsInfo.enabled ? 'pass' : 'fail',
      severity: tlsInfo.enabled ? 'info' : 'high',
      details: tlsInfo.enabled
        ? `TLS ${tlsInfo.version} 已启用${tlsInfo.isSelfsigned ? '（自签名证书）' : ''}，证书到期: ${tlsInfo.certExpiry}`
        : '未启用 TLS 加密，通信以明文传输',
      recommendation: tlsInfo.enabled
        ? (tlsInfo.isSelfsigned ? '建议使用 Let\'s Encrypt 等 CA 签发的正式证书替换自签名证书。' : '当前 TLS 配置正常。')
        : '配置 TLS/HTTPS 以加密所有通信。可使用 Let\'s Encrypt 免费获取证书。',
    })

    if (tlsInfo.enabled && tlsInfo.isExpired) {
      checks.push({
        id: 'net-tls-expired',
        name: 'TLS 证书过期',
        description: '检查 TLS 证书有效期',
        category: '加密通信',
        status: 'fail',
        severity: 'high',
        details: `TLS 证书已过期（到期时间: ${tlsInfo.certExpiry}）`,
        recommendation: '立即更新 TLS 证书。',
      })
    }
  }

  return {
    listeningPorts,
    publiclyExposed,
    exposedPorts,
    tlsInfo,
    checks,
  }
}

// ---- Listening Ports ----

async function getListeningPorts(): Promise<PortInfo[]> {
  const ports: PortInfo[] = []
  const seenPorts = new Set<string>() // 去重

  // 方法1: 使用 ss 命令（最准确）
  const ssOutput = safeExec('ss -tlnp 2>/dev/null')
  if (ssOutput && !ssOutput.startsWith('ERROR')) {
    const lines = ssOutput.split('\n').slice(1) // skip header
    for (const line of lines) {
      const parsed = parseSsLine(line)
      if (!parsed) continue
      
      const key = `${parsed.address}:${parsed.port}`
      if (seenPorts.has(key)) continue
      seenPorts.add(key)

      // 验证进程信息
      const verifiedProcess = verifyProcessInfo(parsed.port, parsed.process)
      const service = identifyService(parsed.port, verifiedProcess)

      ports.push({
        port: parsed.port,
        protocol: 'tcp',
        address: parsed.address,
        process: verifiedProcess,
        isPublic: isPublicAddress(parsed.address),
        service,
      })
    }
  }

  // 方法2: 使用 netstat 作为补充
  if (ports.length === 0) {
    const netstatOutput = safeExec('netstat -tlnp 2>/dev/null')
    if (netstatOutput) {
      const lines = netstatOutput.split('\n').filter(l => l.startsWith('tcp'))
      for (const line of lines) {
        const parsed = parseNetstatLine(line)
        if (!parsed) continue

        const key = `${parsed.address}:${parsed.port}`
        if (seenPorts.has(key)) continue
        seenPorts.add(key)

        const verifiedProcess = verifyProcessInfo(parsed.port, parsed.process)
        const service = identifyService(parsed.port, verifiedProcess)

        ports.push({
          port: parsed.port,
          protocol: 'tcp',
          address: parsed.address,
          process: verifiedProcess,
          isPublic: isPublicAddress(parsed.address),
          service,
        })
      }
    }
  }

  // 方法3: 使用 /proc/net/tcp 作为最终备选
  if (ports.length === 0) {
    const procPorts = parseProcNetTcp()
    for (const parsed of procPorts) {
      const key = `${parsed.address}:${parsed.port}`
      if (seenPorts.has(key)) continue
      seenPorts.add(key)

      const verifiedProcess = verifyProcessInfo(parsed.port, parsed.process)
      const service = identifyService(parsed.port, verifiedProcess)

      ports.push({
        port: parsed.port,
        protocol: 'tcp',
        address: parsed.address,
        process: verifiedProcess,
        isPublic: isPublicAddress(parsed.address),
        service,
      })
    }
  }

  return ports.sort((a, b) => a.port - b.port)
}

// 解析 ss 命令输出
function parseSsLine(line: string): { port: number; address: string; process: string } | null {
  const parts = line.trim().split(/\s+/)
  if (parts.length < 5) return null

  // ss 输出格式: State  Recv-Q  Send-Q  Local Address:Port  Peer Address:Port  Process
  const localAddrPart = parts[3]
  const processPart = parts.slice(5).join(' ') || parts[4] || ''

  const [address, portStr] = splitAddrPort(localAddrPart)
  const port = parseInt(portStr)
  if (isNaN(port) || port <= 0 || port > 65535) return null

  // 解析进程名: users:(("process",pid=1234,fd=5))
  let process = 'unknown'
  const processMatch = processPart.match(/\("([^"]+)"/)
  if (processMatch) {
    process = processMatch[1]
  } else if (processPart.includes('/')) {
    // 格式: 1234/process
    process = processPart.split('/')[1]?.replace(/\)/g, '') || 'unknown'
  }

  return { port, address, process }
}

// 解析 netstat 输出
function parseNetstatLine(line: string): { port: number; address: string; process: string } | null {
  const parts = line.trim().split(/\s+/)
  if (parts.length < 6) return null

  // netstat 格式: Proto  Recv-Q  Send-Q  Local Address  Foreign Address  State  PID/Program
  const localAddr = parts[3]
  const processPart = parts[6] || parts[5] || ''

  const [address, portStr] = splitAddrPort(localAddr)
  const port = parseInt(portStr)
  if (isNaN(port) || port <= 0 || port > 65535) return null

  let process = 'unknown'
  if (processPart.includes('/')) {
    process = processPart.split('/')[1] || 'unknown'
  }

  return { port, address, process }
}

// 解析 /proc/net/tcp
function parseProcNetTcp(): Array<{ port: number; address: string; process: string }> {
  const results: Array<{ port: number; address: string; process: string }> = []
  try {
    const fs = require('fs')
    const content = fs.readFileSync('/proc/net/tcp', 'utf8')
    const lines = content.split('\n').slice(1) // skip header

    for (const line of lines) {
      const parts = line.trim().split(/\s+/)
      if (parts.length < 4) continue

      // 格式: sl  local_address rem_address st tx_queue:rx_queue tr:tm->when retrnsmt uid timeout inode
      const localAddrHex = parts[1]
      const [hexAddr, hexPort] = localAddrHex.split(':')
      
      // 转换十六进制端口
      const port = parseInt(hexPort, 16)
      if (isNaN(port) || port <= 0) continue

      // 只关注 LISTEN 状态 (st=0A)
      const state = parts[3]
      if (state !== '0A') continue

      // 转换十六进制 IP
      const address = parseHexIp(hexAddr)
      
      // 查找进程
      const inode = parts[9]
      const process = findProcessByInode(inode)

      results.push({ port, address, process })
    }
  } catch {}
  return results
}

// 将十六进制 IP 转换为点分十进制
function parseHexIp(hex: string): string {
  if (!hex || hex.length < 8) return '0.0.0.0'
  
  // 小端序转换
  const bytes = [
    parseInt(hex.slice(6, 8), 16),
    parseInt(hex.slice(4, 6), 16),
    parseInt(hex.slice(2, 4), 16),
    parseInt(hex.slice(0, 2), 16),
  ]
  return bytes.join('.')
}

// 通过 inode 查找进程
function findProcessByInode(inode: string): string {
  try {
    const fs = require('fs')
    const path = require('path')
    
    // 遍历 /proc/*/fd 查找匹配的 socket
    const procDirs = fs.readdirSync('/proc')
    for (const dir of procDirs) {
      if (!/^\d+$/.test(dir)) continue
      
      try {
        const fdDir = `/proc/${dir}/fd`
        const fds = fs.readdirSync(fdDir)
        
        for (const fd of fds) {
          try {
            const link = fs.readlinkSync(path.join(fdDir, fd))
            if (link.includes(`socket:[${inode}]`)) {
              // 找到进程，读取 comm
              const comm = fs.readFileSync(`/proc/${dir}/comm`, 'utf8').trim()
              return comm
            }
          } catch {}
        }
      } catch {}
    }
  } catch {}
  return 'unknown'
}

// 验证进程信息
function verifyProcessInfo(port: number, processName: string): string {
  // 如果进程名已知且有效，直接返回
  if (processName && processName !== 'unknown') {
    return processName
  }

  // 尝试通过 lsof 获取
  try {
    const { execSync } = require('child_process')
    const output = execSync(`lsof -i :${port} -sTCP:LISTEN -t 2>/dev/null`).toString().trim()
    if (output) {
      const pid = output.split('\n')[0]
      const comm = execSync(`cat /proc/${pid}/comm 2>/dev/null`).toString().trim()
      if (comm) return comm
    }
  } catch {}

  return processName || 'unknown'
}

// 识别服务（结合端口和进程名）
function identifyService(port: number, processName: string): string {
  // 1. 先检查已知危险端口
  const dangerousPort = DANGEROUS_PORTS.find(d => d.port === port)
  if (dangerousPort) return dangerousPort.service

  // 2. 根据进程名识别
  const processLower = processName.toLowerCase()
  const processServices: Record<string, string> = {
    'sshd': 'SSH',
    'nginx': 'Nginx',
    'apache2': 'Apache',
    'httpd': 'Apache',
    'node': 'Node.js',
    'npm': 'Node.js',
    'python': 'Python',
    'python3': 'Python',
    'java': 'Java',
    'dockerd': 'Docker',
    'containerd': 'Containerd',
    'redis-server': 'Redis',
    'mysqld': 'MySQL',
    'postgres': 'PostgreSQL',
    'mongod': 'MongoDB',
    'electron': 'Electron App',
    'next-server': 'Next.js',
  }

  for (const [proc, service] of Object.entries(processServices)) {
    if (processLower.includes(proc)) return service
  }

  // 3. 根据端口猜测
  return guessService(port)
}

function splitAddrPort(addr: string): [string, string] {
  // 处理 IPv6 格式 [::]:3000 或 [::1]:3000
  if (addr.startsWith('[') && addr.includes(']:')) {
    const idx = addr.lastIndexOf(']:')
    return [addr.slice(0, idx + 1), addr.slice(idx + 2)]
  }
  
  // 处理 IPv6 简写 :::3000
  if (addr.startsWith(':::')) {
    return ['::', addr.slice(3)]
  }
  
  // 处理 IPv4 格式 0.0.0.0:3000 或 127.0.0.1:3000
  const lastColon = addr.lastIndexOf(':')
  if (lastColon === -1) return [addr, '']
  
  // 检查是否是 IPv6 地址（包含多个冒号）
  const colonCount = addr.split(':').length - 1
  if (colonCount > 1) {
    // IPv6 地址，最后一个冒号后是端口
    return [addr.slice(0, lastColon), addr.slice(lastColon + 1)]
  }
  
  // IPv4 地址
  return [addr.slice(0, lastColon), addr.slice(lastColon + 1)]
}

function isPublicAddress(address: string): boolean {
  // 去掉方括号（IPv6 地址可能带 [] ）
  const addr = address.replace(/^\[|\]$/g, '')
  if (addr === '127.0.0.1' || addr === '::1' || addr === 'localhost') return false
  if (addr === '0.0.0.0' || addr === '::' || addr === '*') return true
  // 私有地址范围
  if (addr.startsWith('10.') || addr.startsWith('192.168.') ||
      addr.startsWith('172.16.') || addr.startsWith('172.17.') ||
      addr.startsWith('172.18.') || addr.startsWith('172.19.') ||
      addr.startsWith('172.2') || addr.startsWith('172.3')) {
    return false
  }
  // IPv6 本地地址（fe80:: 链路本地、fc00::/7 私有）
  if (addr.startsWith('fe80:') || addr.startsWith('fc') || addr.startsWith('fd')) return false
  return true
}

function getPublicInterfaces(): string[] {
  const output = safeExec("ip -4 addr show 2>/dev/null | grep 'inet ' | awk '{print $2}' | cut -d/ -f1")
  if (!output) return []
  return output.split('\n').filter(ip => !ip.startsWith('127.') && !ip.startsWith('10.') && !ip.startsWith('192.168.'))
}

// ---- TLS Check ----

async function checkTls(host: string, port: number): Promise<TlsInfo> {
  const result = safeExec(`echo | timeout 5 openssl s_client -connect ${host}:${port} -servername ${host} 2>/dev/null`)

  if (!result || result.includes('connect:errno') || result.includes('Connection refused')) {
    return {
      enabled: false, version: '', certExpiry: '', certIssuer: '',
      isExpired: false, isSelfsigned: false,
    }
  }

  // 解析 TLS 版本
  const versionMatch = result.match(/Protocol\s*:\s*([\w.]+)/)
  const version = versionMatch ? versionMatch[1] : ''

  // 获取证书信息
  const certInfo = safeExec(`echo | timeout 5 openssl s_client -connect ${host}:${port} 2>/dev/null | openssl x509 -noout -dates -issuer 2>/dev/null`)
  let certExpiry = ''
  let certIssuer = ''
  let isExpired = false
  let isSelfsigned = false

  if (certInfo) {
    const expiryMatch = certInfo.match(/notAfter=(.+)/)
    if (expiryMatch) {
      certExpiry = expiryMatch[1]
      isExpired = new Date(certExpiry) < new Date()
    }
    const issuerMatch = certInfo.match(/issuer=(.+)/)
    if (issuerMatch) {
      certIssuer = issuerMatch[1]
      isSelfsigned = certIssuer.includes('Self-Signed') || result.includes('self signed')
    }
  }

  return {
    enabled: true, version, certExpiry, certIssuer,
    isExpired, isSelfsigned,
  }
}

function guessService(port: number): string {
  const common: Record<number, string> = {
    22: 'SSH', 80: 'HTTP', 443: 'HTTPS', 3000: 'Web App',
    3306: 'MySQL', 5432: 'PostgreSQL', 6379: 'Redis',
    8080: 'HTTP Proxy', 8443: 'HTTPS Alt', 9090: 'Prometheus',
    9229: 'Node Debug', 27017: 'MongoDB', 5672: 'RabbitMQ',
  }
  return common[port] || `Port ${port}`
}
