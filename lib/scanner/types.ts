// ============================================================
// 安全扫描器类型定义
// ============================================================

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info'
export type CheckStatus = 'pass' | 'fail' | 'warning' | 'error' | 'unknown'
export type DeploymentMode = 'docker' | 'local' | 'unknown'
export type ScanStatus = 'idle' | 'scanning' | 'completed' | 'error'

// ---- Scan Result Types ----
export interface ScanResult {
  scanId: string
  scanTime: string
  duration: number  // ms
  status: ScanStatus
  deploymentMode: DeploymentMode
  system: SystemScanResult
  instance: InstanceScanResult
  network: NetworkScanResult
  skills: SkillsScanResult
  riskScore: RiskScore
  recommendations: Recommendation[]
}

export interface SystemScanResult {
  os: string
  kernel: string
  hostname: string
  currentUser: string
  isRoot: boolean
  dockerInstalled: boolean
  dockerVersion: string
  firewallActive: boolean
  firewallType: string
  selinuxStatus: string
  totalMemory: string
  uptime: string
  checks: ConfigCheck[]
}

export interface InstanceScanResult {
  found: boolean
  deploymentMode: DeploymentMode
  version: string
  latestVersion: string
  isOutdated: boolean
  containerInfo: DockerContainerInfo | null
  processInfo: ProcessInfo | null
  configFile: string
  configIssues: ConfigCheck[]
  authEnabled: boolean
  authType: string
  tlsEnabled: boolean
  sandboxEnabled: boolean
}

export interface DockerContainerInfo {
  containerId: string
  containerName: string
  image: string
  status: string
  ports: string[]
  mounts: string[]
  privileged: boolean
  networkMode: string
  restartPolicy: string
  createdAt: string
  runningAs: string
}

export interface ProcessInfo {
  pid: number
  user: string
  command: string
  cwd: string
  listenAddresses: string[]
  openFiles: number
  memoryUsage: string
  cpuUsage: string
  startTime: string
}

export interface NetworkScanResult {
  listeningPorts: PortInfo[]
  publiclyExposed: boolean
  exposedPorts: PortInfo[]
  tlsInfo: TlsInfo | null
  checks: ConfigCheck[]
}

export interface PortInfo {
  port: number
  protocol: string
  address: string
  process: string
  isPublic: boolean
  service: string
}

export interface TlsInfo {
  enabled: boolean
  version: string
  certExpiry: string
  certIssuer: string
  isExpired: boolean
  isSelfsigned: boolean
}

export interface SkillsScanResult {
  totalSkills: number
  officialSkills: number
  thirdPartySkills: number
  suspiciousSkills: SkillInfo[]
  mcpServers: McpServerInfo[]
  checks: ConfigCheck[]
}

export interface SkillInfo {
  name: string
  version: string
  source: string
  isOfficial: boolean
  isSuspicious: boolean
  reason: string
  permissions: string[]
  installedDate: string
}

export interface McpServerInfo {
  name: string
  url: string
  status: string
  isVerified: boolean
  suspiciousIndicators: string[]
}

export interface RiskScore {
  overall: number
  vulnerability: number
  configuration: number
  supplyChain: number
  networkExposure: number
  compliance: number
}

export interface ConfigCheck {
  id: string
  name: string
  description: string
  category: string
  status: CheckStatus
  severity: Severity
  details: string
  recommendation: string
}

export interface Recommendation {
  id: string
  title: string
  priority: 'critical' | 'high' | 'medium' | 'low'
  category: string
  description: string
  steps: string[]
  impact: string
  autoFixAvailable: boolean
  autoFixAction?: string  // 对应的自动修复操作 ID
  autoFixRisk?: 'safe' | 'moderate' | 'dangerous'  // 修复风险等级
}

// ---- Vulnerability DB ----
export interface KnownVulnerability {
  cve: string
  title: string
  severity: Severity
  cvss: number
  affectedVersions: string
  fixedVersion: string
  description: string
  publishDate: string
}
