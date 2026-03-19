'use client'

import { useState, useCallback, useEffect } from 'react'
import {
  LayoutDashboard, Bug, Settings, Package, Radio,
  Lightbulb, Shield, AlertTriangle, CheckCircle2,
  XCircle, AlertCircle, ExternalLink, Clock,
  TrendingUp, Eye, ChevronDown, ChevronRight,
  Activity, Server, Wifi, Lock, Loader2, RefreshCw,
  HardDrive, Globe, Terminal, FileWarning, Cpu, FileDown
} from 'lucide-react'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { Button } from '@/components/ui/button'
import { cn } from '@/lib/utils'
import type {
  ScanResult, ConfigCheck as ScanConfigCheck, Severity as ScanSeverity,
  Recommendation as ScanRecommendation, PortInfo, SkillInfo, McpServerInfo
} from '@/lib/scanner/types'
import {
  threatEvents, getSeverityLabel as getMockSeverityLabel,
  type Severity as MockSeverity
} from '@/lib/mock-data'
import { KNOWN_VULNERABILITIES, isVersionAffected } from '@/lib/scanner/vuln-db'

type Section = 'overview' | 'vulns' | 'config' | 'supply' | 'network' | 'threat' | 'recommend'

// ==================== Helpers ====================
function getSeverityLabel(severity: string): string {
  const labels: Record<string, string> = {
    critical: '严重', high: '高危', medium: '中危', low: '低危', info: '信息',
  }
  return labels[severity] || severity
}

function getStatusLabel(status: string): string {
  const labels: Record<string, string> = {
    pass: '通过', fail: '未通过', warning: '警告', error: '错误', unknown: '未知',
    open: '未修复', patched: '已修复', mitigating: '缓解中',
  }
  return labels[status] || status
}

function getPriorityLabel(priority: string): string {
  const labels: Record<string, string> = {
    critical: '紧急', high: '高优先级', medium: '中优先级', low: '低优先级',
  }
  return labels[priority] || priority
}

// ==================== Severity Badge ====================
function SeverityBadge({ severity }: { severity: string }) {
  const styles: Record<string, string> = {
    critical: 'severity-critical',
    high: 'severity-high',
    medium: 'severity-medium',
    low: 'severity-low',
    info: 'text-muted-foreground bg-muted border-border',
  }
  return (
    <span className={cn('inline-flex items-center px-2 py-0.5 rounded text-xs font-medium border', styles[severity] || styles.info)}>
      {getSeverityLabel(severity)}
    </span>
  )
}

// ==================== Risk Gauge ====================
function RiskGauge({ score }: { score: number }) {
  const radius = 70
  const circumference = 2 * Math.PI * radius
  const percentage = score / 100
  const strokeDashoffset = circumference * (1 - percentage)

  const getColor = (s: number) => {
    if (s <= 30) return '#22c55e'
    if (s <= 50) return '#eab308'
    if (s <= 75) return '#f97316'
    return '#ef4444'
  }

  const getLabel = (s: number) => {
    if (s <= 30) return '低风险'
    if (s <= 50) return '中风险'
    if (s <= 75) return '高风险'
    return '严重风险'
  }

  const color = getColor(score)

  return (
    <div className="flex flex-col items-center gap-3">
      <svg viewBox="0 0 180 180" className="w-44 h-44">
        <circle cx="90" cy="90" r={radius} fill="none" stroke="hsl(var(--border))" strokeWidth="10" />
        <circle
          cx="90" cy="90" r={radius}
          fill="none"
          stroke={color}
          strokeWidth="10"
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={strokeDashoffset}
          transform="rotate(-90 90 90)"
          className="animate-gauge-fill"
          style={{ filter: `drop-shadow(0 0 8px ${color}66)` }}
        />
        <text x="90" y="82" textAnchor="middle" fill="hsl(var(--foreground))" fontSize="32" fontWeight="bold">{score}</text>
        <text x="90" y="104" textAnchor="middle" fill="hsl(var(--muted-foreground))" fontSize="12">风险指数</text>
      </svg>
      <span className="text-sm font-medium" style={{ color }}>{getLabel(score)}</span>
    </div>
  )
}

// ==================== Reusable Components ====================
function ScoreBar({ label, score, color }: { label: string; score: number; color: string }) {
  return (
    <div className="space-y-1.5">
      <div className="flex justify-between text-xs">
        <span className="text-muted-foreground">{label}</span>
        <span className="font-medium" style={{ color }}>{score}%</span>
      </div>
      <div className="h-1.5 rounded-full bg-secondary overflow-hidden">
        <div className="h-full rounded-full transition-all duration-1000" style={{ width: `${score}%`, backgroundColor: color }} />
      </div>
    </div>
  )
}

function StatCard({ icon: Icon, label, value, subtext, variant = 'default' }: {
  icon: React.ElementType; label: string; value: string | number; subtext?: string
  variant?: 'default' | 'critical' | 'warning' | 'success'
}) {
  const variantStyles = {
    default: 'border-border',
    critical: 'border-[hsl(var(--critical)/0.3)] glow-destructive',
    warning: 'border-[hsl(var(--warning)/0.3)] glow-warning',
    success: 'border-[hsl(var(--success)/0.3)] glow-success',
  }
  const iconColors = {
    default: 'text-primary',
    critical: 'text-[hsl(var(--critical))]',
    warning: 'text-warning',
    success: 'text-success',
  }
  return (
    <Card className={cn('glass', variantStyles[variant])}>
      <CardContent className="p-4">
        <div className="flex items-start justify-between">
          <div>
            <p className="text-xs text-muted-foreground mb-1">{label}</p>
            <p className="text-2xl font-bold">{value}</p>
            {subtext && <p className="text-xs text-muted-foreground mt-1">{subtext}</p>}
          </div>
          <div className={cn('p-2 rounded-lg bg-secondary/50', iconColors[variant])}>
            <Icon className="w-4 h-4" />
          </div>
        </div>
      </CardContent>
    </Card>
  )
}

function CheckItem({ check }: { check: ScanConfigCheck }) {
  const [expanded, setExpanded] = useState(false)
  const StatusIcon = check.status === 'pass' ? CheckCircle2 : check.status === 'fail' ? XCircle : check.status === 'error' ? FileWarning : AlertCircle
  const statusColor = check.status === 'pass' ? 'text-success' : check.status === 'fail' ? 'text-[hsl(var(--critical))]' : check.status === 'error' ? 'text-[hsl(var(--critical))]' : 'text-warning'

  return (
    <Card className="glass glass-hover cursor-pointer" onClick={() => setExpanded(!expanded)}>
      <CardContent className="p-3">
        <div className="flex items-center gap-3">
          <StatusIcon className={cn('w-5 h-5 shrink-0', statusColor)} />
          <div className="flex-1 min-w-0">
            <div className="flex items-center justify-between gap-2">
              <p className="text-sm font-medium truncate">{check.name}</p>
              <div className="flex items-center gap-2 shrink-0">
                <SeverityBadge severity={check.severity} />
                <span className={cn('text-xs px-1.5 py-0.5 rounded', {
                  'text-success bg-success/10': check.status === 'pass',
                  'text-[hsl(var(--critical))] bg-[hsl(var(--critical)/0.1)]': check.status === 'fail' || check.status === 'error',
                  'text-warning bg-warning/10': check.status === 'warning',
                  'text-muted-foreground bg-muted': check.status === 'unknown',
                })}>
                  {getStatusLabel(check.status)}
                </span>
              </div>
            </div>
            <p className="text-xs text-muted-foreground mt-0.5">{check.description}</p>
            {expanded && (
              <div className="mt-2 space-y-2 animate-fade-in-up">
                <div className="p-2 rounded bg-secondary/30 text-xs text-muted-foreground">
                  <span className="text-foreground font-medium">详情: </span>{check.details}
                </div>
                {check.recommendation && (
                  <div className="p-2 rounded bg-primary/5 border border-primary/20 text-xs text-muted-foreground">
                    <span className="text-primary font-medium">建议: </span>{check.recommendation}
                  </div>
                )}
              </div>
            )}
          </div>
        </div>
      </CardContent>
    </Card>
  )
}

// ==================== Scanning Overlay ====================
function ScanningOverlay({ progress }: { progress: string }) {
  return (
    <div className="fixed inset-0 z-50 bg-background/80 backdrop-blur-sm flex items-center justify-center">
      <Card className="glass border-primary/30 glow-primary w-96">
        <CardContent className="p-8 flex flex-col items-center gap-6">
          <div className="relative">
            <div className="w-20 h-20 rounded-full border-4 border-primary/20 flex items-center justify-center">
              <Shield className="w-8 h-8 text-primary animate-pulse" />
            </div>
            <Loader2 className="w-24 h-24 text-primary animate-spin absolute -top-2 -left-2" />
          </div>
          <div className="text-center">
            <h3 className="text-lg font-semibold mb-1">正在扫描系统...</h3>
            <p className="text-sm text-muted-foreground">{progress}</p>
          </div>
          <div className="w-full h-1.5 rounded-full bg-secondary overflow-hidden">
            <div className="h-full bg-primary rounded-full animate-pulse" style={{ width: '60%' }} />
          </div>
        </CardContent>
      </Card>
    </div>
  )
}

// ==================== Overview Panel ====================
function OverviewPanel({ data }: { data: ScanResult }) {
  const allChecks = [
    ...data.system.checks,
    ...data.instance.configIssues,
    ...data.network.checks,
    ...data.skills.checks,
  ]
  const failCount = allChecks.filter(c => c.status === 'fail').length
  const warnCount = allChecks.filter(c => c.status === 'warning').length
  const passCount = allChecks.filter(c => c.status === 'pass').length

  const applicableVulns = data.instance.version && data.instance.version !== '未知'
    ? KNOWN_VULNERABILITIES.filter(v => isVersionAffected(data.instance.version, v.affectedVersions))
    : []

  return (
    <div className="space-y-6 animate-fade-in-up">
      {/* System Status Bar */}
      <Card className="glass border-primary/20">
        <CardContent className="p-4">
          <div className="flex flex-wrap items-center gap-6 text-sm">
            <div className="flex items-center gap-2">
              <HardDrive className="w-4 h-4 text-primary" />
              <span className="text-muted-foreground">系统:</span>
              <span className="font-medium text-xs">{data.system.os || 'Unknown'}</span>
            </div>
            <div className="flex items-center gap-2">
              <Server className="w-4 h-4 text-primary" />
              <span className="text-muted-foreground">OpenClaw:</span>
              {data.instance.found ? (
                <>
                  <span className="font-medium">{data.instance.version}</span>
                  {data.instance.isOutdated && (
                    <span className="text-xs text-[hsl(var(--critical))] bg-[hsl(var(--critical)/0.1)] px-1.5 py-0.5 rounded">
                      需升级至 {data.instance.latestVersion}
                    </span>
                  )}
                </>
              ) : (
                <span className="text-warning font-medium">未检测到</span>
              )}
            </div>
            <div className="flex items-center gap-2">
              <Cpu className="w-4 h-4 text-primary" />
              <span className="text-muted-foreground">部署:</span>
              <span className="font-medium">{data.deploymentMode === 'docker' ? 'Docker 容器' : data.deploymentMode === 'local' ? '本地部署' : '未知'}</span>
            </div>
            <div className="flex items-center gap-2">
              <Wifi className={cn('w-4 h-4', data.network.publiclyExposed ? 'text-[hsl(var(--critical))]' : 'text-success')} />
              <span className="text-muted-foreground">暴露面:</span>
              <span className={cn('font-medium', data.network.publiclyExposed ? 'text-[hsl(var(--critical))]' : 'text-success')}>
                {data.network.publiclyExposed ? `公网可达 (${data.network.exposedPorts.length} 端口)` : '仅内网'}
              </span>
            </div>
            <div className="flex items-center gap-2">
              <Clock className="w-4 h-4 text-muted-foreground" />
              <span className="text-muted-foreground">扫描用时:</span>
              <span>{(data.duration / 1000).toFixed(1)}s</span>
            </div>
          </div>
        </CardContent>
      </Card>

      {/* Risk Score + Stats */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <Card className="glass lg:row-span-2">
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Shield className="w-4 h-4 text-primary" />
              综合风险评估
            </CardTitle>
          </CardHeader>
          <CardContent className="flex flex-col items-center gap-6">
            <RiskGauge score={data.riskScore.overall} />
            <div className="w-full space-y-3">
              <ScoreBar label="漏洞风险" score={data.riskScore.vulnerability} color="#ef4444" />
              <ScoreBar label="配置风险" score={data.riskScore.configuration} color="#f97316" />
              <ScoreBar label="供应链风险" score={data.riskScore.supplyChain} color="#eab308" />
              <ScoreBar label="网络暴露" score={data.riskScore.networkExposure} color="#3b82f6" />
            </div>
          </CardContent>
        </Card>

        <StatCard
          icon={Bug} label="已知漏洞"
          value={applicableVulns.length}
          subtext={`${applicableVulns.filter(v => v.severity === 'critical').length} 个严重漏洞`}
          variant={applicableVulns.filter(v => v.severity === 'critical').length > 0 ? 'critical' : 'default'}
        />
        <StatCard
          icon={Settings} label="配置问题"
          value={failCount}
          subtext={`共 ${allChecks.length} 项检查`}
          variant={failCount > 3 ? 'critical' : failCount > 0 ? 'warning' : 'success'}
        />
        <StatCard
          icon={Globe} label="暴露端口"
          value={data.network.exposedPorts.length}
          subtext={`共 ${data.network.listeningPorts.length} 个监听端口`}
          variant={data.network.publiclyExposed ? 'critical' : 'success'}
        />
        <StatCard
          icon={Package} label="技能包"
          value={data.skills.totalSkills}
          subtext={`${data.skills.suspiciousSkills.length} 个可疑`}
          variant={data.skills.suspiciousSkills.length > 0 ? 'critical' : 'default'}
        />
      </div>

      {/* System Info + Top Recommendations */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <Card className="glass">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-sm">
              <Terminal className="w-4 h-4 text-primary" />
              系统环境信息
            </CardTitle>
          </CardHeader>
          <CardContent>
            <div className="grid grid-cols-2 gap-y-2 gap-x-6 text-xs">
              <div>
                <span className="text-muted-foreground">主机名:</span>
                <span className="ml-1 font-medium">{data.system.hostname}</span>
              </div>
              <div>
                <span className="text-muted-foreground">内核:</span>
                <span className="ml-1 font-medium">{data.system.kernel}</span>
              </div>
              <div>
                <span className="text-muted-foreground">当前用户:</span>
                <span className={cn('ml-1 font-medium', data.system.isRoot ? 'text-[hsl(var(--critical))]' : 'text-success')}>
                  {data.system.currentUser} {data.system.isRoot && '(root!)'}
                </span>
              </div>
              <div>
                <span className="text-muted-foreground">内存:</span>
                <span className="ml-1 font-medium">{data.system.totalMemory || '未知'}</span>
              </div>
              <div>
                <span className="text-muted-foreground">Docker:</span>
                <span className={cn('ml-1 font-medium', data.system.dockerInstalled ? 'text-success' : 'text-muted-foreground')}>
                  {data.system.dockerInstalled ? '已安装' : '未安装'}
                </span>
              </div>
              <div>
                <span className="text-muted-foreground">防火墙:</span>
                <span className={cn('ml-1 font-medium', data.system.firewallActive ? 'text-success' : 'text-[hsl(var(--critical))]')}>
                  {data.system.firewallActive ? `已启用 (${data.system.firewallType})` : '未启用'}
                </span>
              </div>
            </div>
          </CardContent>
        </Card>

        <Card className="glass">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-sm">
              <Lightbulb className="w-4 h-4 text-warning" />
              优先改进项
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-3">
            {data.recommendations.slice(0, 4).map((rec, idx) => (
              <div key={rec.id} className="flex items-start gap-3 p-2 rounded-lg hover:bg-secondary/30 transition-colors">
                <span className={cn(
                  'flex items-center justify-center w-6 h-6 rounded-full text-xs font-bold shrink-0',
                  rec.priority === 'critical' ? 'bg-[hsl(var(--critical)/0.15)] text-[hsl(var(--critical))]'
                    : rec.priority === 'high' ? 'bg-[hsl(var(--high)/0.15)] text-[hsl(var(--high))]'
                    : 'bg-warning/15 text-warning'
                )}>
                  {idx + 1}
                </span>
                <div className="flex-1 min-w-0">
                  <p className="text-sm font-medium truncate">{rec.title}</p>
                  <p className="text-xs text-muted-foreground mt-0.5">{rec.impact}</p>
                </div>
              </div>
            ))}
          </CardContent>
        </Card>
      </div>
    </div>
  )
}

// ==================== Vulnerability Panel ====================
function VulnPanel({ data }: { data: ScanResult }) {
  const [filter, setFilter] = useState<string>('all')
  
  const applicableVulns = data.instance.version && data.instance.version !== '未知'
    ? KNOWN_VULNERABILITIES.filter(v => isVersionAffected(data.instance.version, v.affectedVersions))
    : KNOWN_VULNERABILITIES

  const filtered = filter === 'all' ? applicableVulns : applicableVulns.filter(v => v.severity === filter)
  const severities = ['all', 'critical', 'high', 'medium', 'low']
  const severityLabels: Record<string, string> = { all: '全部', critical: '严重', high: '高危', medium: '中危', low: '低危' }

  return (
    <div className="space-y-6 animate-fade-in-up">
      {/* Version info banner */}
      <Card className={cn('glass', data.instance.isOutdated ? 'border-[hsl(var(--critical)/0.3)]' : 'border-success/30')}>
        <CardContent className="p-4">
          <div className="flex items-center gap-3">
            {data.instance.isOutdated ? (
              <AlertTriangle className="w-5 h-5 text-[hsl(var(--critical))] animate-pulse-glow" />
            ) : (
              <CheckCircle2 className="w-5 h-5 text-success" />
            )}
            <div>
              <p className="text-sm font-medium">
                {data.instance.found
                  ? `当前版本: ${data.instance.version}${data.instance.isOutdated ? ` (最新: ${data.instance.latestVersion})` : ' (已为最新)'}`
                  : '未检测到 OpenClaw 实例，显示所有已知漏洞'
                }
              </p>
              <p className="text-xs text-muted-foreground">
                {applicableVulns.length > 0
                  ? `影响当前版本的漏洞: ${applicableVulns.length} 个 (严重: ${applicableVulns.filter(v => v.severity === 'critical').length})`
                  : '未发现影响当前版本的已知漏洞'
                }
              </p>
            </div>
          </div>
        </CardContent>
      </Card>

      <div className="flex flex-wrap items-center gap-2">
        {severities.map(s => (
          <Button key={s} variant={filter === s ? 'cyber' : 'ghost'} size="sm" onClick={() => setFilter(s)}>
            {severityLabels[s]}
            {s !== 'all' && (
              <span className="ml-1.5 text-xs opacity-70">
                ({applicableVulns.filter(v => v.severity === s).length})
              </span>
            )}
          </Button>
        ))}
      </div>

      <div className="space-y-3">
        {filtered.length === 0 ? (
          <Card className="glass">
            <CardContent className="p-8 text-center">
              <CheckCircle2 className="w-12 h-12 text-success mx-auto mb-3" />
              <p className="text-sm font-medium">未发现此级别的漏洞</p>
              <p className="text-xs text-muted-foreground mt-1">当前版本表现良好</p>
            </CardContent>
          </Card>
        ) : (
          filtered.map(vuln => <VulnCard key={vuln.cve} vuln={vuln} />)
        )}
      </div>
    </div>
  )
}

function VulnCard({ vuln }: { vuln: typeof KNOWN_VULNERABILITIES[0] }) {
  const [expanded, setExpanded] = useState(false)
  return (
    <Card className="glass glass-hover cursor-pointer" onClick={() => setExpanded(!expanded)}>
      <CardContent className="p-4">
        <div className="flex items-start justify-between gap-4">
          <div className="flex-1 min-w-0">
            <div className="flex items-center gap-2 mb-1 flex-wrap">
              <span className="text-sm font-mono text-primary">{vuln.cve}</span>
              <SeverityBadge severity={vuln.severity} />
            </div>
            <p className="text-sm font-medium">{vuln.title}</p>
            {expanded && (
              <div className="mt-3 space-y-2 text-xs text-muted-foreground animate-fade-in-up">
                <p>{vuln.description}</p>
                <div className="flex flex-wrap gap-4 pt-1">
                  <span>CVSS: <strong className="text-foreground">{vuln.cvss}</strong></span>
                  <span>影响版本: <strong className="text-foreground">{vuln.affectedVersions}</strong></span>
                  <span>修复版本: <strong className="text-success">{vuln.fixedVersion}</strong></span>
                  <span>发布: <strong className="text-foreground">{vuln.publishDate}</strong></span>
                </div>
              </div>
            )}
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <span className="text-xs text-muted-foreground">CVSS {vuln.cvss}</span>
            {expanded ? <ChevronDown className="w-4 h-4 text-muted-foreground" /> : <ChevronRight className="w-4 h-4 text-muted-foreground" />}
          </div>
        </div>
      </CardContent>
    </Card>
  )
}

// ==================== Config Panel ====================
function ConfigPanel({ data }: { data: ScanResult }) {
  const allChecks = [
    ...data.system.checks,
    ...data.instance.configIssues,
  ]
  const passCount = allChecks.filter(c => c.status === 'pass').length
  const failCount = allChecks.filter(c => c.status === 'fail').length
  const warnCount = allChecks.filter(c => c.status === 'warning').length
  const categories = Array.from(new Set(allChecks.map(c => c.category)))

  return (
    <div className="space-y-6 animate-fade-in-up">
      <div className="grid grid-cols-1 sm:grid-cols-4 gap-4">
        <Card className="glass">
          <CardContent className="p-4 text-center">
            <p className="text-2xl font-bold">{allChecks.length > 0 ? Math.round((passCount / allChecks.length) * 100) : 0}%</p>
            <p className="text-xs text-muted-foreground">合规率</p>
          </CardContent>
        </Card>
        <Card className="glass border-[hsl(var(--success)/0.3)]">
          <CardContent className="p-4 text-center">
            <p className="text-2xl font-bold text-success">{passCount}</p>
            <p className="text-xs text-muted-foreground">通过</p>
          </CardContent>
        </Card>
        <Card className="glass border-[hsl(var(--critical)/0.3)]">
          <CardContent className="p-4 text-center">
            <p className="text-2xl font-bold text-[hsl(var(--critical))]">{failCount}</p>
            <p className="text-xs text-muted-foreground">未通过</p>
          </CardContent>
        </Card>
        <Card className="glass border-[hsl(var(--warning)/0.3)]">
          <CardContent className="p-4 text-center">
            <p className="text-2xl font-bold text-warning">{warnCount}</p>
            <p className="text-xs text-muted-foreground">警告</p>
          </CardContent>
        </Card>
      </div>

      {allChecks.length > 0 && (
        <div className="space-y-2">
          <div className="flex justify-between text-xs text-muted-foreground">
            <span>配置安全合规进度</span>
            <span>{passCount}/{allChecks.length} 项通过</span>
          </div>
          <div className="h-2 rounded-full bg-secondary overflow-hidden flex">
            <div className="h-full bg-success transition-all duration-500" style={{ width: `${(passCount / allChecks.length) * 100}%` }} />
            <div className="h-full bg-warning transition-all duration-500" style={{ width: `${(warnCount / allChecks.length) * 100}%` }} />
            <div className="h-full bg-[hsl(var(--critical))] transition-all duration-500" style={{ width: `${(failCount / allChecks.length) * 100}%` }} />
          </div>
        </div>
      )}

      {categories.map(cat => (
        <div key={cat}>
          <h3 className="text-sm font-medium text-muted-foreground mb-3 flex items-center gap-2">
            <Lock className="w-3.5 h-3.5" />
            {cat}
          </h3>
          <div className="space-y-2">
            {allChecks.filter(c => c.category === cat).map(check => (
              <CheckItem key={check.id} check={check} />
            ))}
          </div>
        </div>
      ))}
    </div>
  )
}

// ==================== Network Panel ====================
function NetworkPanel({ data }: { data: ScanResult }) {
  const { listeningPorts, exposedPorts, publiclyExposed, tlsInfo, checks } = data.network

  return (
    <div className="space-y-6 animate-fade-in-up">
      {/* Summary */}
      <Card className={cn('glass', publiclyExposed ? 'border-[hsl(var(--critical)/0.3)]' : 'border-success/30')}>
        <CardContent className="p-4">
          <div className="flex items-center gap-3">
            {publiclyExposed ? (
              <AlertTriangle className="w-5 h-5 text-[hsl(var(--critical))] animate-pulse-glow" />
            ) : (
              <CheckCircle2 className="w-5 h-5 text-success" />
            )}
            <div>
              <p className="text-sm font-medium">
                {publiclyExposed ? `检测到 ${exposedPorts.length} 个公网暴露端口` : '未检测到公网暴露端口'}
              </p>
              <p className="text-xs text-muted-foreground">
                共 {listeningPorts.length} 个监听端口 · TLS: {tlsInfo?.enabled ? `已启用 (${tlsInfo.version})` : '未检测到'}
              </p>
            </div>
          </div>
        </CardContent>
      </Card>

      {/* Port List */}
      {listeningPorts.length > 0 && (
        <Card className="glass">
          <CardHeader>
            <CardTitle className="text-sm flex items-center gap-2">
              <Globe className="w-4 h-4 text-primary" />
              监听端口列表
            </CardTitle>
          </CardHeader>
          <CardContent>
            <div className="overflow-x-auto">
              <table className="w-full text-xs">
                <thead>
                  <tr className="border-b border-border text-muted-foreground">
                    <th className="text-left py-2 px-3">端口</th>
                    <th className="text-left py-2 px-3">地址</th>
                    <th className="text-left py-2 px-3">服务</th>
                    <th className="text-left py-2 px-3">进程</th>
                    <th className="text-left py-2 px-3">暴露状态</th>
                  </tr>
                </thead>
                <tbody>
                  {listeningPorts.map((port, idx) => (
                    <tr key={idx} className="border-b border-border/50 hover:bg-secondary/20">
                      <td className="py-2 px-3 font-mono font-medium">{port.port}</td>
                      <td className="py-2 px-3">{port.address}</td>
                      <td className="py-2 px-3">{port.service}</td>
                      <td className="py-2 px-3">{port.process}</td>
                      <td className="py-2 px-3">
                        <span className={cn('px-1.5 py-0.5 rounded', port.isPublic
                          ? 'text-[hsl(var(--critical))] bg-[hsl(var(--critical)/0.1)]'
                          : 'text-success bg-success/10'
                        )}>
                          {port.isPublic ? '公网可达' : '仅本地'}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </CardContent>
        </Card>
      )}

      {/* Network Security Checks */}
      {checks.length > 0 && (
        <div>
          <h3 className="text-sm font-medium text-muted-foreground mb-3 flex items-center gap-2">
            <Lock className="w-3.5 h-3.5" />
            网络安全检查
          </h3>
          <div className="space-y-2">
            {checks.map(check => (
              <CheckItem key={check.id} check={check} />
            ))}
          </div>
        </div>
      )}
    </div>
  )
}

// ==================== Supply Chain Panel ====================
function SupplyChainPanel({ data }: { data: ScanResult }) {
  const { totalSkills, officialSkills, thirdPartySkills, suspiciousSkills, mcpServers, checks } = data.skills

  return (
    <div className="space-y-6 animate-fade-in-up">
      {/* Summary Stats */}
      <div className="grid grid-cols-1 sm:grid-cols-4 gap-4">
        <Card className="glass">
          <CardContent className="p-4 text-center">
            <p className="text-2xl font-bold">{totalSkills}</p>
            <p className="text-xs text-muted-foreground">总技能包</p>
          </CardContent>
        </Card>
        <Card className="glass border-success/30">
          <CardContent className="p-4 text-center">
            <p className="text-2xl font-bold text-success">{officialSkills}</p>
            <p className="text-xs text-muted-foreground">官方技能</p>
          </CardContent>
        </Card>
        <Card className="glass border-warning/30">
          <CardContent className="p-4 text-center">
            <p className="text-2xl font-bold text-warning">{thirdPartySkills}</p>
            <p className="text-xs text-muted-foreground">第三方技能</p>
          </CardContent>
        </Card>
        <Card className={cn('glass', suspiciousSkills.length > 0 ? 'border-[hsl(var(--critical)/0.3)]' : 'border-success/30')}>
          <CardContent className="p-4 text-center">
            <p className={cn('text-2xl font-bold', suspiciousSkills.length > 0 ? 'text-[hsl(var(--critical))]' : 'text-success')}>
              {suspiciousSkills.length}
            </p>
            <p className="text-xs text-muted-foreground">可疑技能</p>
          </CardContent>
        </Card>
      </div>

      {/* Suspicious Skills Alert */}
      {suspiciousSkills.length > 0 && (
        <Card className="glass border-[hsl(var(--critical)/0.3)] glow-destructive">
          <CardContent className="p-4">
            <div className="flex items-center gap-3 mb-3">
              <AlertTriangle className="w-5 h-5 text-[hsl(var(--critical))] animate-pulse-glow" />
              <p className="text-sm font-medium text-[hsl(var(--critical))]">检测到可疑技能包！</p>
            </div>
            <div className="space-y-2">
              {suspiciousSkills.map((skill, idx) => (
                <div key={idx} className="p-2 rounded bg-[hsl(var(--critical)/0.05)] border border-[hsl(var(--critical)/0.2)]">
                  <p className="text-sm font-medium">{skill.name} <span className="text-xs text-muted-foreground">(v{skill.version})</span></p>
                  <p className="text-xs text-[hsl(var(--critical))]">{skill.reason}</p>
                  <p className="text-xs text-muted-foreground mt-1">来源: {skill.source} · 安装: {skill.installedDate}</p>
                </div>
              ))}
            </div>
          </CardContent>
        </Card>
      )}

      {/* MCP Servers */}
      {mcpServers.length > 0 && (
        <Card className="glass">
          <CardHeader>
            <CardTitle className="text-sm flex items-center gap-2">
              <Server className="w-4 h-4 text-primary" />
              MCP 服务器配置 ({mcpServers.length})
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-2">
            {mcpServers.map((server, idx) => (
              <div key={idx} className="p-2 rounded bg-secondary/30 border border-border/50">
                <div className="flex items-center gap-2">
                  <span className={cn('w-2 h-2 rounded-full', server.isVerified ? 'bg-success' : 'bg-warning')} />
                  <span className="text-sm font-medium">{server.name}</span>
                  <span className="text-xs text-muted-foreground">{server.isVerified ? '已验证' : '未验证'}</span>
                </div>
                <p className="text-xs text-muted-foreground mt-1 font-mono">{server.url}</p>
                {server.suspiciousIndicators.length > 0 && (
                  <div className="mt-1 space-y-0.5">
                    {server.suspiciousIndicators.map((indicator, i) => (
                      <p key={i} className="text-xs text-[hsl(var(--critical))]">⚠ {indicator}</p>
                    ))}
                  </div>
                )}
              </div>
            ))}
          </CardContent>
        </Card>
      )}

      {/* Supply Chain Checks */}
      {checks.length > 0 && (
        <div>
          <h3 className="text-sm font-medium text-muted-foreground mb-3 flex items-center gap-2">
            <Package className="w-3.5 h-3.5" />
            供应链安全检查
          </h3>
          <div className="space-y-2">
            {checks.map(check => (
              <CheckItem key={check.id} check={check} />
            ))}
          </div>
        </div>
      )}

      {/* Security Guide */}
      <Card className="glass border-primary/20">
        <CardHeader>
          <CardTitle className="text-sm flex items-center gap-2">
            <Shield className="w-4 h-4 text-primary" />
            供应链安全防护指南
          </CardTitle>
        </CardHeader>
        <CardContent>
          <ul className="space-y-2 text-xs text-muted-foreground">
            <li className="flex items-start gap-2"><CheckCircle2 className="w-3.5 h-3.5 text-success shrink-0 mt-0.5" />仅安装官方技能市场中经过安全审核的技能包</li>
            <li className="flex items-start gap-2"><CheckCircle2 className="w-3.5 h-3.5 text-success shrink-0 mt-0.5" />验证所有 MCP 服务器配置的完整性和来源</li>
            <li className="flex items-start gap-2"><CheckCircle2 className="w-3.5 h-3.5 text-success shrink-0 mt-0.5" />配置技能安装白名单，阻止未审核来源的安装</li>
            <li className="flex items-start gap-2"><CheckCircle2 className="w-3.5 h-3.5 text-success shrink-0 mt-0.5" />定期扫描已安装组件的已知漏洞和恶意行为</li>
          </ul>
        </CardContent>
      </Card>
    </div>
  )
}

// ==================== Threat Feed Panel ====================
function ThreatFeedPanel() {
  return (
    <div className="space-y-6 animate-fade-in-up">
      <div className="flex items-center justify-between">
        <p className="text-sm text-muted-foreground">共 {threatEvents.length} 条威胁情报</p>
        <Button variant="cyber" size="sm">
          <ExternalLink className="w-3.5 h-3.5 mr-1.5" />
          同步最新情报
        </Button>
      </div>
      <div className="relative">
        <div className="absolute left-[11px] top-0 bottom-0 w-px bg-border" />
        <div className="space-y-4">
          {threatEvents.map(event => (
            <ThreatEventCard key={event.id} event={event} />
          ))}
        </div>
      </div>
    </div>
  )
}

function ThreatEventCard({ event }: { event: typeof threatEvents[0] }) {
  const [expanded, setExpanded] = useState(false)
  const dotColors: Record<string, string> = {
    critical: 'bg-[hsl(var(--critical))]', high: 'bg-[hsl(var(--high))]',
    medium: 'bg-[hsl(var(--medium))]', low: 'bg-[hsl(var(--low))]', info: 'bg-info',
  }
  return (
    <div className="flex items-start gap-4 pl-1 cursor-pointer" onClick={() => setExpanded(!expanded)}>
      <div className={cn('w-[14px] h-[14px] rounded-full shrink-0 mt-1 ring-4 ring-background z-10', dotColors[event.severity])} />
      <Card className="flex-1 glass glass-hover">
        <CardContent className="p-3">
          <div className="flex items-center gap-2 mb-1 flex-wrap">
            <SeverityBadge severity={event.severity} />
            <span className="text-xs text-muted-foreground">{event.source}</span>
          </div>
          <p className="text-sm font-medium">{event.title}</p>
          <p className="text-xs text-muted-foreground mt-0.5">{event.timestamp}</p>
          {expanded && <p className="mt-2 text-xs text-muted-foreground animate-fade-in-up">{event.description}</p>}
        </CardContent>
      </Card>
    </div>
  )
}

// ==================== PDF Report ====================
function PdfReport({ data }: { data: ScanResult }) {
  const allChecks = [
    ...data.system.checks,
    ...data.instance.configIssues,
    ...data.network.checks,
    ...data.skills.checks,
  ]
  const failCount = allChecks.filter(c => c.status === 'fail').length
  const warnCount = allChecks.filter(c => c.status === 'warning').length
  const passCount = allChecks.filter(c => c.status === 'pass').length

  const applicableVulns = data.instance.version && data.instance.version !== '未知'
    ? KNOWN_VULNERABILITIES.filter(v => isVersionAffected(data.instance.version, v.affectedVersions))
    : KNOWN_VULNERABILITIES

  const riskColor = data.riskScore.overall <= 30 ? '#16a34a'
    : data.riskScore.overall <= 50 ? '#ca8a04'
    : data.riskScore.overall <= 75 ? '#ea580c'
    : '#dc2626'

  const riskLabel = data.riskScore.overall <= 30 ? '低风险'
    : data.riskScore.overall <= 50 ? '中风险'
    : data.riskScore.overall <= 75 ? '高风险'
    : '严重风险'

  const now = new Date().toLocaleString('zh-CN')

  return (
    <div id="pdf-report" style={{ display: 'none' }}>
      <div className="pdf-page">
        {/* Header */}
        <div className="pdf-header">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start' }}>
            <div>
              <h1>ClawGuard 安全评估报告</h1>
              <p>OpenClaw 安全风险检测系统 · 自动生成报告</p>
            </div>
            <div style={{ textAlign: 'right', color: '#94a3b8', fontSize: '12px' }}>
              <div style={{ fontSize: '20px', fontWeight: '700', color: riskColor, marginBottom: '4px' }}>
                风险评分: {data.riskScore.overall}
              </div>
              <div style={{ color: riskColor, fontWeight: '600' }}>{riskLabel}</div>
              <div style={{ marginTop: '8px' }}>生成时间: {now}</div>
            </div>
          </div>
        </div>

        {/* System Overview */}
        <div className="pdf-section">
          <div className="pdf-section-title">📋 系统环境信息</div>
          <div className="pdf-info-row">
            <span>主机名: <strong>{data.system.hostname}</strong></span>
            <span>操作系统: <strong>{data.system.os}</strong></span>
            <span>内核: <strong>{data.system.kernel}</strong></span>
            <span>当前用户: <strong style={{ color: data.system.isRoot ? '#dc2626' : '#16a34a' }}>{data.system.currentUser}{data.system.isRoot ? ' (root!)' : ''}</strong></span>
          </div>
          <div className="pdf-info-row">
            <span>OpenClaw版本: <strong>{data.instance.found ? data.instance.version : '未检测到'}</strong></span>
            <span>部署方式: <strong>{data.deploymentMode === 'docker' ? 'Docker容器' : data.deploymentMode === 'local' ? '本地部署' : '未知'}</strong></span>
            <span>防火墙: <strong style={{ color: data.system.firewallActive ? '#16a34a' : '#dc2626' }}>{data.system.firewallActive ? `已启用(${data.system.firewallType})` : '未启用'}</strong></span>
            <span>Docker: <strong>{data.system.dockerInstalled ? '已安装' : '未安装'}</strong></span>
          </div>
          <div className="pdf-info-row">
            <span>网络暴露: <strong style={{ color: data.network.publiclyExposed ? '#dc2626' : '#16a34a' }}>{data.network.publiclyExposed ? `公网可达(${data.network.exposedPorts.length}个端口)` : '仅内网'}</strong></span>
            <span>扫描时间: <strong>{new Date(data.scanTime).toLocaleString('zh-CN')}</strong></span>
            <span>扫描用时: <strong>{(data.duration / 1000).toFixed(1)}s</strong></span>
          </div>
        </div>

        {/* Risk Score Summary */}
        <div className="pdf-section">
          <div className="pdf-section-title">📊 风险评分概览</div>
          <div style={{ display: 'flex', gap: '40px', alignItems: 'flex-start' }}>
            <div style={{ textAlign: 'center', minWidth: '120px' }}>
              <div className="pdf-risk-score" style={{ color: riskColor }}>{data.riskScore.overall}</div>
              <div style={{ fontSize: '13px', color: riskColor, fontWeight: '600', marginTop: '4px' }}>{riskLabel}</div>
              <div style={{ fontSize: '11px', color: '#64748b', marginTop: '2px' }}>综合风险指数</div>
            </div>
            <div style={{ flex: 1 }}>
              {[
                { label: '漏洞风险', score: data.riskScore.vulnerability, color: '#dc2626' },
                { label: '配置风险', score: data.riskScore.configuration, color: '#ea580c' },
                { label: '供应链风险', score: data.riskScore.supplyChain, color: '#ca8a04' },
                { label: '网络暴露', score: data.riskScore.networkExposure, color: '#2563eb' },
              ].map(item => (
                <div key={item.label} className="pdf-risk-bar-wrap">
                  <div className="pdf-risk-bar-label">
                    <span>{item.label}</span>
                    <span style={{ fontWeight: '600', color: item.color }}>{item.score}%</span>
                  </div>
                  <div className="pdf-risk-bar-bg">
                    <div className="pdf-risk-bar-fill" style={{ width: `${item.score}%`, backgroundColor: item.color }} />
                  </div>
                </div>
              ))}
            </div>
          </div>
          <div className="pdf-grid-4" style={{ marginTop: '16px' }}>
            <div className="pdf-stat-card">
              <div className="label">已知漏洞</div>
              <div className="value" style={{ color: applicableVulns.filter(v => v.severity === 'critical').length > 0 ? '#dc2626' : '#1e293b' }}>{applicableVulns.length}</div>
              <div className="sub">{applicableVulns.filter(v => v.severity === 'critical').length} 个严重</div>
            </div>
            <div className="pdf-stat-card">
              <div className="label">配置问题</div>
              <div className="value" style={{ color: failCount > 0 ? '#ea580c' : '#16a34a' }}>{failCount}</div>
              <div className="sub">共 {allChecks.length} 项检查</div>
            </div>
            <div className="pdf-stat-card">
              <div className="label">暴露端口</div>
              <div className="value" style={{ color: data.network.publiclyExposed ? '#dc2626' : '#1e293b' }}>{data.network.exposedPorts.length}</div>
              <div className="sub">共 {data.network.listeningPorts.length} 个监听</div>
            </div>
            <div className="pdf-stat-card">
              <div className="label">技能包</div>
              <div className="value" style={{ color: data.skills.suspiciousSkills.length > 0 ? '#dc2626' : '#1e293b' }}>{data.skills.totalSkills}</div>
              <div className="sub">{data.skills.suspiciousSkills.length} 个可疑</div>
            </div>
          </div>
        </div>

        {/* Vulnerabilities */}
        {applicableVulns.length > 0 && (
          <div className="pdf-section">
            <div className="pdf-section-title">🐛 漏洞检测结果 ({applicableVulns.length})</div>
            <table className="pdf-table">
              <thead>
                <tr>
                  <th>CVE编号</th>
                  <th>严重程度</th>
                  <th>CVSS</th>
                  <th>漏洞描述</th>
                  <th>影响版本</th>
                  <th>修复版本</th>
                </tr>
              </thead>
              <tbody>
                {applicableVulns.map(vuln => (
                  <tr key={vuln.cve}>
                    <td style={{ fontFamily: 'monospace', color: '#0369a1' }}>{vuln.cve}</td>
                    <td><span className={`pdf-badge pdf-badge-${vuln.severity}`}>{getSeverityLabel(vuln.severity)}</span></td>
                    <td style={{ fontWeight: '600' }}>{vuln.cvss}</td>
                    <td>{vuln.title}</td>
                    <td style={{ fontFamily: 'monospace' }}>{vuln.affectedVersions}</td>
                    <td style={{ color: '#16a34a', fontFamily: 'monospace' }}>{vuln.fixedVersion}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {/* Config Checks */}
        <div className="pdf-section">
          <div className="pdf-section-title">⚙️ 配置安全检查</div>
          <div style={{ display: 'flex', gap: '24px', marginBottom: '12px', fontSize: '12px' }}>
            <span style={{ color: '#16a34a', fontWeight: '600' }}>✓ 通过: {passCount}</span>
            <span style={{ color: '#dc2626', fontWeight: '600' }}>✗ 未通过: {failCount}</span>
            <span style={{ color: '#ca8a04', fontWeight: '600' }}>⚠ 警告: {warnCount}</span>
            <span style={{ color: '#475569' }}>合规率: {allChecks.length > 0 ? Math.round((passCount / allChecks.length) * 100) : 0}%</span>
          </div>
          <table className="pdf-table">
            <thead>
              <tr>
                <th>检查项</th>
                <th>分类</th>
                <th>严重程度</th>
                <th>状态</th>
                <th>建议措施</th>
              </tr>
            </thead>
            <tbody>
              {allChecks.filter(c => c.status !== 'pass').map(check => (
                <tr key={check.id}>
                  <td style={{ fontWeight: '500' }}>{check.name}</td>
                  <td style={{ color: '#64748b' }}>{check.category}</td>
                  <td><span className={`pdf-badge pdf-badge-${check.severity}`}>{getSeverityLabel(check.severity)}</span></td>
                  <td><span className={`pdf-badge pdf-badge-${check.status}`}>{getStatusLabel(check.status)}</span></td>
                  <td style={{ color: '#475569' }}>{check.recommendation || check.details || '-'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        {/* Network */}
        {data.network.listeningPorts.length > 0 && (
          <div className="pdf-section">
            <div className="pdf-section-title">🌐 网络暴露面分析</div>
            <table className="pdf-table">
              <thead>
                <tr>
                  <th>端口</th>
                  <th>监听地址</th>
                  <th>服务</th>
                  <th>进程</th>
                  <th>暴露状态</th>
                </tr>
              </thead>
              <tbody>
                {data.network.listeningPorts.map((port, idx) => (
                  <tr key={idx}>
                    <td style={{ fontFamily: 'monospace', fontWeight: '600' }}>{port.port}</td>
                    <td style={{ fontFamily: 'monospace' }}>{port.address}</td>
                    <td>{port.service}</td>
                    <td>{port.process}</td>
                    <td>
                      <span className={`pdf-badge ${port.isPublic ? 'pdf-badge-critical' : 'pdf-badge-pass'}`}>
                        {port.isPublic ? '⚠ 公网可达' : '✓ 仅本地'}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {/* Recommendations */}
        {data.recommendations.length > 0 && (
          <div className="pdf-section">
            <div className="pdf-section-title">💡 安全改进建议 ({data.recommendations.length})</div>
            {(['critical', 'high', 'medium', 'low'] as const).map(priority => {
              const recs = data.recommendations.filter(r => r.priority === priority)
              if (recs.length === 0) return null
              const priorityLabels = { critical: '紧急', high: '高优先级', medium: '中优先级', low: '低优先级' }
              const priorityColors = { critical: '#dc2626', high: '#ea580c', medium: '#ca8a04', low: '#2563eb' }
              return (
                <div key={priority} style={{ marginBottom: '12px' }}>
                  <div style={{ fontSize: '12px', fontWeight: '700', color: priorityColors[priority], marginBottom: '6px' }}>
                    {priorityLabels[priority]} ({recs.length})
                  </div>
                  {recs.map(rec => (
                    <div key={rec.id} className="pdf-rec-item">
                      <div className="title">
                        <span className={`pdf-badge pdf-badge-${priority === 'critical' || priority === 'high' ? 'critical' : priority}`} style={{ marginRight: '8px' }}>
                          {priorityLabels[priority]}
                        </span>
                        {rec.title}
                        {rec.autoFixAvailable && (
                          <span className="pdf-badge pdf-badge-info" style={{ marginLeft: '8px' }}>可自动修复</span>
                        )}
                      </div>
                      <div className="desc">{rec.impact}</div>
                    </div>
                  ))}
                </div>
              )
            })}
          </div>
        )}

        {/* Suspicious Skills */}
        {data.skills.suspiciousSkills.length > 0 && (
          <div className="pdf-section">
            <div className="pdf-section-title">📦 可疑技能包警告</div>
            <table className="pdf-table">
              <thead>
                <tr>
                  <th>技能名称</th>
                  <th>版本</th>
                  <th>来源</th>
                  <th>安装时间</th>
                  <th>风险原因</th>
                </tr>
              </thead>
              <tbody>
                {data.skills.suspiciousSkills.map((skill, idx) => (
                  <tr key={idx}>
                    <td style={{ fontWeight: '600' }}>{skill.name}</td>
                    <td>{skill.version}</td>
                    <td>{skill.source}</td>
                    <td>{skill.installedDate}</td>
                    <td style={{ color: '#dc2626' }}>{skill.reason}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {/* Footer */}
        <div className="pdf-footer">
          本报告由 ClawGuard 安全风险检测系统自动生成 · 生成时间: {now} · 仅供参考，请结合实际情况进行安全评估
        </div>
      </div>
    </div>
  )
}

// ==================== Confirmation Dialog ====================
interface ConfirmDialogProps {
  isOpen: boolean
  title: string
  message: string
  warning?: string
  riskLevel: 'safe' | 'moderate' | 'dangerous'
  onConfirm: () => void
  onCancel: () => void
}

function ConfirmDialog({ isOpen, title, message, warning, riskLevel, onConfirm, onCancel }: ConfirmDialogProps) {
  if (!isOpen) return null
  
  const riskColors = {
    safe: 'border-success/30',
    moderate: 'border-warning/30',
    dangerous: 'border-[hsl(var(--critical)/0.3)]',
  }
  
  const riskBadgeColors = {
    safe: 'text-success bg-success/10',
    moderate: 'text-warning bg-warning/10',
    dangerous: 'text-[hsl(var(--critical))] bg-[hsl(var(--critical)/0.1)]',
  }
  
  const riskLabels = {
    safe: '安全操作',
    moderate: '中等风险',
    dangerous: '高风险操作',
  }
  
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-background/80 backdrop-blur-sm">
      <Card className={cn('glass w-96', riskColors[riskLevel])}>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            {riskLevel === 'dangerous' ? (
              <AlertTriangle className="w-5 h-5 text-[hsl(var(--critical))]" />
            ) : riskLevel === 'moderate' ? (
              <AlertCircle className="w-5 h-5 text-warning" />
            ) : (
              <Shield className="w-5 h-5 text-success" />
            )}
            {title}
          </CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className={cn('text-xs px-2 py-1 rounded inline-block', riskBadgeColors[riskLevel])}>
            {riskLabels[riskLevel]}
          </div>
          <p className="text-sm text-muted-foreground">{message}</p>
          {warning && (
            <div className="p-3 rounded bg-[hsl(var(--critical)/0.05)] border border-[hsl(var(--critical)/0.2)]">
              <p className="text-xs text-[hsl(var(--critical))]">⚠ {warning}</p>
            </div>
          )}
          <div className="flex gap-3 justify-end pt-2">
            <Button variant="outline" size="sm" onClick={onCancel}>取消</Button>
            <Button 
              variant={riskLevel === 'dangerous' ? 'destructive' : 'cyber'} 
              size="sm" 
              onClick={onConfirm}
            >
              确认执行
            </Button>
          </div>
        </CardContent>
      </Card>
    </div>
  )
}

// ==================== Fix Result Dialog ====================
interface FixResultDialogProps {
  isOpen: boolean
  success: boolean
  title: string
  message: string
  details?: string
  onClose: () => void
}

function FixResultDialog({ isOpen, success, title, message, details, onClose }: FixResultDialogProps) {
  if (!isOpen) return null
  
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-background/80 backdrop-blur-sm">
      <Card className={cn('glass w-96', success ? 'border-success/30' : 'border-[hsl(var(--critical)/0.3)]')}>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            {success ? (
              <CheckCircle2 className="w-5 h-5 text-success" />
            ) : (
              <XCircle className="w-5 h-5 text-[hsl(var(--critical))]" />
            )}
            {title}
          </CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          <p className="text-sm text-muted-foreground">{message}</p>
          {details && (
            <pre className="text-xs bg-secondary/30 p-2 rounded overflow-auto max-h-40 whitespace-pre-wrap">
              {details}
            </pre>
          )}
          <div className="flex justify-end pt-2">
            <Button variant="outline" size="sm" onClick={onClose}>关闭</Button>
          </div>
        </CardContent>
      </Card>
    </div>
  )
}

// ==================== Recommendations Panel ====================
function RecommendPanel({ data, onFix }: { data: ScanResult; onFix?: (rec: ScanRecommendation) => void }) {
  const priorities = ['critical', 'high', 'medium', 'low'] as const
  const priorityLabels = { critical: '紧急', high: '高优先级', medium: '中优先级', low: '低优先级' }

  return (
    <div className="space-y-6 animate-fade-in-up">
      {/* MIIT Guidelines */}
      <Card className="glass border-primary/20">
        <CardHeader>
          <CardTitle className="text-sm flex items-center gap-2">
            <Shield className="w-4 h-4 text-primary" />
            工信部"六要六不要"安全指南
          </CardTitle>
        </CardHeader>
        <CardContent>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div>
              <p className="text-xs font-medium text-success mb-2">六要 ✓</p>
              <ul className="space-y-1.5 text-xs text-muted-foreground">
                <li className="flex items-start gap-1.5"><CheckCircle2 className="w-3 h-3 text-success shrink-0 mt-0.5" />要用官方正式版本</li>
                <li className="flex items-start gap-1.5"><CheckCircle2 className="w-3 h-3 text-success shrink-0 mt-0.5" />要控制网络暴露面</li>
                <li className="flex items-start gap-1.5"><CheckCircle2 className="w-3 h-3 text-success shrink-0 mt-0.5" />要遵守最小权限原则</li>
                <li className="flex items-start gap-1.5"><CheckCircle2 className="w-3 h-3 text-success shrink-0 mt-0.5" />要谨慎选择技能包</li>
                <li className="flex items-start gap-1.5"><CheckCircle2 className="w-3 h-3 text-success shrink-0 mt-0.5" />要防范社工攻击</li>
                <li className="flex items-start gap-1.5"><CheckCircle2 className="w-3 h-3 text-success shrink-0 mt-0.5" />要建立长效防护</li>
              </ul>
            </div>
            <div>
              <p className="text-xs font-medium text-[hsl(var(--critical))] mb-2">六不要 ✗</p>
              <ul className="space-y-1.5 text-xs text-muted-foreground">
                <li className="flex items-start gap-1.5"><XCircle className="w-3 h-3 text-[hsl(var(--critical))] shrink-0 mt-0.5" />勿用非官方版本</li>
                <li className="flex items-start gap-1.5"><XCircle className="w-3 h-3 text-[hsl(var(--critical))] shrink-0 mt-0.5" />勿暴露到公网</li>
                <li className="flex items-start gap-1.5"><XCircle className="w-3 h-3 text-[hsl(var(--critical))] shrink-0 mt-0.5" />勿滥用权限</li>
                <li className="flex items-start gap-1.5"><XCircle className="w-3 h-3 text-[hsl(var(--critical))] shrink-0 mt-0.5" />勿乱装技能包</li>
                <li className="flex items-start gap-1.5"><XCircle className="w-3 h-3 text-[hsl(var(--critical))] shrink-0 mt-0.5" />勿信陌生链接</li>
                <li className="flex items-start gap-1.5"><XCircle className="w-3 h-3 text-[hsl(var(--critical))] shrink-0 mt-0.5" />勿关闭日志审计</li>
              </ul>
            </div>
          </div>
        </CardContent>
      </Card>

      {/* Prioritized Recommendations */}
      {priorities.map(priority => {
        const recs = data.recommendations.filter(r => r.priority === priority)
        if (recs.length === 0) return null
        return (
          <div key={priority}>
            <h3 className={cn('text-sm font-medium mb-3 flex items-center gap-2', {
              'text-[hsl(var(--critical))]': priority === 'critical',
              'text-[hsl(var(--high))]': priority === 'high',
              'text-warning': priority === 'medium',
              'text-info': priority === 'low',
            })}>
              <AlertTriangle className="w-3.5 h-3.5" />
              {priorityLabels[priority]} ({recs.length})
            </h3>
            <div className="space-y-3">
              {recs.map(rec => (
                <RecommendCard key={rec.id} rec={rec} onFix={onFix} />
              ))}
            </div>
          </div>
        )
      })}

      {data.recommendations.length === 0 && (
        <Card className="glass border-success/30">
          <CardContent className="p-8 text-center">
            <CheckCircle2 className="w-12 h-12 text-success mx-auto mb-3" />
            <p className="text-sm font-medium">系统安全配置良好</p>
            <p className="text-xs text-muted-foreground mt-1">未发现需要改进的项目</p>
          </CardContent>
        </Card>
      )}
    </div>
  )
}

function RecommendCard({ rec, onFix }: { rec: ScanRecommendation; onFix?: (rec: ScanRecommendation) => void }) {
  const [expanded, setExpanded] = useState(false)
  const [isFixing, setIsFixing] = useState(false)
  
  const handleFix = async (e: React.MouseEvent) => {
    e.stopPropagation()
    if (onFix) {
      setIsFixing(true)
      await onFix(rec)
      setIsFixing(false)
    }
  }
  
  return (
    <Card className="glass glass-hover cursor-pointer" onClick={() => setExpanded(!expanded)}>
      <CardContent className="p-4">
        <div className="flex items-start justify-between gap-4">
          <div className="flex-1">
            <div className="flex items-center gap-2 mb-1 flex-wrap">
              <span className={cn('text-xs px-1.5 py-0.5 rounded border', {
                'severity-critical': rec.priority === 'critical' || rec.priority === 'high',
                'severity-medium': rec.priority === 'medium',
                'severity-low': rec.priority === 'low',
              })}>
                {getPriorityLabel(rec.priority)}
              </span>
              <span className="text-xs text-muted-foreground bg-secondary/50 px-1.5 py-0.5 rounded">{rec.category}</span>
              {rec.autoFixAvailable && (
                <span className="text-xs text-primary bg-primary/10 px-1.5 py-0.5 rounded border border-primary/20">
                  {rec.autoFixRisk === 'safe' ? '可安全自动修复' : rec.autoFixRisk === 'moderate' ? '可自动修复' : '可修复(需谨慎)'}
                </span>
              )}
            </div>
            <p className="text-sm font-medium">{rec.title}</p>
            {expanded && (
              <div className="mt-3 space-y-3 animate-fade-in-up">
                <p className="text-xs text-muted-foreground">{rec.description}</p>
                <div>
                  <p className="text-xs font-medium text-primary mb-1.5">实施步骤:</p>
                  <ol className="space-y-1.5">
                    {rec.steps.map((step, i) => (
                      <li key={i} className="flex items-start gap-2 text-xs text-muted-foreground">
                        <span className="flex items-center justify-center w-4 h-4 rounded-full bg-primary/10 text-primary text-[10px] font-bold shrink-0 mt-0.5">
                          {i + 1}
                        </span>
                        {step}
                      </li>
                    ))}
                  </ol>
                </div>
                <div className="p-2 rounded bg-success/5 border border-success/20">
                  <p className="text-xs"><span className="text-success font-medium">预期效果: </span><span className="text-muted-foreground">{rec.impact}</span></p>
                </div>
                {rec.autoFixAvailable && (
                  <div className="flex items-center gap-2 pt-2">
                    <Button 
                      variant="cyber" 
                      size="sm" 
                      onClick={handleFix}
                      disabled={isFixing}
                    >
                      {isFixing ? (
                        <Loader2 className="w-3.5 h-3.5 mr-1.5 animate-spin" />
                      ) : (
                        <Shield className="w-3.5 h-3.5 mr-1.5" />
                      )}
                      {isFixing ? '修复中...' : '一键修复'}
                    </Button>
                    {rec.autoFixRisk === 'dangerous' && (
                      <span className="text-xs text-[hsl(var(--critical))]">⚠ 此操作有风险，需确认</span>
                    )}
                    {rec.autoFixRisk === 'moderate' && (
                      <span className="text-xs text-warning">⚡ 可能影响服务</span>
                    )}
                  </div>
                )}
              </div>
            )}
          </div>
          {expanded ? <ChevronDown className="w-4 h-4 text-muted-foreground shrink-0" /> : <ChevronRight className="w-4 h-4 text-muted-foreground shrink-0" />}
        </div>
      </CardContent>
    </Card>
  )
}

// ==================== Main Dashboard ====================
export default function Dashboard() {
  const [activeSection, setActiveSection] = useState<Section>('overview')
  const [sidebarOpen, setSidebarOpen] = useState(true)
  const [scanData, setScanData] = useState<ScanResult | null>(null)
  const [isScanning, setIsScanning] = useState(false)
  const [scanProgress, setScanProgress] = useState('')
  const [error, setError] = useState<string | null>(null)
  
  // Fix-related state
  const [confirmDialog, setConfirmDialog] = useState<{
    isOpen: boolean
    rec: ScanRecommendation | null
  }>({ isOpen: false, rec: null })
  const [fixResult, setFixResult] = useState<{
    isOpen: boolean
    success: boolean
    title: string
    message: string
    details?: string
  }>({ isOpen: false, success: false, title: '', message: '' })

  const runScan = useCallback(async () => {
    setIsScanning(true)
    setError(null)
    setScanProgress('正在检测系统环境和 OpenClaw 实例...')

    try {
      const response = await fetch('/api/scan', { method: 'POST' })
      if (!response.ok) {
        throw new Error(`扫描请求失败: ${response.status}`)
      }
      const result: ScanResult = await response.json()
      setScanData(result)
      setActiveSection('overview')
    } catch (err: any) {
      setError(err.message || '扫描失败')
    } finally {
      setIsScanning(false)
    }
  }, [])
  
  // Export PDF
  const handleExportPdf = useCallback(() => {
    if (!scanData) return
    window.print()
  }, [scanData])

  // Handle fix request
  const handleFix = useCallback(async (rec: ScanRecommendation) => {
    // Safe operations don't need confirmation
    if (rec.autoFixRisk === 'safe') {
      await executeFix(rec)
    } else {
      // Show confirmation dialog for moderate/dangerous operations
      setConfirmDialog({ isOpen: true, rec })
    }
  }, [])
  
  // Execute the actual fix
  const executeFix = useCallback(async (rec: ScanRecommendation) => {
    if (!rec.autoFixAction) return
    
    try {
      const response = await fetch('/api/fix', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          actionId: rec.autoFixAction,
          confirmed: true,
        }),
      })
      
      const result = await response.json()
      
      if (result.requiresConfirmation) {
        // Should not happen since we already confirmed
        setFixResult({
          isOpen: true,
          success: false,
          title: '需要确认',
          message: result.message,
          details: result.action?.warning,
        })
      } else {
        setFixResult({
          isOpen: true,
          success: result.success,
          title: result.success ? '修复成功' : '修复失败',
          message: result.message,
          details: result.details,
        })
        
        // Re-scan after successful fix
        if (result.success) {
          setTimeout(() => runScan(), 1000)
        }
      }
    } catch (err: any) {
      setFixResult({
        isOpen: true,
        success: false,
        title: '修复失败',
        message: err.message || '请求失败',
      })
    }
  }, [runScan])

  // Auto-scan on first load
  useEffect(() => {
    runScan()
  }, [runScan])

  // Compute nav badges from real data
  const allChecks = scanData ? [
    ...scanData.system.checks,
    ...scanData.instance.configIssues,
    ...scanData.network.checks,
    ...scanData.skills.checks,
  ] : []
  const failChecks = allChecks.filter(c => c.status === 'fail').length
  const vulnCount = scanData?.instance.version && scanData.instance.version !== '未知'
    ? KNOWN_VULNERABILITIES.filter(v => isVersionAffected(scanData.instance.version, v.affectedVersions)).length
    : 0

  const navItems: { id: Section; label: string; icon: React.ElementType; badge?: number }[] = [
    { id: 'overview', label: '安全概览', icon: LayoutDashboard },
    { id: 'vulns', label: '漏洞检测', icon: Bug, badge: vulnCount || undefined },
    { id: 'config', label: '配置安全', icon: Settings, badge: failChecks || undefined },
    { id: 'network', label: '网络暴露面', icon: Globe, badge: scanData?.network.exposedPorts.length || undefined },
    { id: 'supply', label: '供应链风险', icon: Package, badge: scanData?.skills.suspiciousSkills.length || undefined },
    { id: 'threat', label: '威胁情报', icon: Radio, badge: threatEvents.length },
    { id: 'recommend', label: '改进建议', icon: Lightbulb, badge: scanData?.recommendations.length || undefined },
  ]

  const sectionTitles: Record<Section, string> = {
    overview: '安全概览',
    vulns: '漏洞检测',
    config: '配置安全检查',
    network: '网络暴露面分析',
    supply: '供应链风险分析',
    threat: '威胁情报中心',
    recommend: '安全改进建议',
  }

  return (
    <div className="flex h-screen overflow-hidden">
      {isScanning && <ScanningOverlay progress={scanProgress} />}

      {/* Sidebar */}
      <aside className={cn(
        'h-full border-r border-border bg-card/50 flex flex-col shrink-0 transition-all duration-300',
        sidebarOpen ? 'w-56' : 'w-16'
      )}>
        <div className="p-4 border-b border-border">
          <div className="flex items-center gap-2.5">
            <div className="w-8 h-8 rounded-lg bg-primary/10 border border-primary/30 flex items-center justify-center glow-primary">
              <Shield className="w-4 h-4 text-primary" />
            </div>
            {sidebarOpen && (
              <div className="min-w-0">
                <h1 className="text-sm font-bold text-gradient-primary truncate">ClawGuard</h1>
                <p className="text-[10px] text-muted-foreground">安全风险检测系统</p>
              </div>
            )}
          </div>
        </div>

        <nav className="flex-1 p-3 space-y-1 overflow-y-auto">
          {navItems.map(item => {
            const Icon = item.icon
            const isActive = activeSection === item.id
            return (
              <button
                key={item.id}
                onClick={() => setActiveSection(item.id)}
                className={cn(
                  'w-full flex items-center gap-2.5 px-3 py-2.5 rounded-lg text-sm transition-all duration-200',
                  isActive
                    ? 'bg-primary/10 text-primary border border-primary/20'
                    : 'text-muted-foreground hover:bg-secondary/50 hover:text-foreground border border-transparent'
                )}
                title={item.label}
              >
                <Icon className="w-4 h-4 shrink-0" />
                {sidebarOpen && (
                  <>
                    <span className="flex-1 text-left truncate">{item.label}</span>
                    {item.badge !== undefined && item.badge > 0 && (
                      <span className={cn(
                        'text-[10px] font-bold min-w-[18px] h-[18px] flex items-center justify-center rounded-full',
                        isActive ? 'bg-primary/20 text-primary' : 'bg-[hsl(var(--critical)/0.15)] text-[hsl(var(--critical))]'
                      )}>
                        {item.badge}
                      </span>
                    )}
                  </>
                )}
              </button>
            )
          })}
        </nav>

        <div className="p-3 border-t border-border">
          <button
            onClick={() => setSidebarOpen(!sidebarOpen)}
            className="w-full flex items-center justify-center p-2 rounded-lg text-muted-foreground hover:bg-secondary/50 hover:text-foreground transition-colors"
          >
            <Eye className="w-4 h-4" />
            {sidebarOpen && <span className="ml-2 text-xs">收起</span>}
          </button>
        </div>
      </aside>

      {/* Main Content */}
      <main className="flex-1 flex flex-col overflow-hidden">
        <header className="px-6 py-4 border-b border-border bg-card/30 shrink-0">
          <div className="flex items-center justify-between">
            <div>
              <h2 className="text-lg font-semibold">{sectionTitles[activeSection]}</h2>
              <p className="text-xs text-muted-foreground mt-0.5">
                {scanData ? (
                  <>
                    {scanData.system.hostname} · {scanData.deploymentMode === 'docker' ? 'Docker' : scanData.deploymentMode === 'local' ? '本地' : '未知'} ·{' '}
                    最近扫描: {new Date(scanData.scanTime).toLocaleString('zh-CN')}
                  </>
                ) : '尚未扫描'}
              </p>
            </div>
            <div className="flex items-center gap-3">
              {scanData && (
                <Button variant="outline" size="sm" onClick={handleExportPdf}>
                  <FileDown className="w-3.5 h-3.5 mr-1.5" />
                  导出PDF
                </Button>
              )}
              {scanData && (
                <Button variant="cyber" size="sm" onClick={() => setActiveSection('recommend')}>
                  <Lightbulb className="w-3.5 h-3.5 mr-1.5" />
                  查看建议 {scanData.recommendations.length > 0 && `(${scanData.recommendations.length})`}
                </Button>
              )}
              <Button variant="outline" size="sm" onClick={runScan} disabled={isScanning}>
                {isScanning ? (
                  <Loader2 className="w-3.5 h-3.5 mr-1.5 animate-spin" />
                ) : (
                  <RefreshCw className="w-3.5 h-3.5 mr-1.5" />
                )}
                {isScanning ? '扫描中...' : '重新扫描'}
              </Button>
            </div>
          </div>
        </header>

        <div className="flex-1 overflow-y-auto p-6 grid-pattern">
          <div className="max-w-6xl mx-auto" key={activeSection}>
            {error && (
              <Card className="glass border-[hsl(var(--critical)/0.3)] mb-6">
                <CardContent className="p-4">
                  <div className="flex items-center gap-3">
                    <XCircle className="w-5 h-5 text-[hsl(var(--critical))]" />
                    <div>
                      <p className="text-sm font-medium text-[hsl(var(--critical))]">扫描出错</p>
                      <p className="text-xs text-muted-foreground">{error}</p>
                    </div>
                    <Button variant="outline" size="sm" className="ml-auto" onClick={runScan}>重试</Button>
                  </div>
                </CardContent>
              </Card>
            )}

            {scanData ? (
              <>
                {activeSection === 'overview' && <OverviewPanel data={scanData} />}
                {activeSection === 'vulns' && <VulnPanel data={scanData} />}
                {activeSection === 'config' && <ConfigPanel data={scanData} />}
                {activeSection === 'network' && <NetworkPanel data={scanData} />}
                {activeSection === 'supply' && <SupplyChainPanel data={scanData} />}
                {activeSection === 'threat' && <ThreatFeedPanel />}
                {activeSection === 'recommend' && <RecommendPanel data={scanData} onFix={handleFix} />}
              </>
            ) : !isScanning && !error ? (
              <Card className="glass">
                <CardContent className="p-12 text-center">
                  <Shield className="w-16 h-16 text-primary mx-auto mb-4 opacity-50" />
                  <h3 className="text-lg font-semibold mb-2">点击"重新扫描"开始安全检测</h3>
                  <p className="text-sm text-muted-foreground">系统将扫描本机的 OpenClaw 部署环境并生成安全报告</p>
                </CardContent>
              </Card>
            ) : null}
          </div>
        </div>
      </main>
      
      {/* PDF Report - only visible during print */}
      {scanData && <PdfReport data={scanData} />}

      {/* Confirmation Dialog */}
      <ConfirmDialog
        isOpen={confirmDialog.isOpen}
        title={confirmDialog.rec?.title || '确认操作'}
        message={confirmDialog.rec?.description || '确定要执行此操作吗？'}
        warning={confirmDialog.rec?.autoFixRisk === 'dangerous' ? '此操作可能影响业务运行，请确保已备份重要数据' : confirmDialog.rec?.autoFixRisk === 'moderate' ? '此操作可能影响服务可用性' : undefined}
        riskLevel={confirmDialog.rec?.autoFixRisk || 'moderate'}
        onConfirm={() => {
          if (confirmDialog.rec) {
            executeFix(confirmDialog.rec)
          }
          setConfirmDialog({ isOpen: false, rec: null })
        }}
        onCancel={() => setConfirmDialog({ isOpen: false, rec: null })}
      />
      
      {/* Fix Result Dialog */}
      <FixResultDialog
        isOpen={fixResult.isOpen}
        success={fixResult.success}
        title={fixResult.title}
        message={fixResult.message}
        details={fixResult.details}
        onClose={() => setFixResult({ ...fixResult, isOpen: false })}
      />
    </div>
  )
}
