// ============================================================
// 主扫描编排器 - OpenClaw 专用安全扫描
// ============================================================
import { scanSystem } from './system-scanner'
import { scanInstance } from './instance-scanner'
import { scanNetwork } from './network-scanner'
import { scanSkills } from './skills-scanner'
import { calculateRiskScore, generateRecommendations } from './risk-engine'
import type { ScanResult } from './types'

/**
 * 执行完整安全扫描 - OpenClaw 专用
 */
export async function runFullScan(): Promise<ScanResult> {
  const startTime = Date.now()
  const scanId = `scan-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`

  try {
    // 并行执行所有扫描器
    const [system, instance, network, skills] = await Promise.all([
      scanSystem(),
      scanInstance(),
      scanNetwork(),
      scanSkills(),
    ])

    const duration = Date.now() - startTime

    // 确定部署模式
    const deploymentMode = instance.deploymentMode

    // 计算风险评分
    const partialResult = { system, instance, network, skills }
    const riskScore = calculateRiskScore(partialResult)

    // 生成改进建议
    const recommendations = generateRecommendations(partialResult)

    return {
      scanId,
      scanTime: new Date().toISOString(),
      duration,
      status: 'completed',
      deploymentMode,
      system,
      instance,
      network,
      skills,
      riskScore,
      recommendations,
    }
  } catch (error: any) {
    return {
      scanId,
      scanTime: new Date().toISOString(),
      duration: Date.now() - startTime,
      status: 'error',
      deploymentMode: 'unknown',
      system: {
        os: '', kernel: '', hostname: '', currentUser: '', isRoot: false,
        dockerInstalled: false, dockerVersion: '', firewallActive: false,
        firewallType: '', selinuxStatus: '', totalMemory: '', uptime: '',
        checks: [{
          id: 'scan-error',
          name: '扫描错误',
          description: '扫描过程中出现错误',
          category: '系统',
          status: 'error',
          severity: 'info',
          details: error.message || '未知错误',
          recommendation: '请检查扫描工具的权限设置，确保有足够的系统访问权限。',
        }],
      },
      instance: {
        found: false, deploymentMode: 'unknown', version: '', latestVersion: '',
        isOutdated: false, containerInfo: null, processInfo: null,
        configFile: '', configIssues: [], authEnabled: false, authType: '',
        tlsEnabled: false, sandboxEnabled: false,
      },
      network: {
        listeningPorts: [], publiclyExposed: false, exposedPorts: [],
        tlsInfo: null, checks: [],
      },
      skills: {
        totalSkills: 0, officialSkills: 0, thirdPartySkills: 0,
        suspiciousSkills: [], mcpServers: [], checks: [],
      },
      riskScore: {
        overall: 0, vulnerability: 0, configuration: 0,
        supplyChain: 0, networkExposure: 0, compliance: 0,
      },
      recommendations: [],
    }
  }
}

// Re-export types
export type { ScanResult } from './types'
