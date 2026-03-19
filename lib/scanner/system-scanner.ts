// ============================================================
// 系统环境扫描器 - 检测操作系统、Docker、防火墙等
// ============================================================
import { safeExec, safeReadFile, parseKeyValue } from './exec-utils'
import type { SystemScanResult, ConfigCheck } from './types'

export async function scanSystem(): Promise<SystemScanResult> {
  const checks: ConfigCheck[] = []

  // ---- 操作系统信息 ----
  const os = getOsInfo()
  const kernel = safeExec('uname -r')
  const hostname = safeExec('hostname')
  const currentUser = safeExec('whoami')
  const isRoot = currentUser === 'root'
  const uptime = safeExec('uptime -p') || safeExec('uptime')
  const totalMemory = safeExec("free -h 2>/dev/null | awk '/^Mem:/{print $2}'") || safeExec("sysctl -n hw.memsize 2>/dev/null")

  // ---- Docker 检测 ----
  const dockerVersion = safeExec('docker --version 2>/dev/null')
  const dockerInstalled = !!dockerVersion && !dockerVersion.startsWith('ERROR')

  // ---- 防火墙检测 ----
  const { firewallActive, firewallType } = detectFirewall()

  // ---- SELinux/AppArmor ----
  const selinuxStatus = detectMACSystem()

  // ====== 安全检查项 ======

  // 1. 是否以 root 运行
  checks.push({
    id: 'sys-root-user',
    name: '非 root 用户运行',
    description: '检查当前用户是否为 root，生产环境不应以 root 运行服务',
    category: '用户权限',
    status: isRoot ? 'fail' : 'pass',
    severity: isRoot ? 'high' : 'info',
    details: isRoot
      ? `当前以 root 用户运行，存在严重安全风险`
      : `当前用户: ${currentUser}，符合最小权限原则`,
    recommendation: isRoot
      ? '创建专用低权限用户运行 OpenClaw，例如: useradd -r -s /bin/false openclaw'
      : '当前配置安全，继续保持最小权限原则。',
  })

  // 2. 防火墙状态
  checks.push({
    id: 'sys-firewall',
    name: '防火墙启用状态',
    description: '检测系统防火墙是否已启用并正确配置',
    category: '网络安全',
    status: firewallActive ? 'pass' : 'fail',
    severity: firewallActive ? 'info' : 'high',
    details: firewallActive
      ? `防火墙已启用（${firewallType}）`
      : '未检测到活跃的防火墙，系统暴露于网络攻击风险中',
    recommendation: firewallActive
      ? '防火墙已启用。建议确认规则仅放行必要端口。'
      : '立即启用防火墙: sudo ufw enable (Ubuntu) 或 sudo systemctl start firewalld (CentOS)，仅开放必要端口。',
  })

  // 3. Docker 安装状态
  checks.push({
    id: 'sys-docker',
    name: 'Docker 环境检测',
    description: '检测 Docker 是否已安装（用于容器化隔离部署）',
    category: '运行环境',
    status: dockerInstalled ? 'pass' : 'warning',
    severity: 'info',
    details: dockerInstalled ? `Docker 已安装: ${dockerVersion}` : 'Docker 未安装',
    recommendation: dockerInstalled
      ? '建议使用 Docker 容器化部署 OpenClaw 以提供环境隔离。'
      : '建议安装 Docker 并使用容器化部署 OpenClaw，提供更好的安全隔离性。',
  })

  // 4. SELinux/AppArmor
  checks.push({
    id: 'sys-mac',
    name: '强制访问控制 (MAC)',
    description: '检测 SELinux 或 AppArmor 等强制访问控制系统状态',
    category: '系统安全',
    status: selinuxStatus === 'enforcing' || selinuxStatus === 'apparmor_active' ? 'pass' : 'warning',
    severity: 'medium',
    details: selinuxStatus === 'enforcing'
      ? 'SELinux 处于 Enforcing 模式'
      : selinuxStatus === 'apparmor_active'
        ? 'AppArmor 已启用'
        : selinuxStatus === 'permissive'
          ? 'SELinux 处于 Permissive 模式（仅记录不阻止）'
          : '未检测到活跃的强制访问控制系统',
    recommendation: selinuxStatus === 'enforcing' || selinuxStatus === 'apparmor_active'
      ? 'MAC 系统已启用，建议为 OpenClaw 配置专门的安全策略。'
      : '建议启用 AppArmor 或 SELinux 以增强系统安全隔离。',
  })

  // 5. 自动安全更新
  const autoUpdate = checkAutoUpdates()
  checks.push({
    id: 'sys-auto-update',
    name: '系统自动安全更新',
    description: '检测系统是否配置了自动安全更新',
    category: '系统安全',
    status: autoUpdate ? 'pass' : 'warning',
    severity: 'low',
    details: autoUpdate ? '已配置自动安全更新' : '未检测到自动安全更新配置',
    recommendation: autoUpdate
      ? '保持自动更新以及时获取安全补丁。'
      : '建议配置 unattended-upgrades (Debian/Ubuntu) 或 dnf-automatic (RHEL/CentOS) 以自动应用安全补丁。',
  })

  return {
    os, kernel, hostname, currentUser, isRoot,
    dockerInstalled, dockerVersion: dockerInstalled ? dockerVersion : '',
    firewallActive, firewallType,
    selinuxStatus, totalMemory, uptime,
    checks,
  }
}

// ---- Helper Functions ----

function getOsInfo(): string {
  // Try /etc/os-release first
  const osRelease = safeReadFile('/etc/os-release')
  if (osRelease) {
    const parsed = parseKeyValue(osRelease)
    return parsed['PRETTY_NAME'] || parsed['NAME'] || 'Linux'
  }
  // Fallback
  const uname = safeExec('uname -s')
  if (uname === 'Darwin') return 'macOS ' + safeExec('sw_vers -productVersion')
  return uname || 'Unknown OS'
}

function detectFirewall(): { firewallActive: boolean; firewallType: string } {
  // Check ufw
  const ufwStatus = safeExec('sudo ufw status 2>/dev/null || ufw status 2>/dev/null')
  if (ufwStatus.includes('Status: active')) {
    return { firewallActive: true, firewallType: 'ufw' }
  }

  // Check firewalld
  const firewalldStatus = safeExec('sudo firewall-cmd --state 2>/dev/null || firewall-cmd --state 2>/dev/null')
  if (firewalldStatus === 'running') {
    return { firewallActive: true, firewallType: 'firewalld' }
  }

  // Check iptables (count rules)
  const iptablesCount = safeExec('sudo iptables -L -n 2>/dev/null | wc -l || iptables -L -n 2>/dev/null | wc -l')
  const ruleCount = parseInt(iptablesCount) || 0
  if (ruleCount > 10) {
    return { firewallActive: true, firewallType: 'iptables' }
  }

  // Check nftables
  const nftStatus = safeExec('sudo nft list ruleset 2>/dev/null | wc -l || nft list ruleset 2>/dev/null | wc -l')
  const nftCount = parseInt(nftStatus) || 0
  if (nftCount > 5) {
    return { firewallActive: true, firewallType: 'nftables' }
  }

  // macOS pf
  const pfStatus = safeExec('sudo pfctl -s info 2>/dev/null | head -1')
  if (pfStatus.includes('Enabled')) {
    return { firewallActive: true, firewallType: 'pf' }
  }

  return { firewallActive: false, firewallType: 'none' }
}

function detectMACSystem(): string {
  // SELinux
  const selinux = safeExec('getenforce 2>/dev/null')
  if (selinux === 'Enforcing') return 'enforcing'
  if (selinux === 'Permissive') return 'permissive'
  if (selinux === 'Disabled') return 'disabled'

  // AppArmor
  const apparmor = safeExec('sudo aa-status 2>/dev/null | head -1 || aa-status 2>/dev/null | head -1')
  if (apparmor.includes('profiles are loaded')) return 'apparmor_active'
  
  // Check if AppArmor module is loaded
  const aaModule = safeExec('cat /sys/module/apparmor/parameters/enabled 2>/dev/null')
  if (aaModule === 'Y') return 'apparmor_active'

  return 'none'
}

function checkAutoUpdates(): boolean {
  // Debian/Ubuntu: unattended-upgrades
  const uuConf = safeReadFile('/etc/apt/apt.conf.d/20auto-upgrades')
  if (uuConf && uuConf.includes('Unattended-Upgrade "1"')) return true

  // RHEL/CentOS: dnf-automatic
  const dnfAutomatic = safeExec('systemctl is-active dnf-automatic.timer 2>/dev/null')
  if (dnfAutomatic === 'active') return true

  // yum-cron
  const yumCron = safeExec('systemctl is-active yum-cron 2>/dev/null')
  if (yumCron === 'active') return true

  return false
}
