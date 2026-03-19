import { NextRequest, NextResponse } from 'next/server'
import { safeExec, safeReadFile, safeParseJson } from '@/lib/scanner/exec-utils'

export const dynamic = 'force-dynamic'
export const maxDuration = 60

// 修复操作配置
interface FixAction {
  id: string
  name: string
  riskLevel: 'safe' | 'moderate' | 'dangerous'
  description: string
  warning?: string
  execute: () => Promise<{ success: boolean; message: string; details?: string }>
}

// 获取当前系统信息
function getSystemInfo() {
  const firewallType = safeExec('which ufw 2>/dev/null && echo "ufw" || which firewall-cmd 2>/dev/null && echo "firewalld" || echo "none"')
  return {
    firewallType: firewallType.trim(),
  }
}

// 定义可用的修复操作
function getFixActions(): FixAction[] {
  const { firewallType } = getSystemInfo()
  
  const actions: FixAction[] = [
    // ===== 安全修复（可直接执行）=====
    {
      id: 'fix-firewall-enable',
      name: '启用系统防火墙',
      riskLevel: 'safe',
      description: '启用系统防火墙，仅开放必要端口（SSH、HTTP、HTTPS）',
      execute: async () => {
        if (firewallType === 'ufw') {
          const result = safeExec('sudo ufw --force enable 2>&1 && sudo ufw default deny incoming && sudo ufw default allow outgoing && sudo ufw allow ssh && sudo ufw allow http && sudo ufw allow https')
          if (result.includes('enabled') || result.includes('active')) {
            return { success: true, message: '防火墙已启用', details: '已配置默认规则：拒绝入站，允许出站，开放 SSH/HTTP/HTTPS' }
          }
          return { success: false, message: '启用防火墙失败', details: result }
        } else if (firewallType === 'firewalld') {
          const result = safeExec('sudo systemctl start firewalld && sudo systemctl enable firewalld && sudo firewall-cmd --add-service=ssh --permanent && sudo firewall-cmd --add-service=http --permanent && sudo firewall-cmd --add-service=https --permanent && sudo firewall-cmd --reload')
          if (result.includes('success') || !result.includes('error')) {
            return { success: true, message: '防火墙已启用', details: '已配置默认规则' }
          }
          return { success: false, message: '启用防火墙失败', details: result }
        }
        return { success: false, message: '未检测到支持的防火墙（ufw/firewalld）' }
      },
    },
    {
      id: 'fix-env-permissions',
      name: '修复 .env 文件权限',
      riskLevel: 'safe',
      description: '将 .env 文件权限设置为 600（仅所有者可读写）',
      execute: async () => {
        const envFiles = [
          '/opt/openclaw/.env',
          `${process.env.HOME}/.openclaw/.env`,
          './.env',
        ]
        const fixed: string[] = []
        for (const file of envFiles) {
          const content = safeReadFile(file)
          if (content) {
            safeExec(`chmod 600 "${file}"`)
            fixed.push(file)
          }
        }
        if (fixed.length > 0) {
          return { success: true, message: `已修复 ${fixed.length} 个 .env 文件权限`, details: fixed.join(', ') }
        }
        return { success: false, message: '未找到 .env 文件' }
      },
    },
    
    // ===== 中等风险修复（需要确认）=====
    {
      id: 'fix-block-claw-ports',
      name: '阻止 OpenClaw 端口的外网访问',
      riskLevel: 'moderate',
      description: '在防火墙中阻止 OpenClaw 相关端口的外网访问',
      warning: '这可能会影响远程访问 OpenClaw 服务，请确保有其他访问方式（如 VPN 或反向代理）',
      execute: async () => {
        const clawPorts = [3000, 3334, 8080, 18789, 18791, 18792]
        const results: string[] = []
        
        if (firewallType === 'ufw') {
          for (const port of clawPorts) {
            const result = safeExec(`sudo ufw deny ${port} 2>&1`)
            results.push(`端口 ${port}: ${result.includes('Added') || result.includes('updated') ? '已阻止' : '跳过'}`)
          }
          safeExec('sudo ufw reload')
        } else if (firewallType === 'firewalld') {
          for (const port of clawPorts) {
            safeExec(`sudo firewall-cmd --remove-port=${port}/tcp --permanent 2>/dev/null`)
            safeExec(`sudo firewall-cmd --add-rich-rule='rule port port="${port}" protocol="tcp" drop' --permanent 2>/dev/null`)
          }
          safeExec('sudo firewall-cmd --reload')
        } else {
          return { success: false, message: '未检测到支持的防火墙' }
        }
        
        return { success: true, message: '已阻止 OpenClaw 端口的外网访问', details: results.join('\n') }
      },
    },
    {
      id: 'fix-docker-non-root',
      name: '配置 Docker 容器非 root 运行',
      riskLevel: 'moderate',
      description: '为 OpenClaw Docker 容器添加非 root 用户配置',
      warning: '需要重新构建镜像和重启容器，可能影响正在运行的服务',
      execute: async () => {
        // 检查是否有 openclaw 容器
        const containers = safeExec('docker ps --filter "name=openclaw" --format "{{.ID}} {{.Names}}"')
        if (!containers || containers.startsWith('ERROR')) {
          return { success: false, message: '未检测到 OpenClaw Docker 容器' }
        }
        
        return { 
          success: false, 
          message: '此修复需要手动操作', 
          details: '请在 Dockerfile 中添加:\nRUN useradd -r -s /bin/false openclaw\nUSER openclaw\n然后重新构建镜像并重启容器'
        }
      },
    },
    
    // ===== 高风险修复（需要二次确认）=====
    {
      id: 'fix-upgrade-openclaw',
      name: '升级 OpenClaw 到最新版本',
      riskLevel: 'dangerous',
      description: '升级 OpenClaw 到最新官方版本',
      warning: '升级可能导致兼容性问题，请务必备份配置和数据后再执行！',
      execute: async () => {
        // 检测安装方式
        const npmPath = safeExec('which openclaw 2>/dev/null || npm list -g openclaw 2>/dev/null | grep openclaw')
        if (npmPath) {
          return { 
            success: false, 
            message: '请手动执行升级', 
            details: '检测到 npm 全局安装，请执行:\nnpm update -g openclaw\n然后重启服务: sudo systemctl restart openclaw-gateway'
          }
        }
        
        const dockerContainer = safeExec('docker ps --filter "name=openclaw" --format "{{.ID}}"')
        if (dockerContainer) {
          return { 
            success: false, 
            message: '请手动执行升级', 
            details: '检测到 Docker 部署，请执行:\ndocker pull openclaw/openclaw:latest\ndocker-compose up -d\n或更新您的 docker-compose.yml 中的镜像版本'
          }
        }
        
        return { success: false, message: '未检测到 OpenClaw 安装' }
      },
    },
    {
      id: 'fix-remove-suspicious-skills',
      name: '移除可疑技能包',
      riskLevel: 'dangerous',
      description: '卸载检测到的可疑技能包',
      warning: '移除技能包可能导致某些功能失效，请确认这些技能包确实不需要',
      execute: async () => {
        // 这个操作风险太高，只返回指导信息
        return { 
          success: false, 
          message: '请手动执行移除', 
          details: '请在 OpenClaw 管理界面中卸载可疑技能包，或执行:\nopenclaw skill uninstall <skill-name>\n然后检查系统是否已被入侵'
        }
      },
    },
  ]
  
  return actions
}

// GET: 获取可用的修复操作列表
export async function GET() {
  try {
    const actions = getFixActions().map(a => ({
      id: a.id,
      name: a.name,
      riskLevel: a.riskLevel,
      description: a.description,
      warning: a.warning,
    }))
    
    return NextResponse.json({ actions })
  } catch (error: any) {
    return NextResponse.json(
      { error: '获取修复操作列表失败', message: error.message },
      { status: 500 }
    )
  }
}

// POST: 执行指定的修复操作
export async function POST(request: NextRequest) {
  try {
    const body = await request.json()
    const { actionId, confirmed } = body
    
    if (!actionId) {
      return NextResponse.json(
        { error: '缺少 actionId 参数' },
        { status: 400 }
      )
    }
    
    const actions = getFixActions()
    const action = actions.find(a => a.id === actionId)
    
    if (!action) {
      return NextResponse.json(
        { error: '未找到指定的修复操作', actionId },
        { status: 404 }
      )
    }
    
    // 检查高风险操作是否已确认
    if ((action.riskLevel === 'moderate' || action.riskLevel === 'dangerous') && !confirmed) {
      return NextResponse.json({
        requiresConfirmation: true,
        action: {
          id: action.id,
          name: action.name,
          riskLevel: action.riskLevel,
          description: action.description,
          warning: action.warning,
        },
        message: '此操作需要确认，请确认后重新提交',
      })
    }
    
    // 执行修复
    const result = await action.execute()
    
    return NextResponse.json({
      success: result.success,
      actionId,
      actionName: action.name,
      message: result.message,
      details: result.details,
    })
  } catch (error: any) {
    return NextResponse.json(
      { error: '执行修复操作失败', message: error.message },
      { status: 500 }
    )
  }
}
